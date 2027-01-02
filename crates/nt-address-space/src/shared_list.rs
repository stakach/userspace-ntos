//! The storage of the address-space tables: a list whose snapshots are free.
//!
//! A table is changed in steps: take a snapshot, prepare the new table, do what the change needs
//! from the machine, and publish the new table or go back to the snapshot. So a copy of a list is
//! another reference to the same items, and a change writes a new list. Only writing the new list
//! can fail, and then nothing has changed.

use alloc::alloc::{alloc, dealloc, Layout};
use core::fmt;
use core::marker::PhantomData;
use core::ops::Deref;
use core::ptr::NonNull;
use core::sync::atomic::{fence, AtomicUsize, Ordering};

/// Where the lists are allocated.
pub trait TableMemory: Clone + Eq {
    /// Held during an allocation.
    type Scope;
    /// The most items a list may have. There is no reason for one but a test of a full table.
    const LIMIT: usize = usize::MAX;
    fn enter() -> Self::Scope;
}

/// The global allocator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GlobalMemory {}

impl TableMemory for GlobalMemory {
    type Scope = ();
    fn enter() {}
}

/// Lists with at most `N` items.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitedMemory<const N: usize> {}

impl<const N: usize> TableMemory for LimitedMemory<N> {
    type Scope = ();
    const LIMIT: usize = N;
    fn enter() {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoMemory;

#[repr(C)]
struct Block<T> {
    references: AtomicUsize,
    capacity: usize,
    len: usize,
    items: [T; 0],
}

impl<T> Block<T> {
    fn layout(capacity: usize) -> Option<Layout> {
        let (layout, offset) = Layout::new::<Self>()
            .extend(Layout::array::<T>(capacity).ok()?)
            .ok()?;
        debug_assert_eq!(offset, core::mem::offset_of!(Self, items));
        Some(layout.pad_to_align())
    }
}

pub struct SharedList<T: Copy, M> {
    block: Option<NonNull<Block<T>>>,
    _items: PhantomData<(T, fn() -> M)>,
}

// SAFETY: the items are read only once they are shared, and the count is atomic.
unsafe impl<T: Copy + Send + Sync, M> Send for SharedList<T, M> {}
// SAFETY: as above.
unsafe impl<T: Copy + Send + Sync, M> Sync for SharedList<T, M> {}

impl<T: Copy, M> SharedList<T, M> {
    pub const fn new() -> Self {
        Self {
            block: None,
            _items: PhantomData,
        }
    }
}

impl<T: Copy, M> Deref for SharedList<T, M> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        match self.block {
            // SAFETY: a published block has `len` items, which never change again.
            Some(block) => unsafe {
                let items = (&raw const (*block.as_ptr()).items).cast::<T>();
                core::slice::from_raw_parts(items, block.as_ref().len)
            },
            None => &[],
        }
    }
}

impl<T: Copy, M> Clone for SharedList<T, M> {
    fn clone(&self) -> Self {
        if let Some(block) = self.block {
            // SAFETY: this list holds the block.
            unsafe { block.as_ref() }.references.fetch_add(1, Ordering::Relaxed);
        }
        Self {
            block: self.block,
            _items: PhantomData,
        }
    }
}

impl<T: Copy, M> Drop for SharedList<T, M> {
    fn drop(&mut self) {
        let Some(block) = self.block else {
            return;
        };
        // SAFETY: this list holds the block, and the last one to leave frees it. Its layout was
        // valid when it was made.
        unsafe {
            if block.as_ref().references.fetch_sub(1, Ordering::Release) == 1 {
                fence(Ordering::Acquire);
                if let Some(layout) = Block::<T>::layout(block.as_ref().capacity) {
                    dealloc(block.as_ptr().cast(), layout);
                }
            }
        }
    }
}

impl<T: Copy + PartialEq, M> PartialEq for SharedList<T, M> {
    fn eq(&self, other: &Self) -> bool {
        self.block == other.block || **self == **other
    }
}

impl<T: Copy + Eq, M> Eq for SharedList<T, M> {}

impl<T: Copy + fmt::Debug, M> fmt::Debug for SharedList<T, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// A list that is being written.
pub struct Draft<T: Copy, M>(SharedList<T, M>);

impl<T: Copy, M: TableMemory> Draft<T, M> {
    /// Room for `capacity` items.
    pub fn new(capacity: usize) -> Result<Self, NoMemory> {
        if capacity == 0 {
            return Ok(Self(SharedList::new()));
        }
        let layout = Block::<T>::layout(capacity).ok_or(NoMemory)?;
        let _scope = M::enter();
        // SAFETY: the layout has a size, and the header is written before the block is used.
        let block = unsafe {
            let block = NonNull::new(alloc(layout).cast::<Block<T>>()).ok_or(NoMemory)?;
            block.write(Block {
                references: AtomicUsize::new(1),
                capacity,
                len: 0,
                items: [],
            });
            block
        };
        Ok(Self(SharedList {
            block: Some(block),
            _items: PhantomData,
        }))
    }

    /// Add an item. There must be room for it.
    pub fn push(&mut self, item: T) {
        let mut block = self.0.block.expect("a draft with room");
        // SAFETY: nothing else has the block yet, and the item is inside it.
        unsafe {
            let header = block.as_mut();
            assert!(header.len < header.capacity, "a draft with room");
            (&raw mut (*block.as_ptr()).items).cast::<T>().add(block.as_ref().len).write(item);
            block.as_mut().len += 1;
        }
    }

    pub fn last_mut(&mut self) -> Option<&mut T> {
        let block = self.0.block?;
        // SAFETY: nothing else has the block yet, and the item has been written.
        unsafe {
            let last = block.as_ref().len.checked_sub(1)?;
            Some(&mut *(&raw mut (*block.as_ptr()).items).cast::<T>().add(last))
        }
    }

    pub fn finish(self) -> Result<SharedList<T, M>, NoMemory> {
        if self.0.len() > M::LIMIT {
            return Err(NoMemory);
        }
        Ok(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn list(items: &[u64]) -> SharedList<u64, GlobalMemory> {
        let mut draft = Draft::new(items.len() + 1).unwrap();
        for item in items {
            draft.push(*item);
        }
        draft.finish().unwrap()
    }

    #[test]
    fn a_copy_is_the_same_list_until_one_is_replaced() {
        let mut live = list(&[1, 2, 3]);
        let before = live.clone();
        assert_eq!(live.as_ptr(), before.as_ptr());
        live = list(&[4]);
        assert_eq!((&*before, &*live), (&[1, 2, 3][..], &[4][..]));
        assert_ne!(before, live);
        live = before.clone();
        drop(before);
        assert_eq!(live.iter().copied().collect::<Vec<_>>(), [1, 2, 3]);
        assert_eq!(live, list(&[1, 2, 3]));
    }

    #[test]
    fn an_empty_list_needs_no_memory() {
        let empty = SharedList::<u64, GlobalMemory>::new();
        assert!(empty.is_empty() && empty.clone() == empty);
        assert!(Draft::<u64, GlobalMemory>::new(0).unwrap().finish().unwrap().is_empty());
        assert_eq!(list(&[]), empty);
    }

    #[test]
    fn a_list_over_its_limit_is_refused() {
        let mut draft = Draft::<u8, LimitedMemory<1>>::new(3).unwrap();
        draft.push(1);
        *draft.last_mut().unwrap() = 2;
        draft.push(3);
        assert_eq!(draft.finish(), Err(NoMemory));
        assert!(Draft::<u64, GlobalMemory>::new(usize::MAX / 8).is_err());
    }

    #[test]
    #[should_panic(expected = "a draft with room")]
    fn a_draft_does_not_grow() {
        let mut draft = Draft::<u8, GlobalMemory>::new(1).unwrap();
        draft.push(1);
        draft.push(2);
    }
}
