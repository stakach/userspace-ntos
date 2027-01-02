//! The TLS vector of a thread (`TEB.ThreadLocalStoragePointer`): its block for each TLS index.
//!
//! Compiled code reads the vector at any time without a lock. The loader changes the vectors of
//! all threads under its lock when a DLL with static TLS comes or goes. It replaces a vector that
//! is too short by a longer one. The old one stays until the thread ends, because the thread may
//! be reading it.

use alloc::alloc::{alloc_zeroed, dealloc, Layout};
use alloc::vec::Vec;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, Ordering};

const MIN_SLOTS: usize = 8;

/// What is before the slots in memory.
#[repr(C, align(16))]
struct Header {
    slots: usize,
    replaced: Option<TlsVector>,
}

type Slot = AtomicPtr<u8>;

#[derive(Debug, Eq, PartialEq)]
struct TlsVector(NonNull<Header>);

impl TlsVector {
    fn layout(slots: usize) -> Option<Layout> {
        let (layout, offset) = Layout::new::<Header>()
            .extend(Layout::array::<Slot>(slots).ok()?)
            .ok()?;
        debug_assert_eq!(offset, size_of::<Header>());
        Some(layout)
    }

    /// An empty vector with at least `slots` slots. `None` without memory.
    fn new(slots: usize) -> Option<Self> {
        let slots = slots.max(MIN_SLOTS).checked_next_power_of_two()?;
        // SAFETY: the layout has a size. Zeroes are a valid header and empty slots.
        let header = NonNull::new(unsafe { alloc_zeroed(Self::layout(slots)?) })?.cast::<Header>();
        // SAFETY: the header is new.
        unsafe {
            header.write(Header {
                slots,
                replaced: None,
            })
        };
        Some(Self(header))
    }

    /// What the TEB holds.
    fn as_pointer(&self) -> *mut Slot {
        // SAFETY: the slots follow the header in the same allocation.
        unsafe { self.0.as_ptr().add(1).cast() }
    }

    fn slots(&self) -> &[Slot] {
        // SAFETY: the allocation has this many slots.
        unsafe { core::slice::from_raw_parts(self.as_pointer(), self.0.as_ref().slots) }
    }

    /// Make room for `index`, if need be with a longer vector that replaces this one. `false`
    /// without memory.
    fn make_room(&mut self, index: usize) -> bool {
        if index < self.slots().len() {
            return true;
        }
        let Some(longer) = index.checked_add(1).and_then(Self::new) else {
            return false;
        };
        for (new, old) in longer.slots().iter().zip(self.slots()) {
            new.store(old.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        let old = core::mem::replace(self, longer);
        // SAFETY: nothing else has the new vector.
        unsafe { self.0.as_mut() }.replaced = Some(old);
        true
    }

    /// Put `block` into the slot `index`. Returns the block that was there, or null.
    fn set(&self, index: usize, block: *mut u8) -> *mut u8 {
        self.slots()[index].swap(block, Ordering::AcqRel)
    }

    /// Take the block of `index` out. Null if the vector has none.
    fn take(&self, index: usize) -> *mut u8 {
        self.slots().get(index).map_or(core::ptr::null_mut(), |slot| {
            slot.swap(core::ptr::null_mut(), Ordering::AcqRel)
        })
    }

    /// Free the vector, and with `free_block` every block in it.
    ///
    /// # Safety
    /// The thread no longer uses its TLS.
    unsafe fn free(self, mut free_block: impl FnMut(*mut u8)) {
        for slot in self.slots() {
            let block = slot.swap(core::ptr::null_mut(), Ordering::AcqRel);
            if !block.is_null() {
                free_block(block);
            }
        }
        let mut next = Some(self);
        while let Some(mut vector) = next {
            let layout = Self::layout(vector.slots().len());
            // SAFETY: the caller gives the vector up, and it has this layout.
            unsafe {
                next = vector.0.as_mut().replaced.take();
                if let Some(layout) = layout {
                    dealloc(vector.0.as_ptr().cast(), layout);
                }
            }
        }
    }
}

/// No memory for a block or a vector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NoMemory;

#[derive(Debug)]
struct Thread {
    teb: u64,
    vector: TlsVector,
}

/// The vectors of all threads the loader has initialized. The loader lock protects it.
///
/// A thread that another one terminates never tells the loader. Its vector stays until the next
/// thread at the same TEB, and nothing but `publish` may touch a TEB for that reason.
#[derive(Debug, Default)]
pub struct ThreadVectors(Vec<Thread>);

impl ThreadVectors {
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Add the thread of `teb`, with a block from `make` for each of `indexes`, and return its
    /// vector. `free_block` frees what a terminated thread left at the same TEB, and what was made
    /// when there is not enough memory.
    pub fn add_thread(
        &mut self,
        teb: u64,
        indexes: impl Iterator<Item = usize>,
        mut make: impl FnMut(usize) -> Option<*mut u8>,
        mut free_block: impl FnMut(*mut u8),
    ) -> Result<*mut AtomicPtr<u8>, NoMemory> {
        self.remove_thread(teb, &mut free_block);
        self.0.try_reserve(1).map_err(|_| NoMemory)?;
        let mut vector = TlsVector::new(0).ok_or(NoMemory)?;
        for index in indexes {
            let room = vector.make_room(index);
            let Some(block) = room.then(|| make(index)).flatten() else {
                // SAFETY: no thread has the vector yet.
                unsafe { vector.free(free_block) };
                return Err(NoMemory);
            };
            vector.set(index, block);
        }
        let pointer = vector.as_pointer();
        self.0.push(Thread { teb, vector });
        Ok(pointer)
    }

    /// Free the vector and the blocks of the thread of `teb`, which no longer uses them.
    pub fn remove_thread(&mut self, teb: u64, free_block: impl FnMut(*mut u8)) {
        if let Some(place) = self.0.iter().position(|thread| thread.teb == teb) {
            // SAFETY: the thread has ended or is about to.
            unsafe { self.0.swap_remove(place).vector.free(free_block) };
        }
    }

    /// Give every thread a block from `make` for `index`. `publish(teb, old, new)` tells a thread
    /// its new vector, if it is still there. After an error some threads have a block:
    /// [`Self::remove_index`] takes them back.
    pub fn add_index(
        &mut self,
        index: usize,
        mut make: impl FnMut() -> Option<*mut u8>,
        mut publish: impl FnMut(u64, *mut AtomicPtr<u8>, *mut AtomicPtr<u8>),
    ) -> Result<(), NoMemory> {
        for thread in &mut self.0 {
            let old = thread.vector.as_pointer();
            if !thread.vector.make_room(index) {
                return Err(NoMemory);
            }
            thread.vector.set(index, make().ok_or(NoMemory)?);
            let new = thread.vector.as_pointer();
            if new != old {
                publish(thread.teb, old, new);
            }
        }
        Ok(())
    }

    /// Take the block of `index` from every thread.
    pub fn remove_index(&mut self, index: usize, mut free_block: impl FnMut(*mut u8)) {
        for thread in &self.0 {
            let block = thread.vector.take(index);
            if !block.is_null() {
                free_block(block);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(number: usize) -> *mut u8 {
        core::ptr::without_provenance_mut(number << 4)
    }

    /// Blocks with the numbers from `first` on.
    fn blocks(first: usize) -> impl FnMut() -> Option<*mut u8> {
        let mut number = first;
        move || {
            number += 1;
            Some(block(number - 1))
        }
    }

    fn slot(vector: *mut AtomicPtr<u8>, index: usize) -> *mut u8 {
        // SAFETY: the tests read slots of vectors that are still there.
        unsafe { &*vector.add(index) }.load(Ordering::Relaxed)
    }

    fn none(_: *mut u8) {
        panic!("nothing to free");
    }

    #[test]
    fn a_vector_grows_while_its_thread_reads_the_old_one() {
        let mut threads = ThreadVectors::new();
        let old = threads
            .add_thread(0x1000, [3].into_iter(), |_| Some(block(1)), none)
            .unwrap();
        threads
            .add_index(7, blocks(2), |_, _, _| panic!("there is room"))
            .unwrap();
        let mut told = Vec::new();
        threads
            .add_index(100, blocks(3), |teb, from, to| told.push((teb, from, to)))
            .unwrap();
        let [(0x1000, from, new)] = told[..] else {
            panic!("{told:?}");
        };
        assert_eq!(from, old);
        assert_eq!((slot(old, 3), slot(old, 7)), (block(1), block(2)));
        assert_eq!(
            [3, 7, 8, 100].map(|index| slot(new, index)),
            [block(1), block(2), block(0), block(3)]
        );
        let mut freed = Vec::new();
        threads.remove_thread(0x1000, |block| freed.push(block));
        assert_eq!(freed, [block(1), block(2), block(3)]);
    }

    #[test]
    fn every_thread_has_its_own_block_until_the_module_goes() {
        let mut threads = ThreadVectors::new();
        let first = threads.add_thread(1, 0..0, |_| None, none).unwrap();
        let second = threads.add_thread(2, 0..0, |_| None, none).unwrap();
        threads.add_index(0, blocks(1), |_, _, _| ()).unwrap();
        assert_eq!((slot(first, 0), slot(second, 0)), (block(1), block(2)));
        let mut freed = Vec::new();
        threads.remove_index(0, |block| freed.push(block));
        threads.remove_index(5000, none);
        assert_eq!(freed, [block(1), block(2)]);
        assert!(slot(first, 0).is_null() && slot(second, 0).is_null());
    }

    #[test]
    fn a_new_thread_frees_what_a_terminated_one_left_at_its_teb() {
        let mut threads = ThreadVectors::new();
        threads.add_thread(1, 0..2, |index| Some(block(index + 1)), none).unwrap();
        let mut freed = Vec::new();
        threads
            .add_thread(1, 0..1, |_| Some(block(9)), |block| freed.push(block))
            .unwrap();
        assert_eq!(freed, [block(1), block(2)]);
        let mut left = Vec::new();
        threads.remove_index(0, |block| left.push(block));
        assert_eq!(left, [block(9)]);
    }

    #[test]
    fn without_memory_nothing_is_lost() {
        let mut threads = ThreadVectors::new();
        let mut freed = Vec::new();
        let result = threads.add_thread(
            1,
            0..3,
            |index| (index < 2).then(|| block(index + 1)),
            |block| freed.push(block),
        );
        assert_eq!(result, Err(NoMemory));
        assert_eq!(freed, [block(1), block(2)]);
        threads.add_thread(1, 0..0, |_| None, none).unwrap();
        threads.add_thread(2, 0..0, |_| None, none).unwrap();
        let mut one = Some(block(5));
        let result = threads.add_index(0, || one.take(), |_, _, _| ());
        assert_eq!(result, Err(NoMemory));
        let mut back = Vec::new();
        threads.remove_index(0, |block| back.push(block));
        assert_eq!(back, [block(5)]);
    }
}
