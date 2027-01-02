//! The heaps of a process, each with the segments it has grown by.
//!
//! The list grows, but it must not allocate: its storage comes from one of the heaps it describes,
//! so the caller allocates that before it locks the list.

extern crate alloc;
use super::{Backing, Heap};
use alloc::vec::Vec;

/// A heap of the process. Its handle names the primary backing for as long as it exists.
pub struct RegisteredHeap<'a, B: Backing, const N: usize> {
    pub primary: Heap<B>,
    /// The segments of a heap that can grow. A segment keeps its place while it exists, so
    /// `index + 1` is its ordinal in `RtlWalkHeap`. A heap of a fixed size has no place for any.
    pub segments: Option<&'a mut [Option<Heap<B>>; N]>,
}

impl<B: Backing, const N: usize> RegisteredHeap<'_, B, N> {
    pub fn handle(&self) -> *mut u8 {
        self.primary.handle()
    }

    /// The primary backing and then the segments.
    pub fn parts(&self) -> impl Iterator<Item = &Heap<B>> {
        let segments = self.segments.as_deref().map_or(&[][..], |segments| &segments[..]);
        core::iter::once(&self.primary).chain(segments.iter().flatten())
    }

    /// As [`Self::parts`].
    pub fn parts_mut(&mut self) -> impl Iterator<Item = &mut Heap<B>> {
        let segments = self.segments.as_deref_mut().map_or(&mut [][..], |segments| &mut segments[..]);
        core::iter::once(&mut self.primary).chain(segments.iter_mut().flatten())
    }

    /// The bytes of all parts.
    pub fn size(&self) -> usize {
        self.parts().map(Heap::backing_len).sum()
    }
}

/// Storage for the list of heaps, and for the list of their handles that the PEB points to.
pub struct HeapListStorage<'a, B: Backing, const N: usize> {
    heaps: Vec<RegisteredHeap<'a, B, N>>,
    handles: Vec<*mut u8>,
}

impl<B: Backing, const N: usize> HeapListStorage<'_, B, N> {
    const fn empty() -> Self {
        Self { heaps: Vec::new(), handles: Vec::new() }
    }

    /// Storage for `private` heaps besides the process heap, or `None` without memory.
    pub fn for_heaps(private: usize) -> Option<Self> {
        let mut storage = Self::empty();
        storage.heaps.try_reserve_exact(private).ok()?;
        storage.handles.try_reserve_exact(private.checked_add(1)?).ok()?;
        Some(storage)
    }
}

/// Why a heap did not join the list. The caller gets it back.
pub enum HeapRefusal<'a, B: Backing, const N: usize> {
    /// The list needs storage for this many private heaps first.
    Full { heap: RegisteredHeap<'a, B, N>, wanted: usize },
    /// A heap has this handle already.
    Duplicate(RegisteredHeap<'a, B, N>),
}

/// What became of the request to remove a heap.
pub enum HeapRemoval<'a, B: Backing, const N: usize> {
    /// The heap is the caller's again.
    Removed(RegisteredHeap<'a, B, N>),
    /// The process heap stays for as long as the process.
    ProcessHeap,
    /// No heap has this handle.
    NotFound,
}

/// The heaps of a process: the process heap, then the others in the order of their creation.
pub struct HeapRegistry<'a, B: Backing, const N: usize> {
    process: Option<RegisteredHeap<'a, B, N>>,
    private: HeapListStorage<'a, B, N>,
}

impl<B: Backing, const N: usize> Default for HeapRegistry<'_, B, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a, B: Backing, const N: usize> HeapRegistry<'a, B, N> {
    /// The storage that the first private heap asks for.
    const FIRST_STORAGE: usize = 15;

    pub const fn new() -> Self {
        Self { process: None, private: HeapListStorage::empty() }
    }

    /// Install the process heap. Returns the heap if there is one already.
    pub fn install_process(
        &mut self,
        heap: RegisteredHeap<'a, B, N>,
    ) -> Result<*mut u8, RegisteredHeap<'a, B, N>> {
        let handle = heap.handle();
        if self.process.is_some() || self.find(handle).is_some() {
            return Err(heap);
        }
        self.process = Some(heap);
        Ok(handle)
    }

    /// Take the process heap back before anybody knows its handle.
    pub fn take_unpublished_process(
        &mut self,
        handle: *mut u8,
    ) -> Option<RegisteredHeap<'a, B, N>> {
        if !self.private.heaps.is_empty() || self.process_handle()? != handle {
            return None;
        }
        self.process.take()
    }

    /// Add a private heap at the end of the list.
    pub fn insert_private(
        &mut self,
        heap: RegisteredHeap<'a, B, N>,
    ) -> Result<*mut u8, HeapRefusal<'a, B, N>> {
        let handle = heap.handle();
        if self.find(handle).is_some() {
            return Err(HeapRefusal::Duplicate(heap));
        }
        let heaps = &mut self.private.heaps;
        if heaps.len() == heaps.capacity() {
            let wanted = heaps.len().saturating_mul(2).max(Self::FIRST_STORAGE);
            return Err(HeapRefusal::Full { heap, wanted });
        }
        heaps.push(heap);
        Ok(handle)
    }

    /// Move the list into larger `storage`. Returns the storage that the caller has to free, which
    /// is the new one if another thread was faster.
    #[must_use = "free it without the lock"]
    pub fn adopt(
        &mut self,
        mut storage: HeapListStorage<'a, B, N>,
    ) -> HeapListStorage<'a, B, N> {
        if storage.heaps.capacity() <= self.private.heaps.capacity() {
            return storage;
        }
        storage.heaps.append(&mut self.private.heaps);
        core::mem::replace(&mut self.private, storage)
    }

    /// Update the list of handles, and return it with the number of handles it has room for.
    /// `None` as long as the list has no storage of its own.
    pub fn publish(&mut self) -> Option<(&[*mut u8], usize)> {
        let HeapListStorage { heaps, handles } = &mut self.private;
        if handles.capacity() == 0 {
            return None;
        }
        handles.clear();
        handles.extend(self.process.iter().chain(heaps.iter()).map(RegisteredHeap::handle));
        Some((handles, handles.capacity()))
    }

    fn heaps(&self) -> impl Iterator<Item = &RegisteredHeap<'a, B, N>> {
        self.process.iter().chain(&self.private.heaps)
    }

    /// The number of heaps.
    pub fn len(&self) -> usize {
        self.heaps().count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn process_handle(&self) -> Option<*mut u8> {
        self.process.as_ref().map(RegisteredHeap::handle)
    }

    /// The handle at `index` of the list.
    pub fn handle(&self, index: usize) -> Option<*mut u8> {
        self.heaps().nth(index).map(RegisteredHeap::handle)
    }

    /// Copy as many handles as fit, and return how many there are (`RtlGetProcessHeaps`).
    pub fn copy_handles(&self, output: &mut [*mut u8]) -> usize {
        for (slot, heap) in output.iter_mut().zip(self.heaps()) {
            *slot = heap.handle();
        }
        self.len()
    }

    pub fn find(&self, handle: *mut u8) -> Option<&RegisteredHeap<'a, B, N>> {
        self.heaps().find(|heap| heap.handle() == handle)
    }

    pub fn find_mut(&mut self, handle: *mut u8) -> Option<&mut RegisteredHeap<'a, B, N>> {
        self.process.iter_mut().chain(&mut self.private.heaps)
            .find(|heap| heap.handle() == handle)
    }

    /// Take a private heap off the list.
    pub fn remove_private(&mut self, handle: *mut u8) -> HeapRemoval<'a, B, N> {
        if self.process_handle() == Some(handle) {
            return HeapRemoval::ProcessHeap;
        }
        let heaps = &mut self.private.heaps;
        match heaps.iter().position(|heap| heap.handle() == handle) {
            Some(index) => HeapRemoval::Removed(heaps.remove(index)),
            None => HeapRemoval::NotFound,
        }
    }

    /// Whether the block chain of every heap is sound.
    pub fn validate_all(&self) -> bool {
        self.heaps().flat_map(RegisteredHeap::parts).all(|part| part.validate(None))
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{heap, VecBacking};
    use super::*;

    type Registry<'a> = HeapRegistry<'a, VecBacking, 3>;

    fn fixed<'a>(bytes: usize) -> RegisteredHeap<'a, VecBacking, 3> {
        RegisteredHeap { primary: heap(bytes), segments: None }
    }

    /// Add a heap as ntdll does, and count how often the list moved.
    fn insert<'a>(
        registry: &mut Registry<'a>,
        mut heap: RegisteredHeap<'a, VecBacking, 3>,
        moves: &mut usize,
    ) -> *mut u8 {
        loop {
            match registry.insert_private(heap) {
                Ok(handle) => return handle,
                Err(HeapRefusal::Full { heap: back, wanted }) => {
                    drop(registry.adopt(HeapListStorage::for_heaps(wanted).unwrap()));
                    heap = back;
                    *moves += 1;
                }
                Err(HeapRefusal::Duplicate(_)) => panic!("duplicate"),
            }
        }
    }

    #[test]
    fn a_process_has_as_many_heaps_as_it_makes() {
        let mut registry = Registry::new();
        let mut moves = 0;
        let mut expected = alloc::vec![registry.install_process(fixed(512)).ok().unwrap()];
        assert!(registry.publish().is_none());
        for _ in 0..200 {
            expected.push(insert(&mut registry, fixed(512), &mut moves));
        }
        assert_eq!(moves, 5);
        assert_eq!(registry.len(), 201);
        let (published, room) = registry.publish().unwrap();
        assert_eq!(published, expected);
        assert!(room >= 201);
        for (index, handle) in expected.iter().enumerate() {
            assert_eq!(registry.handle(index), Some(*handle));
            assert_eq!(registry.find(*handle).unwrap().handle(), *handle);
        }
        assert_eq!(registry.handle(201), None);

        let mut two = [core::ptr::null_mut(); 2];
        assert_eq!(registry.copy_handles(&mut two), 201);
        assert_eq!(two[..], expected[..2]);
    }

    #[test]
    fn removal_keeps_the_order_and_never_takes_the_process_heap() {
        let mut registry = Registry::new();
        let mut moves = 0;
        let process = registry.install_process(fixed(512)).ok().unwrap();
        let first = insert(&mut registry, fixed(512), &mut moves);
        let second = insert(&mut registry, fixed(512), &mut moves);
        assert!(matches!(registry.remove_private(process), HeapRemoval::ProcessHeap));
        assert!(matches!(registry.remove_private(core::ptr::null_mut()), HeapRemoval::NotFound));
        assert!(matches!(registry.remove_private(first),
            HeapRemoval::Removed(heap) if heap.handle() == first));
        assert!(matches!(registry.remove_private(first), HeapRemoval::NotFound));
        assert_eq!(registry.publish().unwrap().0, [process, second]);
    }

    #[test]
    fn a_handle_joins_once() {
        let mut registry = Registry::new();
        let process = registry.install_process(fixed(512)).ok().unwrap();
        assert!(registry.install_process(fixed(512)).is_err());
        assert!(registry.take_unpublished_process(core::ptr::null_mut()).is_none());
        assert!(registry.take_unpublished_process(process).is_some());
        assert!(registry.is_empty());
    }

    #[test]
    fn slower_threads_get_their_storage_back() {
        let mut registry = Registry::new();
        insert(&mut registry, fixed(512), &mut 0);
        let late = registry.adopt(HeapListStorage::for_heaps(15).unwrap());
        assert!(late.heaps.is_empty() && late.heaps.capacity() >= 15);
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn a_block_belongs_to_one_heap_and_its_segments() {
        let mut segments = [const { None }; 3];
        let mut registry = Registry::new();
        let process = registry.install_process(fixed(1024)).ok().unwrap();
        let growable = RegisteredHeap { primary: heap(0x1000), segments: Some(&mut segments) };
        let private = insert(&mut registry, growable, &mut 0);

        let owner = registry.find_mut(private).unwrap();
        owner.segments.as_mut().unwrap()[1] = Some(heap(0x8000));
        assert_eq!(owner.parts().count(), 2);
        assert!(owner.size() > 0x8000);
        let block = owner.parts_mut().find_map(|part| part.allocate(0x4000)).unwrap();
        // SAFETY: the block is alive; the other heap has to refuse it.
        unsafe {
            assert!(!registry.find_mut(process).unwrap().parts_mut().any(|part| part.free(block)));
            let owner = registry.find_mut(private).unwrap();
            assert_eq!(owner.parts().find_map(|part| part.size_of(block)), Some(0x4000));
            assert!(owner.parts_mut().any(|part| part.free(block)));
        }
        assert!(registry.validate_all());
        assert!(registry.find(process).unwrap().segments.is_none());
    }
}
