//! #620: the embedder pumps the I/O manager many times for each request, so a pump that finds
//! nothing must not touch the heap, however many drivers there are.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use nt_io_manager::{IoManager, MockDriverBackend, MockObjectPort};
use nt_types::NtPath;

struct Counting;
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        unsafe { System.dealloc(memory, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[test]
fn a_pump_without_work_does_not_allocate() {
    let mut io = IoManager::new(MockObjectPort::new());
    for index in 0..40 {
        io.create_driver(
            &NtPath::parse_str(&format!(r"\Driver\Idle{index}")).unwrap(),
            Box::new(MockDriverBackend::new()),
        )
        .unwrap();
    }
    io.pump();
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    assert_eq!(io.pump(), 0);
    assert_eq!(ALLOCATIONS.load(Ordering::Relaxed) - before, 0);
}
