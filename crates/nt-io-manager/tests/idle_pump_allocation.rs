//! #620: the embedder pumps the I/O manager many times for each request, so a pump that finds
//! nothing must not touch the heap, however many drivers there are.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use nt_io_manager::{IoManager, MockDriverBackend, MockObjectPort};
use nt_types::NtPath;

struct Counting;
thread_local! {
    /// Per thread: the test harness allocates on its own thread while the test runs.
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.set(ALLOCATIONS.get() + 1);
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
    let before = ALLOCATIONS.get();
    assert_eq!(io.pump(), 0);
    assert_eq!(ALLOCATIONS.get() - before, 0);
}
