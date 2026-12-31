//! #1463: fastfat.sys goes on in a system worker when its stack is nearly full, and opens files
//! through a routine that needs a certain amount of stack.

mod compiled_module;

#[test]
fn a_nearly_full_stack_is_left_or_not_entered() {
    let module =
        include_str!("../../../components/ntos-executive/src/hosted_driver_stack_overflow.rs");
    compiled_module::run("stack_overflow", &[], SUPPORT, module, CASES);
}

const SUPPORT: &str = r##"
use std::cell::{Cell, RefCell};
pub const STATUS_SUCCESS: i32 = 0;
const FSD_STACK_BYTES: u64 = 0x2_0000;
const TOP: u64 = 0x90_0000;
thread_local! {
    static QUEUED: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    static POOL: Cell<i32> = const { Cell::new(0) };
    static MEMORY: Cell<bool> = const { Cell::new(true) };
    static USED: Cell<u64> = const { Cell::new(0) };
}
struct DriverExportRegistry;
impl DriverExportRegistry { fn bind(&mut self, _: &str, _: u64) {} }
fn pool_alloc(bytes: u64) -> u64 {
    if !MEMORY.get() { return 0; }
    POOL.set(POOL.get() + 1);
    Box::leak(vec![0u64; bytes as usize / 8].into_boxed_slice()).as_mut_ptr() as u64
}
fn s_ex_free_pool(_: u64) { POOL.set(POOL.get() - 1); }
fn s_ex_queue_work_item(item: u64, queue: u32) {
    assert_eq!(queue, 0);
    QUEUED.with_borrow_mut(|queued| queued.push(item));
}
fn current_component_stack() -> Option<std::ops::Range<u64>> { Some(TOP - USED.get()..TOP) }
unsafe fn call_hosted_pe(routine: u64, arguments: &[u64]) -> u64 {
    let argument = |index| arguments.get(index).copied().unwrap_or(0);
    std::mem::transmute::<u64, extern "C" fn(u64, u64)>(routine)(argument(0), argument(1));
    0
}
"##;

const CASES: &str = r##"
use module::*;
thread_local! { static CALLS: RefCell<Vec<(u64, u64)>> = const { RefCell::new(Vec::new()) }; }
extern "C" fn routine(context: u64, event: u64) {
    CALLS.with_borrow_mut(|calls| calls.push((context, event)));
}
fn at() -> u64 { routine as *const () as u64 }

#[test]
fn a_worker_calls_the_routine_once_and_frees_the_request() { unsafe {
    assert!(post(1, 2, at()));
    assert_eq!(CALLS.take(), []);
    let queued = QUEUED.take();
    let item = std::slice::from_raw_parts(queued[0] as *const u64, 4);
    // WORK_QUEUE_ITEM: the routine at 0x10, its argument at 0x18.
    std::mem::transmute::<u64, unsafe extern "C" fn(u64)>(item[2])(item[3]);
    assert_eq!((CALLS.take(), POOL.get()), (vec![(1, 2)], 0));
    MEMORY.set(false);
    assert!(!post(1, 2, at()));
    assert!(QUEUED.take().is_empty());
} }

#[test]
fn a_routine_runs_only_with_the_stack_it_needs() { unsafe {
    USED.set(FSD_STACK_BYTES - 0x6000);
    assert_eq!(call_with_stack(at(), 7, 0x6000, 0, 0), 0);
    assert_eq!(CALLS.take(), [(7, 0)]);
    assert_eq!(call_with_stack(at(), 7, 0x6001, 0, 0), 0xc000_0017u32 as i32);
    assert_eq!(call_with_stack(at(), 7, 0x1_2000, 0, 0), 0xc000_00f1u32 as i32);
    assert_eq!(CALLS.take(), []);
} }
"##;
