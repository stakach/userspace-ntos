//! #1381: file systems hand their requests to `FsRtlCheckOplock` and `FsRtlOplockFsctrl`. Runs
//! the production module on requests in host memory: each must complete once, in order.

mod compiled_module;

const MODULE: &str = include_str!("../../../components/ntos-executive/src/hosted_driver_oplock.rs");

#[test]
fn every_request_completes_once_and_after_the_break_it_waited_for() {
    compiled_module::run("oplock", &["nt_fsrtl"], SUPPORT, MODULE, CASES);
}

const SUPPORT: &str = r##"
use std::cell::{Cell, RefCell};
use std::ptr::{read_unaligned, read_volatile, write_unaligned};
use std::sync::atomic::{AtomicU64, Ordering};

pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_INVALID_PARAMETER: i32 = 0xc000_000du32 as i32;
pub const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xc000_009au32 as i32;
pub const WDM_X64_IRP_IO_STATUS_STATUS_OFFSET: u64 = 0x30;
pub const WDM_X64_IRP_IO_STATUS_INFORMATION_OFFSET: u64 = 0x38;
pub const WDM_X64_IRP_CANCEL_OFFSET: u64 = 0x44;
pub const WDM_X64_IRP_CANCEL_IRQL_OFFSET: u64 = 0x45;
pub const WDM_X64_IO_STACK_CONTROL_OFFSET: usize = 3;
mod major { pub const IRP_MJ_CREATE: u8 = 0; pub const IRP_MJ_FILE_SYSTEM_CONTROL: u8 = 0xd; pub const IRP_MJ_CLEANUP: u8 = 0x12; }
mod nt_status {
    pub struct NtStatus(i32);
    impl NtStatus {
        pub const PENDING: Self = Self(0x103);
        pub const CANCELLED: Self = Self(0xc000_0120u32 as i32);
        pub const fn raw(&self) -> i32 { self.0 }
    }
}
mod provider_bugcheck { pub unsafe fn report(_: u32, _: [u64; 4]) -> ! { panic!("bugcheck") } }
mod hosted_driver_fs_support {
    pub unsafe fn is_synchronous(irp: u64) -> u8 { u8::from(crate::file_flags(irp) & 2 != 0) }
}
pub struct DriverExportRegistry;
impl DriverExportRegistry { pub fn bind(&mut self, _: &str, _: u64) {} }

thread_local! {
    static POOL: Cell<i64> = const { Cell::new(0) };
    /// What happened: (request, status, information).
    static DONE: RefCell<Vec<(u64, i32, u64)>> = const { RefCell::new(Vec::new()) };
    static CALLS: RefCell<Vec<(&'static str, u64, i32)>> = const { RefCell::new(Vec::new()) };
    static ON_WAIT: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}
fn yield_now() { panic!("the state is held") }
fn pool_alloc(bytes: u64) -> u64 {
    POOL.set(POOL.get() + 1);
    Box::into_raw(vec![0u64; bytes.div_ceil(8) as usize + 1].into_boxed_slice()) as *mut u64 as u64
}
extern "C" fn s_ex_free_pool(_: u64) { POOL.set(POOL.get() - 1); }
fn s_io_set_cancel_routine(irp: u64, routine: u64) -> u64 {
    unsafe { AtomicU64::from_ptr((irp + 0x68) as *mut u64) }.swap(routine, Ordering::Relaxed)
}
fn s_io_release_cancel_spin_lock(_: u8) {}
fn s_io_complete_request(irp: u64, _: i8) {
    let (status, information) = unsafe { (read_unaligned((irp + 0x30) as *const i32),
        read_unaligned((irp + 0x38) as *const u64)) };
    assert_eq!(s_io_set_cancel_routine(irp, 0), 0, "a completed request can still be cancelled");
    DONE.with_borrow_mut(|done| {
        assert!(done.iter().all(|entry| entry.0 != irp), "completed twice");
        done.push((irp, status, information));
    });
}
fn s_ke_initialize_event(event: u64, _: u32, _: u8) { unsafe { *(event as *mut u64) = 0 } }
fn s_ke_set_event(event: u64, _: i32, _: u8) -> i32 { unsafe { *(event as *mut u64) = 1 }; 0 }
fn s_ke_wait_for_single_object(event: u64, _: u32, _: u8, _: u8, _: u64) -> i32 {
    if let Some(work) = ON_WAIT.take() { work(); }
    assert_eq!(unsafe { *(event as *const u64) }, 1, "nobody ends this wait");
    0
}
unsafe fn call_hosted_pe(target: u64, args: &[u64]) -> u64 {
    std::mem::transmute::<u64, extern "C" fn(u64, u64)>(target)(args[0], args[1]);
    0
}
unsafe fn file_flags(irp: u64) -> u32 {
    let stack = read_unaligned((irp + 0xb8) as *const u64);
    let file = read_unaligned((stack + 0x30) as *const u64);
    read_unaligned((file + 0x50) as *const u32)
}
"##;

const CASES: &str = r##"
use module::*;
const PENDING: i32 = 0x103;
const CANCELLED: i32 = 0xc000_0120u32 as i32;
const NOT_GRANTED: i32 = 0xc000_00e2u32 as i32;
const PROTOCOL: i32 = 0xc000_00e3u32 as i32;
const LEVEL_1: u32 = 0x90000;
const LEVEL_2: u32 = 0x90004;
const BATCH: u32 = 0x90008;
const ACK: u32 = 0x9000c;
const CLOSING: u32 = 0x90010;
const NOTIFY: u32 = 0x90014;

fn block(bytes: usize) -> u64 { Box::leak(vec![0u64; bytes / 8].into_boxed_slice()).as_mut_ptr() as u64 }
fn file(flags: u32) -> u64 { let file = block(0xd8); unsafe { *((file + 0x50) as *mut u32) = flags }; file }
fn irp(major: u8, file: u64, longs: &[(u64, u32)]) -> u64 {
    let (irp, stack) = (block(0xd0), block(0x48));
    unsafe {
        *((irp + 0xb8) as *mut u64) = stack;
        *((irp + 0x38) as *mut u64) = 0x55;
        *(stack as *mut u8) = major;
        *((stack + 0x30) as *mut u64) = file;
        for &(offset, value) in longs { *((stack + offset) as *mut u32) = value; }
    }
    irp
}
fn control(file: u64, code: u32) -> u64 { irp(0xd, file, &[(0x18, code)]) }
fn cancel_irp(irp: u64) {
    unsafe { *((irp + 0x44) as *mut u8) = 1 };
    let routine = s_io_set_cancel_routine(irp, 0);
    if routine != 0 { unsafe { call_hosted_pe(routine, &[0, irp]) }; }
}
fn done() -> Vec<(u64, i32, u64)> { DONE.take() }
fn calls() -> Vec<(&'static str, u64, i32)> { CALLS.take() }
extern "C" fn resumed(context: u64, irp: u64) {
    assert_eq!(context, 0x77);
    let (status, information) = unsafe { (*((irp + 0x30) as *const i32), *((irp + 0x38) as *const u64)) };
    assert_eq!(information, 0x55, "the driver's own value is back");
    CALLS.with_borrow_mut(|calls| calls.push(("resumed", irp, status)));
}
extern "C" fn posted(context: u64, irp: u64) {
    assert_eq!(context, 0x77);
    CALLS.with_borrow_mut(|calls| calls.push(("posted", irp, 0)));
}

struct Oplock(u64);
impl Oplock {
    fn new() -> Self { let word = block(8); unsafe { initialize_oplock(word) }; Self(word) }
    fn held(code: u32, holder: u64) -> (Self, u64) {
        let (lock, request) = (Self::new(), control(holder, code));
        assert_eq!(lock.ask(request, 1), PENDING);
        assert!(done().is_empty());
        (lock, request)
    }
    fn ask(&self, irp: u64, opens: u32) -> i32 { unsafe { oplock_fsctrl(self.0, irp, opens) } }
    fn check(&self, irp: u64) -> i32 {
        unsafe { check_oplock(self.0, irp, 0x77, resumed as *const () as u64, posted as *const () as u64) }
    }
    fn block(&self, irp: u64) -> i32 { unsafe { check_oplock(self.0, irp, 0, 0, 0) } }
}
impl Drop for Oplock {
    fn drop(&mut self) {
        if std::thread::panicking() { return; }
        unsafe { uninitialize_oplock(self.0) };
        assert_eq!(POOL.get(), 0, "every block is freed");
    }
}

#[test]
fn a_reader_goes_on_after_the_holder_kept_level_2() {
    let (holder, other) = (file(0), file(0));
    let (lock, request) = Oplock::held(BATCH, holder);
    let read = irp(3, other, &[]);
    assert_eq!(lock.check(read), PENDING);
    assert_eq!((calls(), done()), (vec![("posted", read, 0)], vec![(request, 0, 7)]));
    let early = control(other, NOTIFY);
    assert_eq!(lock.ask(early, 0), PENDING);
    assert_eq!(unsafe { is_fast_io_possible(lock.0) }, 0);
    let answer = control(holder, ACK);
    assert_eq!(lock.ask(answer, 0), PENDING);
    assert_eq!((calls(), done()), (vec![("resumed", read, 0)], vec![(early, 0, 0)]));
    // The answer is a level 2 lock now, which a write ends without waiting.
    assert_eq!(lock.check(irp(4, other, &[])), 0);
    assert_eq!((calls(), done()), (vec![], vec![(answer, 0, 8)]));
    assert_eq!(unsafe { is_fast_io_possible(lock.0) }, 1);
}

#[test]
fn a_writer_that_blocks_ends_the_level_2_lock_that_the_holder_kept() {
    let (holder, other) = (file(0), file(0));
    let (lock, request) = Oplock::held(LEVEL_1, holder);
    let read = irp(3, other, &[]);
    lock.check(read);
    let (word, answer) = (lock.0, control(holder, ACK));
    ON_WAIT.set(Some(Box::new(move || { unsafe { oplock_fsctrl(word, answer, 0) }; })));
    assert_eq!(lock.block(irp(4, other, &[])), 0);
    assert_eq!(done(), [(request, 0, 7), (answer, 0, 8)]);
    assert_eq!(calls(), [("posted", read, 0), ("resumed", read, 0)]);
}

#[test]
fn an_open_that_does_not_wait_is_told_so() {
    let security = block(0x18);
    unsafe { *((security + 0x10) as *mut u32) = 1 };
    let holder = file(0);
    let (lock, request) = Oplock::held(BATCH, holder);
    let open = irp(0, file(0), &[(8, security as u32), (12, (security >> 32) as u32),
        (0x10, 0x0100_0100), (0x18, 7 << 16)]);
    assert_eq!(lock.check(open), 0x108);
    assert_eq!((calls(), done()), (vec![], vec![(request, 0, 7)]));
    // The holder closes the file, which others wait for.
    let read = irp(3, file(0), &[]);
    assert_eq!(lock.check(read), PENDING);
    let closing = control(holder, CLOSING);
    assert_eq!(lock.ask(closing, 0), 0);
    assert_eq!((calls(), done()), (vec![("posted", read, 0)], vec![(closing, 0, 0)]));
    assert_eq!(lock.check(irp(0x12, holder, &[])), 0);
    assert_eq!(calls(), [("resumed", read, 0)]);
}

#[test]
fn cancelled_requests_end_and_free_the_others() {
    let (holder, other) = (file(0), file(0));
    let (lock, request) = Oplock::held(BATCH, holder);
    cancel_irp(request);
    assert_eq!(done(), [(request, CANCELLED, 0)]);
    let again = control(holder, BATCH);
    assert_eq!(lock.ask(again, 1), PENDING);
    let (first, second) = (irp(3, other, &[]), irp(4, other, &[]));
    lock.check(first);
    lock.check(second);
    calls();
    cancel_irp(first);
    assert_eq!(calls(), [("resumed", first, CANCELLED)]);
    let answer = control(holder, ACK);
    lock.ask(answer, 0);
    cancel_irp(answer);
    assert_eq!(calls(), [("resumed", second, 0)]);
    // Ended by the write that went on, so there was nothing left to cancel.
    assert_eq!(done(), [(again, 0, 7), (answer, 0, 8)]);
    // Cancelled before anybody could take it.
    for (code, opens) in [(BATCH, 1), (LEVEL_2, 0)] {
        let early = control(holder, code);
        unsafe { *((early + 0x44) as *mut u8) = 1 };
        assert_eq!(lock.ask(early, opens), PENDING);
        assert_eq!(done(), [(early, CANCELLED, 0)]);
    }
}

#[test]
fn a_file_system_says_how_a_lock_is_to_be_checked() {
    let holder = file(0);
    let (lock, request) = Oplock::held(BATCH, holder);
    let check = |irp, flags| unsafe {
        check_oplock_ex(lock.0, irp, flags, 0x77, resumed as *const () as u64, posted as *const () as u64)
    };
    let write = irp(4, file(0), &[]);
    // Only keys, and only a lock that an open brought: neither breaks this one.
    assert_eq!((check(write, 2), check(write, 4)), (0, 0));
    assert_eq!(unsafe { break_handle_caching(lock.0, write, 0, 0, 0, 0) }, 0);
    assert_eq!((calls(), done()), (vec![], vec![]));
    assert_eq!(check(write, 1), 0x108);
    assert_eq!((calls(), done()), (vec![], vec![(request, 0, 8)]));
    assert_eq!(check(write, 0), PENDING);
    assert_eq!(calls(), [("posted", write, 0)]);
    // The holder closes a file that is deleted then.
    assert_eq!(check(irp(0x12, holder, &[]), 0x20), 0);
    assert_eq!(calls(), [("resumed", write, 0)]);
}

fn caching(level: u32, flags: u32, length: u32) -> u64 {
    let request = irp(0xd, file(0), &[(0x18, 0x90240), (0x10, length)]);
    let buffer = Box::leak(Box::new([0x000c_0001u32, level, flags])).as_ptr() as u64;
    unsafe { *((request + 0x18) as *mut u64) = buffer };
    request
}

#[test]
fn the_newer_request_is_read_and_not_granted() {
    let lock = Oplock::new();
    let shared = |irp| unsafe { is_shared_request(irp) };
    assert_eq!((shared(control(file(0), LEVEL_2)), shared(control(file(0), BATCH))), (1, 0));
    assert_eq!((shared(caching(3, 1, 12)), shared(caching(7, 1, 12))), (1, 0));
    assert_eq!((shared(caching(3, 1, 8)), shared(irp(3, file(0), &[]))), (0, 0));
    for (request, status) in [
        (caching(3, 1, 12), NOT_GRANTED),
        (caching(3, 2, 12), PROTOCOL),
        (caching(3, 1, 8), STATUS_INVALID_PARAMETER),
    ] {
        assert_eq!(lock.ask(request, 0), status);
        assert_eq!(done(), [(request, status, 0)]);
    }
}

#[test]
fn what_cannot_be_granted_or_answered_is_refused() {
    let lock = Oplock::new();
    let holder = file(0);
    for (file, code, opens, status) in [
        (file(0), LEVEL_1, 2, NOT_GRANTED),
        (file(2), BATCH, 1, NOT_GRANTED),
        (file(0x4000), BATCH, 1, NOT_GRANTED),
        (file(0), LEVEL_2, 1, NOT_GRANTED),
        (file(0), ACK, 0, PROTOCOL),
        (file(0), CLOSING, 0, PROTOCOL),
        (file(0), NOTIFY, 0, 0),
        (file(0), 0x90240, 1, STATUS_INVALID_PARAMETER),
    ] {
        let request = control(file, code);
        assert_eq!(lock.ask(request, opens), status, "{code:#x}");
        assert_eq!(done(), [(request, status, 0)]);
    }
    assert_eq!(lock.ask(irp(0, holder, &[]), 1), NOT_GRANTED);
    assert!(done().is_empty(), "the create goes on by itself");
    // Level 2 is shared; a file that goes away ends what is left.
    let (one, two) = (control(holder, LEVEL_2), control(file(0), LEVEL_2));
    assert_eq!((lock.ask(one, 0), lock.ask(two, 0)), (PENDING, PENDING));
    assert_eq!(lock.check(irp(0x12, holder, &[])), 0);
    assert_eq!(done(), [(one, 0, 8)]);
    drop(lock);
    assert_eq!(done(), [(two, 0, 8)]);
}
"##;
