//! #721: test the actual root scratch reservation/checkout wrapper and outcome timing Drop.
//! The inner syscall route is a fixture sink, with a value-owned transfer and explicit
//! normal/early/retained exits; the guest/native routes are not simulated.

use std::process::Command;
const SYSCALL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall.rs");
const NT: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_nt.rs");
const TAIL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_tail.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn body(source: &str, marker: &str) -> String {
    let start = source.find(marker).expect(marker);
    let open = start + source[start..].find('{').unwrap();
    let mut depth = 0;
    for (offset, ch) in source[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 { return source[start..=open+offset].to_owned(); }
            }
            _ => {}
        }
    }
    panic!("unterminated function {marker}");
}

#[test]
fn root_start_driver_transfer_scratch_owns_one_turn() {
    let reserve = body(SYSCALL,"pub(super) fn reserve_start_driver_transfer_scratch(");
    let wrapper = body(SYSCALL,"pub(super) unsafe fn syscall(");
    let drop = body(SYSCALL,"impl Drop for SyscallOutcome<'_> {");
    let source = format!("{SUPPORT}\n{drop}\nmod native {{ use super::*; {reserve}\n{wrapper} }}\n{CASES}");
    let dir = std::env::temp_dir().join(format!("ntos-721-syscall-scratch-{}-{}",std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input,source).unwrap();
    let result = Command::new(std::env::var_os("RUSTC").unwrap_or_else(||"rustc".into()))
        .args(["--edition=2021","--test","-Awarnings"]).arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(result.status.success(),"start transfer scratch fixture compile:\n{}",String::from_utf8_lossy(&result.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(result.status.success(),"start transfer scratch fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),String::from_utf8_lossy(&result.stderr));
}

#[test]
fn real_start_transfer_remains_between_the_route_and_its_reply_tail() {
    let reserve = SERVICE.find("loop_syscall::reserve_start_driver_transfer_scratch()").unwrap();
    let runtime = SERVICE[reserve..].find("initialize_exec_nt_handler_once(").unwrap();
    assert!(runtime > 0);
    let setup = &SERVICE[reserve..reserve+runtime];
    assert!(setup.contains("PrimaryBootstrapStage::SyscallScratch"));
    assert!(setup.contains("NtStatus::INSUFFICIENT_RESOURCES"));
    assert!(SERVICE.contains("start_driver_transfer_scratch: Some(start_driver_transfer_scratch)"));

    let route = body(NT,"pub(super) unsafe fn syscall_nt_route(");
    let capture = route.find("nt_handler.pending_driver_start_transfer.take()").unwrap();
    let store = route.find("*sc.transfer_pending_driver_start = Some(transfer)").unwrap();
    let post = route.find("redrive_global_post_syscall_work(").unwrap();
    assert!(capture < store && store < post);

    let tail = body(TAIL,"pub(super) unsafe fn syscall_tail(");
    let take = tail.find("sc.transfer_pending_driver_start.take()").unwrap();
    let publish = tail[take..].find("pending_driver_start_transfer(").unwrap()+take;
    let admit = tail[publish..].find("published.admit_receive(").unwrap()+publish;
    assert!(take < publish && publish < admit);
    assert!(SYSCALL.contains("SyscallOutcome::new(transfer_pending_driver_start)"));
}

const SUPPORT: &str = r#"
extern crate alloc;
use std::{alloc::{GlobalAlloc, Layout, System}, cell::Cell, marker::PhantomData,
    ops::ControlFlow, sync::atomic::{AtomicUsize, Ordering}};

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    static FAIL: Cell<bool> = const { Cell::new(false) };
    static DURABLE: Cell<bool> = const { Cell::new(false) };
    static DURABLE_OBSERVED: Cell<bool> = const { Cell::new(false) };
}
struct TestAllocator;
#[global_allocator]
static ALLOCATOR: TestAllocator = TestAllocator;
unsafe impl GlobalAlloc for TestAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout == Layout::new::<Option<PendingDriverStartTransfer>>() {
            let _ = ALLOCATIONS.try_with(|count|count.set(count.get()+1));
            if DURABLE.try_with(Cell::get).unwrap_or(false) {
                let _ = DURABLE_OBSERVED.try_with(|seen|seen.set(true));
            }
            if FAIL.try_with(|fail|fail.replace(false)).unwrap_or(false) {
                return std::ptr::null_mut();
            }
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) { unsafe { System.dealloc(ptr,layout) } }
}
mod allocator {
    use super::*;
    pub struct DurableScope(bool);
    pub fn enter_durable()->DurableScope { DurableScope(DURABLE.with(|scope|scope.replace(true))) }
    impl Drop for DurableScope { fn drop(&mut self) { DURABLE.with(|scope|scope.set(self.0)); } }
}
mod nt_status {
    pub struct NtStatus(i32);
    impl NtStatus {
        pub const DEVICE_BUSY:Self=Self(0x80000011u32 as i32);
        pub fn raw(self)->i32 { self.0 }
    }
}
static ABANDONED:AtomicUsize=AtomicUsize::new(0);
static DROPPED:AtomicUsize=AtomicUsize::new(0);
static LAST_OWNER:AtomicUsize=AtomicUsize::new(0);
mod start_menu_latency_trace {
    use super::*;
    pub fn abandon_unobserved(token:usize) { assert_eq!(token,77); ABANDONED.fetch_add(1,Ordering::Relaxed); }
}
struct PendingDriverStartTransfer { token:usize, body:[u8;28_896] }
impl PendingDriverStartTransfer {
    fn new(token:usize)->Self { Self {token,body:[0x42;28_896]} }
}
impl Drop for PendingDriverStartTransfer {
    fn drop(&mut self) { assert_eq!(self.body[0],0x42); LAST_OWNER.store(self.token,Ordering::Relaxed); DROPPED.fetch_add(1,Ordering::Relaxed); }
}
struct SyscallOutcome<'a> {
    transfer_pending_driver_start:&'a mut Option<PendingDriverStartTransfer>,
    start_timing_token:Option<usize>,
    start_timing_tail_entered:bool,
}
#[derive(Debug,PartialEq,Eq)]
enum Turn { Next, Exit }
#[derive(Default)]
struct Exit { stop:u64, stop_ssn:u64, reason:&'static [u8] }
impl Exit { fn record(&mut self,reason:&'static [u8]) { self.reason=reason; } }
struct Message { m0:u64 }
struct LoopState<'a> {
    start_driver_transfer_scratch:Option<Box<Option<PendingDriverStartTransfer>>>,
    exit:Exit, msg:Message, entered:usize, marker:PhantomData<&'a ()>,
}
impl LoopState<'_> {
    fn new()->Self { Self {start_driver_transfer_scratch:Some(native::reserve_start_driver_transfer_scratch().unwrap()),
        exit:Exit::default(),msg:Message {m0:0x123},entered:0,marker:PhantomData} }
    fn address(&self)->usize {
        self.start_driver_transfer_scratch.as_ref().unwrap().as_ref() as *const _ as usize
    }
}
enum Event { PreludeExit, Complete, RoutedExit, Reentrant }
unsafe fn syscall_with_start_driver_transfer(lp:&mut LoopState<'_>,ev:&Event,_:bool,
    scratch:&mut Option<PendingDriverStartTransfer>)->ControlFlow<Turn,core::convert::Infallible> {
    assert!(lp.start_driver_transfer_scratch.is_none());
    assert!(scratch.is_none()); lp.entered+=1;
    if matches!(ev,Event::PreludeExit) { return ControlFlow::Break(Turn::Exit); }
    let mut sc=SyscallOutcome {transfer_pending_driver_start:scratch,
        start_timing_token:Some(77),start_timing_tail_entered:false};
    *sc.transfer_pending_driver_start=Some(PendingDriverStartTransfer::new(99));
    match ev {
        Event::Complete=>{
            sc.start_timing_tail_entered=true;
            let transfer=sc.transfer_pending_driver_start.take().unwrap();
            assert_eq!(transfer.token,99);
            drop(transfer);
            ControlFlow::Break(Turn::Next)
        }
        Event::RoutedExit=>ControlFlow::Break(Turn::Exit),
        Event::Reentrant=>{
            // Same LoopState is already checked out; the real wrapper must reject without
            // entering its inner route or touching the outer value-owned transfer.
            let result=native::syscall(lp,&Event::Complete,false);
            assert_eq!(result,ControlFlow::Break(Turn::Exit));
            assert!(lp.start_driver_transfer_scratch.is_none());
            assert_eq!(sc.transfer_pending_driver_start.as_ref().unwrap().token,99);
            result
        }
        Event::PreludeExit=>unreachable!(),
    }
}
"#;

const CASES: &str = r#"
#[test]
fn reservation_is_durable_and_fallible_before_turn_entry() {
    DURABLE_OBSERVED.with(|seen|seen.set(false));
    FAIL.with(|fail|fail.set(true));
    assert!(native::reserve_start_driver_transfer_scratch().is_none());
    assert!(DURABLE_OBSERVED.with(Cell::get));
    assert!(!DURABLE.with(Cell::get));
    assert!(!FAIL.with(Cell::get));
    let slot=native::reserve_start_driver_transfer_scratch().unwrap();
    assert!(slot.is_none());
    assert!(!DURABLE.with(Cell::get));
}
#[test]
fn every_inner_exit_restores_the_same_empty_cell_without_new_allocation() { unsafe {
    ABANDONED.store(0,Ordering::Relaxed); DROPPED.store(0,Ordering::Relaxed);
    let mut lp=LoopState::new(); let address=lp.address();
    let allocations=ALLOCATIONS.with(Cell::get);
    assert_eq!(native::syscall(&mut lp,&Event::PreludeExit,false),ControlFlow::Break(Turn::Exit));
    assert_eq!(lp.address(),address); assert!(lp.start_driver_transfer_scratch.as_ref().unwrap().is_none());
    assert_eq!(ABANDONED.load(Ordering::Relaxed),0);
    assert_eq!(DROPPED.load(Ordering::Relaxed),0);
    assert_eq!(native::syscall(&mut lp,&Event::RoutedExit,true),ControlFlow::Break(Turn::Exit));
    assert_eq!(lp.address(),address); assert!(lp.start_driver_transfer_scratch.as_ref().unwrap().is_none());
    assert_eq!(ABANDONED.load(Ordering::Relaxed),1);
    assert_eq!(DROPPED.load(Ordering::Relaxed),1);
    assert_eq!(LAST_OWNER.load(Ordering::Relaxed),99);
    assert_eq!(native::syscall(&mut lp,&Event::Complete,true),ControlFlow::Break(Turn::Next));
    assert_eq!(lp.address(),address); assert!(lp.start_driver_transfer_scratch.as_ref().unwrap().is_none());
    assert_eq!(ABANDONED.load(Ordering::Relaxed),1);
    assert_eq!(DROPPED.load(Ordering::Relaxed),2);
    assert_eq!(ALLOCATIONS.with(Cell::get),allocations);
} }
#[test]
fn a_checked_out_cell_cannot_be_reentered_or_reused() { unsafe {
    let mut lp=LoopState::new(); let address=lp.address();
    ABANDONED.store(0,Ordering::Relaxed); DROPPED.store(0,Ordering::Relaxed);
    assert_eq!(native::syscall(&mut lp,&Event::Reentrant,false),ControlFlow::Break(Turn::Exit));
    assert_eq!(lp.entered,1);
    assert_eq!(lp.exit.reason,b"syscall-start-driver-scratch-held");
    assert_eq!(lp.exit.stop,0x80000011);
    assert_eq!(lp.exit.stop_ssn,0x123);
    assert_eq!(lp.address(),address); assert!(lp.start_driver_transfer_scratch.as_ref().unwrap().is_none());
    assert_eq!(ABANDONED.load(Ordering::Relaxed),1);
    assert_eq!(DROPPED.load(Ordering::Relaxed),1);
} }
#[test]
fn unexpectedly_occupied_owner_remains_retained_without_route_entry() { unsafe {
    let mut lp=LoopState::new(); let address=lp.address();
    DROPPED.store(0,Ordering::Relaxed);
    *lp.start_driver_transfer_scratch.as_mut().unwrap().as_mut()=Some(PendingDriverStartTransfer::new(123));
    assert_eq!(native::syscall(&mut lp,&Event::Complete,false),ControlFlow::Break(Turn::Exit));
    assert_eq!(lp.entered,0); assert_eq!(lp.address(),address);
    assert_eq!(lp.start_driver_transfer_scratch.as_ref().unwrap().as_ref().as_ref().unwrap().token,123);
    assert_eq!(DROPPED.load(Ordering::Relaxed),0);
} }
"#;
