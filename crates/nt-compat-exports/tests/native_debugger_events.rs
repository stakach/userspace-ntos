//! What a debugger gets (#1491), and what is special in a 32-bit process (#1480): the codes of 32-bit
//! breakpoints, and the mark in both PEBs that makes each loader stop once before the program starts.

mod compiled_module;

use syn::visit::Visit;

#[derive(Default)]
struct Names(Vec<String>);

impl<'ast> Visit<'ast> for Names {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        self.0.push(ident.to_string());
    }
}

impl Names {
    fn position(&self, name: &str) -> usize {
        self.0.iter().position(|found| found == name).unwrap_or_else(|| panic!("no {name}"))
    }
}

/// The names in the body of the only function or method `name`, in source order.
fn names(source: &str, name: &str) -> Names {
    struct Find<'a>(&'a str, Vec<Names>);
    impl<'ast> Visit<'ast> for Find<'_> {
        fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
            if function.sig.ident == self.0 {
                self.1.push(Names::default());
                self.1.last_mut().unwrap().visit_block(&function.block);
            }
        }
        fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
            if function.sig.ident == self.0 {
                self.1.push(Names::default());
                self.1.last_mut().unwrap().visit_block(&function.block);
            }
        }
    }
    let mut found = Find(name, Vec::new());
    found.visit_file(&syn::parse_file(source).unwrap());
    assert_eq!(found.1.len(), 1, "one {name}");
    found.1.pop().unwrap()
}

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");

#[test]
fn an_exception_of_32_bit_code_is_reported_as_one() {
    let forward = names(HANDLER, "dbgk_forward_exception");
    let debugged = forward.position("is_process_being_debugged");
    let code32 = forward.position("thread_runs_32_bit_code");
    assert!(debugged < code32, "a process without a debugger is not asked");
    assert!(code32 < forward.position("raised_by_32_bit_code"));
    assert!(forward.position("raised_by_32_bit_code") < forward.position("report_exception"));
    names(HANDLER, "thread_runs_32_bit_code").position("CODE32_FLAG");
}

#[test]
fn both_pebs_say_that_the_process_is_debugged() {
    let mark = names(HANDLER, "dbgk_mark_process_peb");
    mark.position("PEB_BEING_DEBUGGED_OFFSET");
    mark.position("peb32");
    mark.position("PEB32_BEING_DEBUGGED_OFFSET");
}

#[test]
fn each_loader_stops_for_the_debugger_before_the_program_starts() {
    let native = names(include_str!("../../nt-ntdll-dll/src/on_target.rs"), "ldrp_drive");
    let stop = native.position("stop_for_debugger");
    assert!(native.position("initialize_process_static_tls") < stop);
    assert!(stop < native.position("run_process_attach"));
    assert!(native.position("is_wow64") < stop, "a WOW64 process stops after wow64.dll is ready");
    let wow64 = names(include_str!("../../nt-ntdll-dll/src/wow64_process.rs"), "initialize");
    assert!(wow64.position("load_wow64_dll") < wow64.position("stop_for_debugger"));
    // The hook uses wow64cpu.dll, which is loaded when the thread enters 32-bit code.
    assert!(wow64.position("stop_for_debugger") < wow64.position("PREPARE_FOR_EXCEPTION"));
}

const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");

/// `KiRaiseException` loads the context first, so the debugger sees it and the thread goes on there.
#[test]
fn a_raised_exception_starts_from_the_given_context() {
    let raise = names(HANDLER, "nt_raise_exception");
    let load = raise.position("replace_waiting");
    assert!(raise.position("captured_continuation") < load);
    assert!(load < raise.position("dbgk_forward_exception"));
    assert!(raise.position("dbgk_forward_exception") < raise.position("dispatch_of_raised"));
    assert!(raise.position("dispatch_of_raised") < raise.position("terminate_process_for_exception"));
}

#[test]
fn a_software_exception_reaches_the_debugger_before_the_handlers() {
    let raise = names(
        include_str!("../../nt-ntdll-dll/src/seh.rs"),
        "rtl_raise_exception_with_caller",
    );
    assert!(raise.position("is_debugged") < raise.position("nt_raise_exception"));
    assert!(raise.position("nt_raise_exception") < raise.position("rtl_dispatch_exception"));
}

/// The block takes the thread's own record, not the one with the code for the debugger.
#[test]
fn a_blocked_reporter_keeps_its_exception() {
    let forward = names(HANDLER, "dbgk_forward_exception");
    let kept = forward.position("dbgk_reported_exception");
    assert!(kept < forward.position("raised_by_32_bit_code"));
    names(HANDLER, "dbgk_block_reporter").position("dbgk_reported_exception");
}

#[test]
fn a_declined_exception_goes_to_the_thread_also_when_the_debugger_goes_away() {
    let wake = names(HANDLER, "dbgk_wake_target");
    assert!(wake.position("DispatchException") < wake.position("raise_parked_exception"));
    assert!(wake.position("EndProcess") < wake.position("terminate"));
    let release = names(HANDLER, "dbgk_release_blocked_reporters");
    assert!(release.position("dbgk_wake_target") < release.position("DBG_EXCEPTION_NOT_HANDLED"));
}

#[test]
fn the_end_of_a_debugger_wait_takes_the_event_and_the_reply_follows_it() {
    let select = names(MAIN, "object_waiter_select_ready");
    assert!(select.position("take") < select.position("select"));
    let send = names(
        include_str!("../../../components/ntos-executive/src/object_wait_reply.rs"),
        "send",
    );
    assert!(send.position("publish") < send.position("reply_parked_syscall"));
}

#[test]
fn closing_the_object_ends_its_debuggees_and_its_waits() {
    let object = include_str!("../../../components/ntos-executive/src/exec_debug_object.rs");
    let close = names(object, "close_last_debug_object_handle");
    assert!(close.position("destroy_debug_object") < close.0.len());
    assert_eq!(close.0.iter().filter(|name| *name == "wake_debug_event_waiters").count(), 2);
    let end = names(HANDLER, "dbgk_end_debuggees");
    assert!(end.position("kill_process_on_exit") < end.position("terminate"));
}

#[test]
fn a_waiting_debugger_gets_the_event_or_goes_on_waiting() {
    compiled_module::run(
        "debug-event-wait",
        &[],
        WAIT_SUPPORT,
        include_str!("../../../components/ntos-executive/src/debug_event_wait.rs"),
        WAIT_CASES,
    );
}

const WAIT_SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
static DBGK_WAITS_SERVED: AtomicU64 = AtomicU64::new(0);
mod nt_process {
    pub type ProcessId = u32;
    pub const STATUS_SUCCESS: u32 = 0;
    pub mod dbgk {
        pub type DebugObjectId = u32;
        pub const DBGUI_WAIT_STATE_CHANGE_SIZE: usize = 0xb8;
        pub const STATUS_DEBUGGER_INACTIVE: u32 = 0xC000_0354;
    }
}
mod nt_address_space {
    pub mod copy {
        #[derive(Clone, Copy)]
        pub enum MemoryCopyFailure { UserFault(u32), Retry(u32) }
        impl MemoryCopyFailure {
            pub fn status(self) -> u32 { match self { Self::UserFault(s) | Self::Retry(s) => s } }
        }
    }
}
pub struct WaitResult { pub state_change: [u8; 0xb8] }
pub struct Manager { pub object: Option<u32>, pub events: Vec<u8> }
impl Manager {
    fn debug_object(&self, id: u32) -> Option<u32> { self.object.filter(|&object| object == id) }
    fn wait_for_debug_event(&mut self, _: u32, pid: u32) -> Result<Option<WaitResult>, u32> {
        assert_eq!(pid, 9);
        Ok((!self.events.is_empty())
            .then(|| WaitResult { state_change: [self.events.remove(0); 0xb8] }))
    }
}
pub struct ExecNtHandler {
    pub pm: Manager,
    pub synced: u32,
    pub failure: Option<nt_address_space::copy::MemoryCopyFailure>,
    pub written: Option<(usize, u64, u8)>,
}
impl ExecNtHandler {
    fn sync_debug_object_signal(&mut self, _: u32) { self.synced += 1; }
    unsafe fn process_memory_write_checked(&mut self, pi: usize, va: u64, bytes: &[u8])
        -> Result<(), nt_address_space::copy::MemoryCopyFailure>
    {
        assert_eq!(bytes.len(), 0xb8);
        if let Some(failure) = self.failure { return Err(failure); }
        self.written = Some((pi, va, bytes[0]));
        Ok(())
    }
}
"#;

const WAIT_CASES: &str = r#"
use module::DebugEventWait;
use nt_address_space::copy::MemoryCopyFailure;
fn handler(object: Option<u32>, events: &[u8]) -> ExecNtHandler {
    ExecNtHandler { pm: Manager { object, events: events.to_vec() }, synced: 0, failure: None, written: None }
}

#[test]
fn one_event_ends_one_of_two_waits() {
    let mut handler = handler(Some(3), &[0x11]);
    let mut first = DebugEventWait::new(3, 0x5000);
    let mut second = DebugEventWait::new(3, 0x6000);
    assert_eq!(first.take(&mut handler, 9), Some(0));
    assert_eq!(second.take(&mut handler, 9), None);
    assert_eq!(handler.synced, 2);
    assert_eq!(unsafe { first.publish(&mut handler, 4, 0) }, Ok(0));
    assert_eq!(handler.written, Some((4, 0x5000, 0x11)));
}

#[test]
fn a_closed_object_ends_the_wait() {
    let mut handler = handler(None, &[0x11]);
    let mut wait = DebugEventWait::new(3, 0x5000);
    assert_eq!(wait.take(&mut handler, 9), Some(0xC000_0354));
    assert_eq!(unsafe { wait.publish(&mut handler, 4, 0xC000_0354) }, Ok(0xC000_0354));
    assert_eq!(handler.written, None);
}

#[test]
fn a_timeout_writes_nothing() {
    let mut handler = handler(Some(3), &[]);
    assert_eq!(unsafe { DebugEventWait::new(3, 0x5000).publish(&mut handler, 4, 0x102) }, Ok(0x102));
    assert_eq!(handler.written, None);
}

#[test]
fn busy_memory_keeps_the_event_and_bad_memory_is_the_status() {
    let mut handler = handler(Some(3), &[0x22]);
    let mut wait = DebugEventWait::new(3, 0x5000);
    assert_eq!(wait.take(&mut handler, 9), Some(0));
    handler.failure = Some(MemoryCopyFailure::Retry(0x8000_0011));
    assert_eq!(unsafe { wait.publish(&mut handler, 4, 0) }, Err(0x8000_0011));
    handler.failure = Some(MemoryCopyFailure::UserFault(0xC000_0005));
    assert_eq!(unsafe { wait.publish(&mut handler, 4, 0) }, Ok(0xC000_0005));
    handler.failure = None;
    assert_eq!(unsafe { wait.publish(&mut handler, 4, 0) }, Ok(0));
    assert_eq!(handler.written, Some((4, 0x5000, 0x22)));
}
"#;
