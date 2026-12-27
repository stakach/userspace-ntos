//! #779. The physical service Reply can run the provider before the root's next
//! instruction. Exercise the real packet publication, wake and page handoff with
//! an immediate provider return. A late page restore erases that return.

use std::process::Command;

const SOURCE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_kernel_win32k_source_ioctl.rs");

fn section(start: &str, end: &str) -> &'static str {
    let source = &SOURCE[SOURCE.find(start).expect(start)..];
    source.split_once(end).expect(end).0
}

#[test]
fn direct_inline_wake_preserves_an_immediate_handler_return() {
    let fixture = HARNESS
        .replace(
            "/* publish */",
            section(
                "    unsafe fn publish_reply(",
                "    unsafe fn capture_output(",
            ),
        )
        .replace(
            "/* inline */",
            section(
                "        if self.pending && !self.reply_entered {",
                "        if self.pending && !self.origin_armed",
            ),
        )
        .replace(
            "/* finish */",
            section(
                "        if direct && !self.pending && self.terminal_ack_receipt.is_some()",
                "\n    }\n}",
            ),
        )
        .replace(
            "/* drive */",
            section(
                "    let mut done = if work.awaiting_page_handoff",
                "    let progressed = done || before",
            ),
        );
    let directory = std::env::temp_dir().join(format!("nt-source-inline-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&input, fixture).unwrap();
    let compile = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings", "--test"])
        .arg(input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    let result = if compile.status.success() {
        Command::new(binary)
            .arg("--test-threads=1")
            .output()
            .unwrap()
    } else {
        compile
    };
    std::fs::remove_dir_all(directory).unwrap();
    assert!(
        result.status.success(),
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

const HARNESS: &str = r#"
use std::cell::RefCell;
const STATUS_PENDING: i32 = 259;
#[derive(Default)]
struct Probe {
    busy: bool, fenced: bool, ack: bool, pool_busy: bool, stopped: bool, binding_unavailable: bool,
    copies: usize, restores: usize, wakes: usize, page: u64, page_at_wake: u64,
    receipt: Option<[u64; 4]>,
}
thread_local! { static PROBE: RefCell<Probe> = RefCell::default(); }
fn probe<R>(f: impl FnOnce(&mut Probe) -> R) -> R { PROBE.with(|p| f(&mut p.borrow_mut())) }
mod wire {
    pub fn completion_output_len(_:u32, _:u32, _:u64, _:u32) -> usize { 0 }
    pub fn publish_pending(_: &mut Vec<u8>, _: u64) -> Result<(), ()> { Ok(()) }
    pub fn publish_inline_terminal(_: &mut Vec<u8>, _:u64, _:u32, _:u64, _: &[u8]) -> Result<(), ()> { Ok(()) }
}
mod win32k_subsystem {
    pub enum RootPoolError { BusyNoEffect, InvalidIdentity, Indeterminate }
    pub fn try_publish_root_provider_pool_packet(_: u64, _: &[u8]) -> Result<(), RootPoolError> {
        crate::probe(|p| {
            if p.pool_busy { return Err(RootPoolError::BusyNoEffect); }
            p.copies += 1;
            Ok(())
        })
    }
}
mod runtime {
    pub fn retained_service_owner_stopped(_:u64, _:u64, _:u64, _:u64) -> bool { crate::probe(|p| p.stopped) }
    pub struct Prepared([u64; 4]);
    pub fn prepare_direct_service_reply(route:u64, dispatch:u64, reply:u64, token:u64)
        -> Option<Prepared>
    {
        crate::probe(|p| (!p.binding_unavailable).then_some(Prepared([route, dispatch, reply, token])))
    }
    pub fn wake_prepared_service(prepared: Prepared, status: i32) {
        let [route, dispatch, reply, token] = prepared.0;
        wake_service(route, dispatch, reply, token, status);
    }
    pub fn wake_service(route:u64, dispatch:u64, reply:u64, token:u64, status:i32) {
        assert_eq!((route, dispatch, reply, token), (42, 458488, 82159, 8577));
        crate::probe(|p| {
            if p.binding_unavailable { return; } // The binding query refused before native Reply.
            assert_eq!(p.copies, 1);
            p.wakes += 1;
            p.page_at_wake = p.page;
            p.receipt = Some([p.page, dispatch, reply, status as u64]);
        });
    }
    pub fn reconcile_retained_service_reply(_:u64, _:u64, _:u64, _:u64) -> Result<bool, ()> {
        Ok(crate::probe(|p| p.ack))
    }
}
struct Ack;
struct DirectIoctlTerminal { key: u64, ack: Ack }
impl DirectIoctlTerminal { fn into_ack(self) -> Ack { self.ack } }
mod service_sec_image { pub mod direct_source_page {
    use crate::*;
    pub enum DirectSourcePageHandoff { Applied, Retry(DirectIoctlTerminal), Fenced(DirectIoctlTerminal) }
    pub fn settle_direct_source_ioctl_terminal(s: DirectIoctlTerminal) -> DirectSourcePageHandoff {
        use DirectSourcePageHandoff::*;
        probe(|p| {
            if p.busy { return Retry(s); }
            if p.fenced { return Fenced(s); }
            p.restores += 1;
            p.page = s.key;
            p.receipt = None;
            Applied
        })
    }
}}
#[derive(Default)]
struct Work {
    packet_prepared: bool, packet: Vec<u8>, packet_lease: Option<u64>, output: Vec<u8>,
    code: u32, output_capacity: u32, terminal: Option<(u32, u64)>,
    route: u64, dispatch: u64, reply: u64, token: u64, pending: bool, reply_entered: bool,
    reply_acked: bool, terminal_ack_receipt: Option<Ack>, kernel_job_owner: Option<u64>,
    terminal_acknowledged: bool, resources_committed: bool, discarding: bool,
    cancellation_terminal: bool, indeterminate: bool, awaiting_page_handoff: bool,
}
impl Work {
    fn new() -> Self {
        Self { route: 42, dispatch: 458488, reply: 82159, token: 8577, packet_lease: Some(1),
            terminal: Some((0, 0)), terminal_ack_receipt: Some(Ack), terminal_acknowledged: true,
            resources_committed: true, ..Self::default() }
    }
    fn nested_terminal_key(&self) -> Option<u64> { Some(40422) }
    fn capture_output(&self) -> bool { true }
    fn deliver_terminal(&self) -> bool { true }
    fn accept_terminal_ack(&self) -> bool { true }
    fn commit_terminal(&self, _: ()) -> bool { true }
    fn retire(&self) -> bool { assert!(self.reply_acked); true }
    /* publish */
    unsafe fn advance(&mut self, handler: (), direct: bool, _hold_inline_terminal: bool) -> bool {
        if self.indeterminate { return false; }
        /* inline */
        if self.pending && self.terminal.is_none() { return false; }
        /* finish */
    }
}
fn drive(work: &mut Work) -> bool {
    unsafe {
        let handler = ();
        let hold_inline_terminal = false;
        /* drive */
        done
    }
}

#[test]
fn immediate_provider_return_survives_until_retirement() {
    let mut work = Work::new();
    assert!(!drive(&mut work));
    assert!(!drive(&mut work));
    probe(|p| p.ack = true);
    assert!(drive(&mut work));
    probe(|p| {
        assert_eq!(p.page_at_wake, 40422, "provider ran before its page was restored");
        assert_eq!(p.receipt, Some([40422, 458488, 82159, 0]));
        assert_eq!((p.copies, p.restores, p.wakes), (1, 1, 1));
    });
}

#[test]
fn busy_and_fenced_claims_do_not_wake_or_republish() {
    let mut work = Work::new();
    probe(|p| { p.pool_busy = true; p.busy = true; });
    assert!(!drive(&mut work));
    probe(|p| { assert_eq!((p.restores, p.wakes), (0, 0)); p.pool_busy = false; });
    for _ in 0..2 { assert!(!drive(&mut work)); }
    assert!(work.terminal_ack_receipt.is_some() && !work.reply_entered);
    probe(|p| { assert_eq!(p.wakes, 0); p.busy = false; p.fenced = true; });
    assert!(!drive(&mut work));
    assert!(work.indeterminate && work.terminal_ack_receipt.is_some());
    probe(|p| p.fenced = false);
    assert!(!drive(&mut work));
    probe(|p| assert_eq!((p.copies, p.restores, p.wakes), (1, 0, 0)));
}

#[test]
fn retry_uses_the_original_packet_and_wakes_once() {
    let mut work = Work::new();
    probe(|p| p.busy = true);
    assert!(!drive(&mut work));
    probe(|p| { assert_eq!(p.wakes, 0); p.busy = false; });
    assert!(!drive(&mut work));
    probe(|p| p.ack = true);
    assert!(drive(&mut work));
    probe(|p| assert_eq!((p.copies, p.restores, p.wakes), (1, 1, 1)));
}

#[test]
fn stopped_provider_cannot_be_woken_on_a_busy_retry() {
    let mut work = Work::new();
    probe(|p| p.busy = true);
    assert!(!drive(&mut work));
    probe(|p| { p.stopped = true; p.busy = false; });
    assert!(!drive(&mut work));
    assert!(work.terminal_ack_receipt.is_some());
    probe(|p| assert_eq!((p.restores, p.wakes), (0, 0)));
}

#[test]
fn retryable_binding_query_does_not_take_the_shared_page() {
    let mut work = Work::new();
    probe(|p| p.binding_unavailable = true);
    assert!(!drive(&mut work));
    probe(|p| {
        assert_eq!((p.copies, p.restores, p.wakes), (1, 0, 0));
        p.binding_unavailable = false;
    });
    assert!(work.terminal_ack_receipt.is_some() && !work.reply_entered);
    assert!(!drive(&mut work));
    probe(|p| p.ack = true);
    assert!(drive(&mut work));
    probe(|p| assert_eq!((p.copies, p.restores, p.wakes), (1, 1, 1)));
}

#[test]
fn pending_nested_and_kernel_job_keep_their_own_checkpoint() {
    for (pending, direct, kernel_job_owner) in [(true, true, None), (false, false, None), (false, true, Some(7))] {
        probe(|p| *p = Probe::default());
        let mut work = Work { pending, kernel_job_owner, ..Work::new() };
        if pending {
            work.terminal = None;
            work.resources_committed = false;
            work.terminal_acknowledged = false;
            work.terminal_ack_receipt = None;
        }
        if direct { assert!(!drive(&mut work)); }
        else { assert!(!unsafe { work.advance((), false, false) }); }
        probe(|p| assert_eq!((p.restores, p.wakes), (0, 1)));
        assert_eq!(work.terminal_ack_receipt.is_some(), !pending);
    }
}

/// #1308. The Reply of a pending request let its caller go on and take its own page back, so
/// the later completion finds no parked page.
#[test]
fn a_request_that_was_left_pending_owes_its_caller_no_page() {
    let mut work = Work { pending: true, terminal: None, terminal_ack_receipt: None,
        terminal_acknowledged: false, resources_committed: false, ..Work::new() };
    assert!(!drive(&mut work));
    probe(|p| { assert_eq!((p.restores, p.wakes), (0, 1)); p.ack = true; p.fenced = true; });
    assert!(!drive(&mut work));
    assert!(work.reply_acked && !work.awaiting_page_handoff);
    work.terminal = Some((0, 0));
    work.terminal_ack_receipt = Some(Ack);
    work.terminal_acknowledged = true;
    work.resources_committed = true;
    let retired = drive(&mut work) || drive(&mut work);
    assert!(!work.indeterminate, "a finished request became uncertain");
    assert!(retired);
    probe(|p| assert_eq!((p.restores, p.wakes), (0, 1)));
}
"#;
