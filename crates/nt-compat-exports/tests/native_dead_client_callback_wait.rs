//! #1214: a process dies while win32k calls back into its windows. win32k is told that the
//! callback failed, goes on, and may have to wait before it is done. That wait keeps an owner,
//! and no other process loses its callbacks.
//!
//! The fixture compiles the production unwind and the capture of the wait.

const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const PENDING: &str =
    include_str!("../../../components/ntos-executive/src/win32k_pending_dispatch.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn item<'a>(source: &'a str, declaration: &str) -> &'a str {
    let at = source.find(declaration).unwrap_or_else(|| panic!("missing {declaration}"));
    &source[at..at + source[at..].find("\n}\n").expect("end of item") + 3]
}

#[test]
fn a_dead_clients_wait_is_owned_and_other_clients_keep_their_callbacks() {
    let source = format!("{SUPPORT}\n{}\n{}\n{}\n{CASES}",
        item(PENDING, "pub(crate) enum DispatcherWait {"),
        item(PENDING, "pub(super) unsafe fn capture_dispatcher_wait("),
        item(GLUE, "pub(crate) unsafe fn unwind_dead_client_user_callbacks("),
    ).replace("pub(super)", "pub(crate)");
    let directory = std::env::temp_dir().join(format!("nt-dead-client-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (input, binary) = (directory.join("fixture.rs"), directory.join("fixture"));
    std::fs::write(&input, source).unwrap();
    let compiled = std::process::Command::new(std::env::var("RUSTC").unwrap_or("rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = std::process::Command::new(&binary).arg("--test-threads=1").output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(ran.status.success(), "{}{}", String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr));
}

/// Every kind of wait takes its return target from the transfer, so none can ask a dead client
/// for a Reply.
#[test]
fn each_wait_admission_accepts_a_client_without_a_reply() {
    for admission in ["provider_wait_admit_with_transfer(", "lpc_wait_admit_with_transfer("] {
        let body = item(SERVICE, &format!("unsafe fn {admission}"));
        assert!(body.contains("= transfer.return_target(reply_cap) else {"), "{admission}");
        assert!(!body.contains("HostedReturnTarget::new("), "{admission}");
    }
    let target = item(SERVICE, "impl NestedWaitTransfer {");
    assert!(target.contains("Self::DeadClient { .. } => Ok(HostedReturnTarget::abandoned())"));
}

/// A parked service wait has a token of its own, above the one of the callback. win32k held the
/// user lock forever when the callback's token had to be the top one.
#[test]
fn the_service_wait_of_a_dead_client_lies_above_its_callback() {
    let admission = item(SERVICE, "unsafe fn service_wait_admit_with_transfer(");
    let (origin, rest) = admission.split_once("if pending.snapshot.callback_token").unwrap();
    assert!(origin.contains("NestedWaitTransfer::DeadClient { token } => token != 0,"));
    assert!(rest.contains("lanes.transfer_callback_to_service_wait_external_owned("));
}

/// The service can end before the next pass of the loop, and its end looks for the frame.
#[test]
fn the_service_wait_of_a_dead_client_is_admitted_at_once() {
    const RETENTION: &str =
        include_str!("../../../components/ntos-executive/src/service_callback_wait_retention.rs");
    let retain = item(RETENTION, "pub(crate) unsafe fn retain_dead_client_wait(");
    let (_, admission) = retain.split_once("let outcome = match wait.wait {").unwrap();
    let service = admission.find("CallbackWait::Service(pending) => service_wait_admit_with_transfer(");
    assert!(service.unwrap() < admission.find("_ => RetainedWaitAdmission::RefusedNoEffect").unwrap());
    assert!(admission.contains(".retain_reserved(wait, outcome);"));
}

const SUPPORT: &str = r##"
#![allow(static_mut_refs)]
use core::sync::atomic::{AtomicU64, Ordering};
use nt_user_callback::DispatchContext;
const COMPLETED_ARG_SNAPSHOT_BYTES: usize = 16;
static USER_CALLBACK_DEAD_CLIENTS: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_DEAD_CLIENT_UNWINDS: AtomicU64 = AtomicU64::new(0);
static USER_CALLBACK_DEAD_CLIENT_UNWIND_REDIRECTS: AtomicU64 = AtomicU64::new(0);
fn print_str(_: &[u8]) {} fn print_u64(_: u64) {} fn print_hex(_: u32) {}

mod nt_user_callback {
    #[derive(Clone, Copy, PartialEq, Debug)]
    pub struct CallbackHeader { pub api_index: u32, pub client_pi: u32, pub dispatch_id: u64 }
    #[derive(Clone, Copy)] pub struct CallbackCorrelation(pub u64);
    impl CallbackCorrelation {
        pub fn from_request(request: &CallbackHeader) -> Self { Self(request.dispatch_id) }
    }
    #[derive(Clone, Copy, PartialEq, Debug)] pub struct DispatchContext { pub dispatch_id: u64 }
    pub struct ClientThreadIdentity(pub u32);
    impl ClientThreadIdentity { pub fn new(pi: u32, _: u64, _: u64) -> Self { Self(pi) } }
}
mod nt_user_host { pub mod component_pump { pub enum CallbackResumeOrigin { Unwind } } }

#[derive(Clone, Copy)] struct Frame { request: nt_user_callback::CallbackHeader,
    dispatch: DispatchContext, token: u64 }
impl Frame {
    fn request(&self) -> &nt_user_callback::CallbackHeader { &self.request }
    fn dispatch_context(&self) -> &DispatchContext { &self.dispatch }
    fn is_redirected(&self) -> bool { true }
    fn external_token(&self) -> u64 { self.token }
    fn arg_snapshot_len(&self) -> u32 { 2 }
    fn arg_snapshot(&self) -> &[u8] { &[7, 8, 9] }
}
struct Active(Vec<Frame>);
impl Active {
    fn top_for_pi(&self, pi: u32) -> Option<&Frame> {
        self.0.iter().rev().find(|frame| frame.request.client_pi == pi) }
    fn top_for(&self, client: &nt_user_callback::ClientThreadIdentity) -> Option<&Frame> {
        self.top_for_pi(client.0) }
    fn pop(&mut self, correlation: nt_user_callback::CallbackCorrelation) -> Result<Frame, ()> {
        let at = self.0.iter().position(|f| f.dispatch.dispatch_id == correlation.0).ok_or(())?;
        Ok(self.0.remove(at)) }
    fn cancel_pending(&mut self, _: nt_user_callback::CallbackCorrelation) -> Result<Frame, ()> {
        unreachable!() }
    fn len(&self) -> usize { self.0.len() }
}
static mut USER_CALLBACK_ACTIVE: Active = Active(Vec::new());
static mut USER_CALLBACK_CONTINUATIONS: Vec<u64> = Vec::new();
static mut USER_CALLBACK_CURRENT_DISPATCH: DispatchContext = DispatchContext { dispatch_id: 0 };
/// Dispatches whose lane still runs or waits.
static mut BUSY: Vec<u64> = Vec::new();
static mut WAITS: Vec<u64> = Vec::new();
/// Dispatches whose lane is lent to a nested provider when the callback fails.
static mut LENT: Vec<u64> = Vec::new();
/// Dispatches that wait for one of their own services when the callback fails.
static mut SERVED: Vec<u64> = Vec::new();
static mut EVENTS: Vec<String> = Vec::new();
fn event(text: String) { unsafe { EVENTS.push(text) } }

#[derive(Clone, Copy, Debug, PartialEq)] struct Win32kClientContext(u32);
#[derive(Clone, Copy)] struct Client { pi: u32, tid: u64, badge: u64 }
fn callback_client_from_frame(request: nt_user_callback::CallbackHeader, _: Frame) -> Option<Client> {
    Some(Client { pi: request.client_pi, tid: 1, badge: 1 }) }
fn win32k_client_context_from_callback_client(client: Client) -> Win32kClientContext {
    Win32kClientContext(client.pi) }
unsafe fn callback_frame_can_resume(frame: &Frame) -> bool {
    !BUSY.contains(&frame.dispatch.dispatch_id) }
unsafe fn reacquire_parked_callback_page(_: DispatchContext, _: Win32kClientContext, _: &[u8]) -> bool { true }
unsafe fn park_callback_suspended_page(_: DispatchContext, _: Win32kClientContext) {}
#[derive(Clone, Copy)] struct Claim;
unsafe fn reserve_callback_resume(_: Frame) -> Option<Claim> { Some(Claim) }
unsafe fn transfer_popped_callback_resume(_: Claim, _: Frame) -> bool { true }
unsafe fn callback_resume_refusal_retained(_: Claim) -> bool { false }
unsafe fn finish_callback_resume(_: Claim) -> bool { true }
unsafe fn write_callback_failure_reply(request: nt_user_callback::CallbackHeader, status: i32) {
    event(format!("fail {} {:08x}", request.dispatch_id, status)) }
unsafe fn unwind_controlled_callback(_: nt_user_callback::CallbackHeader) -> bool { true }
unsafe fn restore_client_callback_window(_: Frame) {}
unsafe fn abort_controlled_user_callbacks() { event("abort all".into()) }
unsafe fn unwind_controlled_dispatch(request: nt_user_callback::CallbackHeader) -> bool {
    USER_CALLBACK_CONTINUATIONS.retain(|id| *id != request.dispatch_id);
    event(format!("done {}", request.dispatch_id)); true }
unsafe fn release_dispatch_output_stage(dispatch: DispatchContext) {
    event(format!("release {}", dispatch.dispatch_id)) }
mod spawn_hosts {
    pub struct PumpResult { pub completed: bool, pub callback_suspended: bool, pub status: i32,
        pub lpc_wait_suspended: bool, pub provider_wait_capture_refusal: Option<()>, pub wait: Option<u64>,
        pub service_wait_yield: Option<u64>, pub nested_restore_yield: Option<()>, pub nested_restore_quarantined: Option<()> }
    impl PumpResult { pub fn provider_wait_request(&self) -> Option<u64> { self.wait } }
}
unsafe fn resume_suspended_user_callback_component(request: nt_user_callback::CallbackHeader,
    _: Client, _: u64, _: nt_user_host::component_pump::CallbackResumeOrigin, _: Claim)
    -> spawn_hosts::PumpResult
{
    let waits = WAITS.contains(&request.dispatch_id);
    let lent = LENT.contains(&request.dispatch_id);
    let serves = SERVED.contains(&request.dispatch_id);
    if waits || lent || serves { BUSY.push(request.dispatch_id); }
    spawn_hosts::PumpResult { completed: !waits && !lent && !serves, callback_suspended: false,
        service_wait_yield: serves.then_some(request.dispatch_id),
        nested_restore_yield: lent.then_some(()), nested_restore_quarantined: None,
        status: if waits || lent { 0x103 } else { 0 }, lpc_wait_suspended: false,
        provider_wait_capture_refusal: None, wait: waits.then_some(request.dispatch_id) }
}
#[derive(Clone, Copy)] struct PendingProviderWaitDispatch { request: u64, dispatch: DispatchContext,
    client: Win32kClientContext, shared_resume: Option<()>, nested_user_callback: bool,
    arg_snapshot_len: u32, arg_snapshot: [u8; COMPLETED_ARG_SNAPSHOT_BYTES] }
#[derive(Clone, Copy)] struct PendingLpcWaitDispatch;
#[derive(Clone, Copy)] enum DirectSourcePageRestore { None }
#[derive(Clone, Copy)] struct Snapshot { dispatch: DispatchContext, token: u64 }
#[derive(Clone, Copy)] struct PendingServiceWaitDispatch { direct_page_restore: DirectSourcePageRestore,
    yielded: u64, snapshot: Snapshot }
unsafe fn capture_callback_pump(_: &spawn_hosts::PumpResult, dispatch: DispatchContext,
    _: Win32kClientContext, token: u64, _: u32, _: [u8; COMPLETED_ARG_SNAPSHOT_BYTES]) -> Snapshot {
    Snapshot { dispatch, token } }
#[derive(Clone, Copy)] struct PendingNestedRestoreDispatch { dispatch: DispatchContext, token: u64,
    nested: bool }
unsafe fn capture_callback_nested_restore(_: &spawn_hosts::PumpResult, dispatch: DispatchContext,
    _: Win32kClientContext, token: u64, nested: bool, _: u32,
    _: [u8; COMPLETED_ARG_SNAPSHOT_BYTES]) -> PendingNestedRestoreDispatch {
    PendingNestedRestoreDispatch { dispatch, token, nested } }
unsafe fn try_capture_exact_shared_resume_snapshot(_: DispatchContext, _: Win32kClientContext) -> Option<()> { Some(()) }
unsafe fn capture_lpc_wait_repark(_: DispatchContext, _: Win32kClientContext, _: bool, _: u32,
    _: [u8; COMPLETED_ARG_SNAPSHOT_BYTES]) -> Option<PendingLpcWaitDispatch> { None }
mod service_sec_image {
    pub struct Record;
    pub static mut ROOM: bool = true;
    pub unsafe fn reserve_wait_record() -> Option<Record> { ROOM.then_some(Record) }
    pub unsafe fn retain_dead_client_wait(wait: crate::DispatcherWait, token: u64, _: Record) {
        let wait = match wait {
            crate::DispatcherWait::Provider(wait) => wait,
            crate::DispatcherWait::NestedRestore(wait) => {
                assert_eq!(wait.token, token);
                return crate::event(format!("lent {} token {token} nested {}",
                    wait.dispatch.dispatch_id, wait.nested));
            }
            crate::DispatcherWait::Service(wait) => {
                assert_eq!((wait.snapshot.token, wait.yielded), (token, wait.snapshot.dispatch.dispatch_id));
                return crate::event(format!("serve {} token {token}", wait.yielded));
            }
            _ => panic!("another wait"),
        };
        crate::event(format!("keep {} token {token} nested {} args {:?}", wait.dispatch.dispatch_id,
            wait.nested_user_callback, &wait.arg_snapshot[..wait.arg_snapshot_len as usize]));
    }
}
"##;

const CASES: &str = r##"
unsafe fn world(frames: &[(u32, u64)], waits: &[u64]) {
    USER_CALLBACK_ACTIVE = Active(frames.iter().map(|&(client_pi, dispatch_id)| Frame {
        request: nt_user_callback::CallbackHeader { api_index: 0, client_pi, dispatch_id },
        dispatch: DispatchContext { dispatch_id }, token: dispatch_id * 100 }).collect());
    USER_CALLBACK_CONTINUATIONS = frames.iter().map(|frame| frame.1).collect();
    WAITS = waits.to_vec(); LENT.clear(); SERVED.clear(); BUSY.clear(); EVENTS.clear();
    service_sec_image::ROOM = true;
}
unsafe fn events() -> Vec<String> { core::mem::take(&mut EVENTS) }

#[test]
fn the_wait_is_kept_and_the_outer_frame_follows_it() { unsafe {
    // Explorer's two nested callbacks, and one of a live process between them.
    world(&[(23, 1), (9, 5), (23, 2)], &[2]);
    assert_eq!(unwind_dead_client_user_callbacks(23), 1);
    assert_eq!(events(), ["fail 2 c000004b", "keep 2 token 200 nested true args [7, 8]"]);
    assert_eq!(USER_CALLBACK_CONTINUATIONS, [1, 5, 2], "the waiting dispatch is not over");

    // The wait ended: its terminal completed dispatch 2, and termination looks again.
    BUSY.clear();
    USER_CALLBACK_CONTINUATIONS.retain(|id| *id != 2);
    assert_eq!(unwind_dead_client_user_callbacks(23), 1);
    assert_eq!(events(), ["fail 1 c000004b", "release 1", "done 1"]);
    assert_eq!(USER_CALLBACK_CONTINUATIONS, [5], "the live process keeps its callback");
    assert_eq!(unwind_dead_client_user_callbacks(23), 0);
} }

#[test]
fn a_lent_lane_is_kept_like_a_wait() { unsafe {
    world(&[(23, 1), (23, 2)], &[]);
    LENT = vec![2];
    assert_eq!(unwind_dead_client_user_callbacks(23), 1);
    assert_eq!(events(), ["fail 2 c000004b", "lent 2 token 200 nested true"]);
    assert_eq!(USER_CALLBACK_CONTINUATIONS, [1, 2]);
    BUSY.clear(); LENT.clear();
    USER_CALLBACK_CONTINUATIONS.retain(|id| *id != 2);
    assert_eq!(unwind_dead_client_user_callbacks(23), 1);
    assert_eq!(events(), ["fail 1 c000004b", "release 1", "done 1"]);
} }

#[test]
fn a_service_of_the_unwound_call_keeps_it() { unsafe {
    world(&[(23, 1)], &[]);
    SERVED = vec![1];
    assert_eq!(unwind_dead_client_user_callbacks(23), 1);
    assert_eq!(events(), ["fail 1 c000004b", "serve 1 token 100"]);
} }

#[test]
fn nothing_is_failed_without_room_to_keep_its_wait() { unsafe {
    world(&[(23, 1)], &[1]);
    service_sec_image::ROOM = false;
    assert_eq!(unwind_dead_client_user_callbacks(23), 0);
    assert!(events().is_empty() && USER_CALLBACK_ACTIVE.len() == 1);
    service_sec_image::ROOM = true;
    assert_eq!(unwind_dead_client_user_callbacks(23), 1);
} }
"##;
