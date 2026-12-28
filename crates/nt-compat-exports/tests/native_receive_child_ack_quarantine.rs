//! A refused Receive-child ACK is contained instead of stopping the root (#727 7d).
//!
//! A selected Receive child's fault is serviced and its ACK is refused before any effect (for
//! example, its thread's binding retired first), or the send is indeterminate. The root
//! quarantines the child's Reply first (the Reply-slot rule: that Reply is never passed to
//! another receive), then quarantines the child's settlement with its parked parent, then
//! receives again with a fresh slot. The child no longer owns the loop, so the root admits
//! other work. A child the root cannot quarantine (for example, one whose ACK was
//! acknowledged) is still served by nothing: the root stops under a named receipt.
//!
//! The fixture compiles the production `receive_after_reply` and `receive_waiting` from
//! `executive_ingress.rs` against a world where exactly that child is pending.

use std::process::Command;

const INGRESS: &str = include_str!("../../../components/ntos-executive/src/executive_ingress.rs");

/// One item, from its attributes to its closing brace.
fn item(source: &str, declaration: &str) -> String {
    let found = source.find(declaration).unwrap_or_else(|| panic!("`{declaration}`"));
    let mut start = source[..found].rfind('\n').map_or(0, |at| at + 1);
    while let Some(above) = source[..start.saturating_sub(1)].rfind('\n') {
        let line = source[above + 1..start - 1].trim_start();
        if !(line.starts_with("///") || line.starts_with("#[")) {
            break;
        }
        start = above + 1;
    }
    let end = source[start..].find("\n}\n").expect("end of item") + start + 3;
    source[start..end].to_owned()
}

const WORLD: &str = r##"
#![allow(dead_code, unused)]
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};

pub const CHILD_REPLY: u64 = 0x40;
pub static REPLY_MAIN_SLOT: AtomicU64 = AtomicU64::new(CHILD_REPLY);
pub const ROOT_THREAD_CAP: u64 = 1;

thread_local! {
    /// The selected Receive child is delivered and not acknowledged.
    pub static CHILD_PENDING: Cell<bool> = const { Cell::new(true) };
    pub static BLOCKING_RECEIVES: Cell<u32> = const { Cell::new(0) };
    pub static DRIVER_THREAD_CALLS: Cell<u64> = const { Cell::new(0) };
    pub static HELD_ZW_OWNER: Cell<bool> = const { Cell::new(false) };
    pub static ADD_DEVICE_TURN: Cell<bool> = const { Cell::new(false) };
    pub static READY_ZW_TOKEN: Cell<Option<u64>> = const { Cell::new(None) };
    pub static NEXT_ZW_CALL: Cell<Option<u64>> = const { Cell::new(None) };
    pub static WAITING_PARENT: Cell<bool> = const { Cell::new(false) };
    pub static EXPECTED_ZW_SCOPE: Cell<Option<ReceiveScope>> = const { Cell::new(None) };
    pub static PARENTLESS_AUTONOMOUS_FENCED: Cell<bool> = const { Cell::new(false) };
    /// Whether the child's ACK was sent and acknowledged (C1): such a child is not quarantined.
    pub static ACK_ACKNOWLEDGED: Cell<bool> = const { Cell::new(false) };
    /// The slot the root held when it quarantined the child's settlement.
    pub static QUARANTINED_AT_SLOT: Cell<Option<u64>> = const { Cell::new(None) };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause { AckNotSent }
impl Cause {
    pub const fn name(self) -> &'static [u8] { b"ack-not-sent" }
}

thread_local! {
    pub static OUT: std::cell::RefCell<String> = std::cell::RefCell::new(String::new());
}
pub fn print_str(bytes: &[u8]) {
    OUT.with(|out| out.borrow_mut().push_str(&String::from_utf8_lossy(bytes)));
}
pub fn print_u64(value: u64) {
    print_str(value.to_string().as_bytes());
}

pub struct Gate;
impl Gate {
    pub fn admits_unrelated_work(&self) -> bool { true }
}
pub static mut HANDOFF_GATE: Gate = Gate;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiveScope { Isolated, OrdinaryExecutor, HeldExecutor, FileEntryZwWait(u64), QueuedZwWait(u64), QueuedFileEntryZwWait { claim: u64, file:u64, queued:Option<u64> } }
pub enum AutonomousServiceProgress { Idle, Progressed, RootContained, RootRetained, RootFenced }
pub fn ordinary_autonomous_retirement_scope() -> bool { false }

#[derive(Debug)]
pub enum ReceiveOutcome {
    Message((u64, u64, u64, u64, u64, u64)),
    OuterBoundary(runtime::ReceiveSettlementBoundary),
    PageBusy(runtime::ReceivePageBlocker),
    RetainedFailure(ReceiveRetention),
    AutonomousContained,
    RetainedZwWaitReady(ReceiveScope),
    HeldRootCall,
    Empty,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReceiveRetention {
    HandoffExcluded,
    Boundary(runtime::Refusal),
    ReleaseQuarantineRefused,
    ReplyNotFree,
    HandoffRefused,
    ImportRetained,
    UnsettledChild,
    ReceiveError,
    AutonomousRetirement,
    RetainedZwWait,
    UndeliveredReply,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HostedReplyImport { Imported, RefusedNoEffect, Retained }
pub unsafe fn install_hosted_reply(_: u64) -> HostedReplyImport { HostedReplyImport::Imported }

#[derive(PartialEq, Eq)]
pub enum ReplyBindingObservation { Free, Bound }
pub enum IngressExecutionOwner { Idle }

pub fn trace_boundary_refusal(_: &str, _: runtime::Refusal) {}
pub unsafe fn readmit_after_refused_handoff(
    _: runtime::HostedHandoffRefused,
    _: Option<crate_paths::root_reply_park::RootSelectorObservation>,
) -> bool { false }
pub unsafe fn materialize(message: runtime::Message) -> (u64, u64, u64, u64, u64, u64) {
    (message.0, 0, 0, 0, 0, 0)
}

pub mod runtime {
    use super::*;
    #[derive(Debug)]
    pub struct ReceiveSettlementBoundary;
    #[derive(Debug)]
    pub struct ReceivePageBlocker;
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Refusal;
    pub struct HostedHandoffRefused;
    #[derive(Clone, Copy)]
    pub struct Message(pub u64);
    impl Message {
        pub fn badge(&self) -> u64 { self.0 }
        pub fn info(&self) -> u64 { self.0 }
    }
    pub enum OuterBoundaryError {
        PageBusy(ReceivePageBlocker),
        Deferred(ReceivePageBlocker),
        Refused(Refusal),
    }
    pub enum RootReplyImportOutcome { Imported, RefusedNoEffect, Retained }
    #[derive(Debug)]
    pub enum Error { Receive, Retain, UnknownPeer, Protocol, Other }
    pub enum PhysicalSourceKind { SystemThread { id: u64 }, DispatchWorker { id: u64 }, Primary }
    pub struct Physical { pub kind: PhysicalSourceKind }
    pub struct Lane { pub index: u32, pub generation: u64 }
    pub struct Route;
    impl Route { pub fn badge(&self) -> u64 { 0 } }
    pub struct Running { pub lane: Lane, pub route: Option<Route>, pub physical: Option<Physical> }
    pub struct Hold { pub running: Option<Running> }
    pub fn hold_snapshot() -> Hold { Hold { running: None } }
    pub enum Arrival { Notification(Message), Hosted, Call { id: u64 } }

    /// The child was not acknowledged, so it offers no outer boundary.
    pub unsafe fn take_outer_boundary()
        -> Result<Option<ReceiveSettlementBoundary>, OuterBoundaryError> { Ok(None) }
    pub unsafe fn take_waiting_boundary()
        -> Result<Option<ReceiveSettlementBoundary>, OuterBoundaryError> {
        Ok(WAITING_PARENT.with(|waiting| waiting.replace(false)).then_some(ReceiveSettlementBoundary))
    }
    pub unsafe fn owns_hosted_reply(reply: u64) -> bool { reply == CHILD_REPLY }
    pub unsafe fn release_hosted_reply(_: u64) -> Result<(), ()> { Err(()) }
    /// Only the bound child may be delivered while it is pending, and it already was.
    pub unsafe fn take_hosted_with(
        import: impl FnOnce(u64, &Message) -> RootReplyImportOutcome,
    ) -> Result<Option<(u64, Message)>, HostedHandoffRefused> { Ok(None) }
    pub unsafe fn receive_child_delivery_allowed(_: u64) -> bool { false }
    pub unsafe fn receive_child_pending() -> bool { CHILD_PENDING.with(Cell::get) }
    pub struct PendingReceiveChild { pub pi: usize, pub tid: u64, pub completion: &'static [u8] }
    pub unsafe fn pending_receive_child() -> Option<PendingReceiveChild> {
        CHILD_PENDING.with(Cell::get)
            .then_some(PendingReceiveChild { pi: 3, tid: 0x2c, completion: b"unacknowledged" })
    }
    /// The child's settlement and parent are quarantined together; a child whose ACK was
    /// acknowledged refuses with nothing changed. Any other Reply is not a Receive child.
    pub unsafe fn quarantine_unacknowledged_receive_child(reply: u64)
        -> Result<Option<Cause>, Error>
    {
        if reply != CHILD_REPLY || !CHILD_PENDING.with(Cell::get) { return Ok(None); }
        if ACK_ACKNOWLEDGED.with(Cell::get) { return Err(Error::Other); }
        QUARANTINED_AT_SLOT.with(|slot| slot.set(Some(REPLY_MAIN_SLOT.load(Ordering::Relaxed))));
        CHILD_PENDING.with(|pending| pending.set(false));
        Ok(Some(Cause::AckNotSent))
    }
    pub unsafe fn service_autonomous() -> Result<AutonomousServiceProgress, Error> { Ok(driver_thread()) }
    unsafe fn driver_thread() -> AutonomousServiceProgress {
        super::DRIVER_THREAD_CALLS.with(|calls| match calls.get() {
            0 => AutonomousServiceProgress::Idle,
            left => { calls.set(left - 1); AutonomousServiceProgress::Progressed }
        })
    }
    pub unsafe fn service_autonomous_at_root() -> Result<AutonomousServiceProgress, Error> {
        panic!("isolated child ACK may not authorize root containment")
    }
    pub unsafe fn trace_ifeo_root_receive() {}
    /// A blocking receive with nothing else ready would wait for good; record and return a
    /// notification so the fixture terminates.
    pub unsafe fn receive(_: IngressExecutionOwner, _: u64, _: bool, _: bool)
        -> Result<Arrival, Error>
    {
        BLOCKING_RECEIVES.with(|count| count.set(count.get() + 1));
        if let Some(token)=NEXT_ZW_CALL.with(Cell::take) {
            // The actual component receive has now retained a native Call.
            READY_ZW_TOKEN.with(|ready| ready.set(Some(token)));
            return Ok(Arrival::Call{id:token});
        }
        Ok(Arrival::Notification(Message(7)))
    }
}

pub mod crate_paths {
    pub mod root_reply_park {
        use super::super::*;
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub struct RootSelectorObservation;
        pub unsafe fn observe_root_selector() -> RootSelectorObservation { RootSelectorObservation }
        /// The child's pool record is Used and owned by its CALLS row: the quarantine succeeds.
        pub unsafe fn quarantine_current_hosted_reply() -> bool {
            REPLY_MAIN_SLOT.store(0, Ordering::Relaxed);
            true
        }
    }
    pub mod spawn_hosts {
        pub fn autonomous_root_chain_fenced() -> bool {
            super::super::PARENTLESS_AUTONOMOUS_FENCED.with(std::cell::Cell::get)
        }
        pub unsafe fn query_component_reply_binding(_: u64, _: u64)
            -> Result<super::super::ReplyBindingObservation, ()>
        { Ok(super::super::ReplyBindingObservation::Free) }
    }
    pub mod native_image_pagein_work {
        pub unsafe fn owns_receive_child() -> bool { false }
    }
    pub mod writable_fs {
        pub mod volume_owner {
            pub unsafe fn owns_volume() -> bool { false }
        }
    }
    pub mod service_sec_image {
        pub struct Snapshot { pub add_device_exclusive: bool, pub queued_callback_exclusive: bool }
        pub unsafe fn rearm_registered_active_delay_timer() {}
        pub unsafe fn parked_turn_snapshot() -> Snapshot {
            Snapshot { add_device_exclusive: super::super::ADD_DEVICE_TURN.with(std::cell::Cell::get),
                queued_callback_exclusive: false }
        }
        pub unsafe fn held_settlement_owner() -> Option<u32> {
            super::super::HELD_ZW_OWNER.with(std::cell::Cell::get).then_some(1)
        }
    }
    pub mod driver_launch {
        use super::super::*;
        pub unsafe fn trace_primary_wait_before_root_idle() {}
        // The genuine root scope helper is exercised by the exact owner fixture.
        // Here the independently controlled retained native Call changes readiness.
        pub unsafe fn retained_zw_wait_receive_ready(scope:ReceiveScope)->Result<bool,()>{
            if EXPECTED_ZW_SCOPE.with(Cell::get)!=Some(scope){return Err(());}
            let token=match scope{
                ReceiveScope::FileEntryZwWait(token)|ReceiveScope::QueuedZwWait(token)=>token,
                ReceiveScope::QueuedFileEntryZwWait{file,..}=>file,
                _=>return Err(()),
            };
            Ok(READY_ZW_TOKEN.with(Cell::get)==Some(token))
        }
    }
}
"##;

const CASES: &str = r##"
/// Sub-cause A/B: the ACK was not delivered and the child's Reply quarantine succeeded. The
/// child's settlement is quarantined after its Reply, and the root receives other work.
#[test]
fn a_child_whose_ack_was_not_delivered_is_quarantined_and_the_root_receives_again() {
    REPLY_MAIN_SLOT.store(CHILD_REPLY, Ordering::Relaxed);
    let outcome = std::panic::catch_unwind(|| unsafe {
        receive_after_reply(CHILD_REPLY, false, true, ReceiveScope::Isolated)
    });
    let outcome = outcome.expect("the root panicked after quarantining the child's Reply");
    assert!(matches!(outcome, ReceiveOutcome::Message((7, ..))), "{outcome:?}");
    assert_eq!(QUARANTINED_AT_SLOT.with(Cell::get), Some(0),
        "the child's Reply leaves the slot before its settlement is quarantined");
    assert!(!CHILD_PENDING.with(Cell::get));
    assert_eq!(BLOCKING_RECEIVES.with(Cell::get), 1, "the root receives with a fresh slot");
    OUT.with(|out| assert!(out.borrow().contains(
        "[receive-child-quarantine] reply=64 cause=ack-not-sent\n"),
        "one receipt names the child's Reply and cause: {}", out.borrow()));
}

/// Sub-cause C1: the ACK was acknowledged, so the child is not quarantined. The loop cannot
/// settle that child; it stops under a named receipt, not a panic or a wait.
#[test]
fn a_child_that_cannot_be_quarantined_stops_the_root_under_its_receipt() {
    ACK_ACKNOWLEDGED.with(|acknowledged| acknowledged.set(true));
    REPLY_MAIN_SLOT.store(CHILD_REPLY, Ordering::Relaxed);
    let outcome = std::panic::catch_unwind(|| unsafe {
        receive_after_reply(CHILD_REPLY, false, true, ReceiveScope::Isolated)
    });
    let outcome = outcome.expect("the root panicked after quarantining the child's Reply");
    assert!(matches!(outcome, ReceiveOutcome::RetainedFailure(ReceiveRetention::UnsettledChild)),
        "{outcome:?}");
    assert!(CHILD_PENDING.with(Cell::get), "a refused quarantine changes nothing");
    assert_eq!(BLOCKING_RECEIVES.with(Cell::get), 0,
        "the root must not wait behind a child it cannot settle");
    OUT.with(|out| assert!(out.borrow().contains(
        "[receive-child-unsettled] pi/tid=3/44 completion=unacknowledged slot=0\n"),
        "the receipt names the child and how far its Call got: {}", out.borrow()));
}

/// The fixture is not vacuous: with no pending child, the same receive admits new work.
#[test]
fn with_no_pending_child_the_root_receives_again() {
    CHILD_PENDING.with(|pending| pending.set(false));
    REPLY_MAIN_SLOT.store(CHILD_REPLY, Ordering::Relaxed);
    let outcome = unsafe { receive_after_reply(CHILD_REPLY, false, true, ReceiveScope::Isolated) };
    assert!(matches!(outcome, ReceiveOutcome::Message((7, ..))), "{outcome:?}");
    assert_eq!(QUARANTINED_AT_SLOT.with(Cell::get), None);
}

/// #727 7e: an executor receive hands over a parent that waited for the page before it blocks,
/// also after a refused Reply. Every other receive leaves that parent waiting.
#[test]
fn only_an_executor_receive_hands_over_a_waiting_parent() {
    for (scope, handed_over) in [
        (ReceiveScope::OrdinaryExecutor, true),
        (ReceiveScope::HeldExecutor, true),
        (ReceiveScope::Isolated, false),
    ] {
        for refused_reply in [false, true] {
            CHILD_PENDING.with(|pending| pending.set(false));
            WAITING_PARENT.with(|waiting| waiting.set(true));
            REPLY_MAIN_SLOT.store(if refused_reply { CHILD_REPLY } else { 0 }, Ordering::Relaxed);
            let outcome = unsafe {
                if refused_reply { receive_after_reply(CHILD_REPLY, false, true, scope) }
                else { receive_waiting(0, true, scope) }
            };
            assert_eq!(matches!(outcome, ReceiveOutcome::OuterBoundary(_)), handed_over, "{scope:?}");
            assert_eq!(WAITING_PARENT.with(Cell::get), !handed_over, "{scope:?}");
        }
    }
    WAITING_PARENT.with(|waiting| waiting.set(false));
}

fn held_zw(scope:ReceiveScope, ready:Option<u64>, arrival:Option<u64>){
    CHILD_PENDING.with(|v|v.set(false));
    PARENTLESS_AUTONOMOUS_FENCED.with(|v|v.set(false));
    HELD_ZW_OWNER.with(|v|v.set(true));
    EXPECTED_ZW_SCOPE.with(|v|v.set(Some(scope)));
    READY_ZW_TOKEN.with(|v|v.set(ready));
    NEXT_ZW_CALL.with(|v|v.set(arrival));
    BLOCKING_RECEIVES.with(|v|v.set(0));
    REPLY_MAIN_SLOT.store(0,Ordering::Relaxed);
}
#[test]
fn exact_file_and_queued_successor_call_return_typed_root_selection(){
    for scope in [ReceiveScope::FileEntryZwWait(35),ReceiveScope::QueuedZwWait(35)]{
        held_zw(scope,None,Some(35));
        let outcome=unsafe{receive_waiting(0,true,scope)};
        assert!(matches!(outcome,ReceiveOutcome::RetainedZwWaitReady(s) if s==scope),
            "exact retained successor must return a typed selection, got {outcome:?}");
        assert_eq!(BLOCKING_RECEIVES.with(Cell::get),1,"do not block again after the retained Call");
    }
}
#[test]
fn already_retained_successor_needs_no_physical_receive(){
    for scope in [ReceiveScope::FileEntryZwWait(35),ReceiveScope::QueuedZwWait(35)]{
        held_zw(scope,Some(35),None);
        let outcome=unsafe{receive_waiting(0,true,scope)};
        assert!(matches!(outcome,ReceiveOutcome::RetainedZwWaitReady(s) if s==scope));
        assert_eq!(BLOCKING_RECEIVES.with(Cell::get),0);
    }
}
#[test]
fn foreign_component_call_is_retained_without_selecting_this_wait(){
    held_zw(ReceiveScope::FileEntryZwWait(35),None,Some(36));
    let outcome=unsafe{receive_waiting(0,true,ReceiveScope::FileEntryZwWait(35))};
    assert!(matches!(outcome,ReceiveOutcome::Message((7,..))));
    assert_eq!(BLOCKING_RECEIVES.with(Cell::get),2);
    assert_eq!(READY_ZW_TOKEN.with(Cell::get),Some(36));
}
/// KVM 51747017188: an AddDevice turn held the root, the i8042 START's lane made the Call its
/// acknowledged wait needed, and the root blocked again with no timer armed.
#[test]
fn a_call_under_a_held_root_returns_to_its_selection_pass(){
    for (scope,turn,owner) in [
        (ReceiveScope::HeldExecutor,true,false),
        (ReceiveScope::HeldExecutor,false,true),
        (ReceiveScope::OrdinaryExecutor,false,true),
    ]{
        held_zw(scope,None,Some(35));
        ADD_DEVICE_TURN.with(|v|v.set(turn));
        HELD_ZW_OWNER.with(|v|v.set(owner));
        let outcome=unsafe{receive_waiting(0,true,scope)};
        assert!(matches!(outcome,ReceiveOutcome::HeldRootCall),"{scope:?}: {outcome:?}");
        assert_eq!(BLOCKING_RECEIVES.with(Cell::get),1,"{scope:?}: blocked behind ready work");
    }
    ADD_DEVICE_TURN.with(|v|v.set(false));
}
/// Nothing holds the root, or the caller cannot run a pass: the Call waits in its row.
/// #1316: NT keeps a driver's threads running while a PnP action or another owner waits, and
/// that owner may wait for one of them. What the thread did may let the owner go on.
#[test]
fn a_driver_thread_is_served_under_a_held_root_and_then_the_owner_is_selected(){
    for (scope,turn) in [(ReceiveScope::OrdinaryExecutor,true),(ReceiveScope::HeldExecutor,true),
        (ReceiveScope::HeldExecutor,false)]{
        held_zw(scope,None,None);
        ADD_DEVICE_TURN.with(|v|v.set(turn));
        HELD_ZW_OWNER.with(|v|v.set(!turn));
        DRIVER_THREAD_CALLS.with(|v|v.set(1));
        let outcome=unsafe{receive_waiting(0,true,scope)};
        ADD_DEVICE_TURN.with(|v|v.set(false));
        assert_eq!(DRIVER_THREAD_CALLS.with(|v|v.replace(0)),0,"the thread's Call was served");
        assert!(matches!(outcome,ReceiveOutcome::HeldRootCall),"got {outcome:?}");
        assert_eq!(BLOCKING_RECEIVES.with(Cell::get),0);
    }
}
#[test]
fn a_call_without_a_held_root_keeps_receiving(){
    for (scope,owner) in [(ReceiveScope::HeldExecutor,false),(ReceiveScope::Isolated,true)]{
        held_zw(scope,None,Some(35));
        HELD_ZW_OWNER.with(|v|v.set(owner));
        let outcome=unsafe{receive_waiting(0,true,scope)};
        assert!(matches!(outcome,ReceiveOutcome::Message((7,..))),"{scope:?}: {outcome:?}");
        assert_eq!(BLOCKING_RECEIVES.with(Cell::get),2);
    }
}
#[test]
fn stale_held_receipt_excludes_physical_receive(){
    held_zw(ReceiveScope::FileEntryZwWait(36),None,None);
    let outcome=unsafe{receive_waiting(0,true,ReceiveScope::FileEntryZwWait(35))};
    assert!(matches!(outcome,ReceiveOutcome::RetainedFailure(ReceiveRetention::RetainedZwWait)));
    assert_eq!(BLOCKING_RECEIVES.with(Cell::get),0);
}
#[test]
fn quarantined_independent_reply_preserves_exact_held_receive_scope(){
    for scope in [ReceiveScope::FileEntryZwWait(35),ReceiveScope::QueuedZwWait(35)]{
        held_zw(scope,Some(35),None);
        REPLY_MAIN_SLOT.store(CHILD_REPLY,Ordering::Relaxed);
        let outcome=unsafe{receive_after_reply(CHILD_REPLY,false,true,scope)};
        assert!(matches!(outcome,ReceiveOutcome::RetainedZwWaitReady(s) if s==scope));
        assert_eq!(REPLY_MAIN_SLOT.load(Ordering::Relaxed),0);
        assert_eq!(BLOCKING_RECEIVES.with(Cell::get),0);
    }
}
#[test]
fn queued_file_child_successor_returns_exact_scoped_selection(){
    for queued in [None,Some(36)]{
        let scope=ReceiveScope::QueuedFileEntryZwWait{claim:9,file:35,queued};
        held_zw(scope,None,Some(35));
        let outcome=unsafe{receive_waiting(0,true,scope)};
        assert!(matches!(outcome,ReceiveOutcome::RetainedZwWaitReady(s) if s==scope));
        assert_eq!(BLOCKING_RECEIVES.with(Cell::get),1);
    }
}
#[test]
fn queued_file_child_foreign_arrival_cannot_spend_the_scope(){
    let scope=ReceiveScope::QueuedFileEntryZwWait{claim:9,file:35,queued:Some(36)};
    held_zw(scope,None,Some(99));
    let outcome=unsafe{receive_waiting(0,true,scope)};
    assert!(matches!(outcome,ReceiveOutcome::Message((7,..))));
    assert_eq!(BLOCKING_RECEIVES.with(Cell::get),2);
}
#[test]
fn changed_queue_claim_fences_the_child_scope(){
    let selected=ReceiveScope::QueuedFileEntryZwWait{claim:9,file:35,queued:None};
    let stale=ReceiveScope::QueuedFileEntryZwWait{claim:8,file:35,queued:None};
    held_zw(selected,Some(35),None);
    let outcome=unsafe{receive_waiting(0,true,stale)};
    assert!(matches!(outcome,ReceiveOutcome::RetainedFailure(ReceiveRetention::RetainedZwWait)));
    assert_eq!(BLOCKING_RECEIVES.with(Cell::get),0);
}
#[test]
fn pending_receive_child_precedes_every_held_wait_scope(){
    for scope in [ReceiveScope::FileEntryZwWait(35),ReceiveScope::QueuedZwWait(35),
        ReceiveScope::QueuedFileEntryZwWait{claim:9,file:35,queued:None}]{
        held_zw(scope,Some(35),None);
        CHILD_PENDING.with(|v|v.set(true));
        let outcome=unsafe{receive_waiting(0,true,scope)};
        assert!(matches!(outcome,ReceiveOutcome::RetainedFailure(ReceiveRetention::UnsettledChild)),
            "pending Receive child must keep its exclusive custody, got {outcome:?}");
        assert!(CHILD_PENDING.with(Cell::get));
        assert_eq!(BLOCKING_RECEIVES.with(Cell::get),0);
    }
}
#[test]
fn refused_receive_child_quarantine_cannot_yield_held_wait_ready(){
    let scope=ReceiveScope::FileEntryZwWait(35);
    held_zw(scope,Some(35),None);
    CHILD_PENDING.with(|v|v.set(true));
    ACK_ACKNOWLEDGED.with(|v|v.set(true));
    REPLY_MAIN_SLOT.store(CHILD_REPLY,Ordering::Relaxed);
    let outcome=unsafe{receive_after_reply(CHILD_REPLY,false,true,scope)};
    assert!(matches!(outcome,ReceiveOutcome::RetainedFailure(ReceiveRetention::UnsettledChild)));
    assert!(CHILD_PENDING.with(Cell::get));
    assert_eq!(REPLY_MAIN_SLOT.load(Ordering::Relaxed),0);
    assert_eq!(BLOCKING_RECEIVES.with(Cell::get),0);
}
#[test]
fn exact_child_quarantine_releases_conflict_before_held_wait_selection(){
    let scope=ReceiveScope::FileEntryZwWait(35);
    held_zw(scope,Some(35),None);
    CHILD_PENDING.with(|v|v.set(true));
    ACK_ACKNOWLEDGED.with(|v|v.set(false));
    REPLY_MAIN_SLOT.store(CHILD_REPLY,Ordering::Relaxed);
    let outcome=unsafe{receive_after_reply(CHILD_REPLY,false,true,scope)};
    assert!(matches!(outcome,ReceiveOutcome::RetainedZwWaitReady(s) if s==scope));
    assert!(!CHILD_PENDING.with(Cell::get));
    assert_eq!(REPLY_MAIN_SLOT.load(Ordering::Relaxed),0);
    assert_eq!(BLOCKING_RECEIVES.with(Cell::get),0);
}
#[test]
fn parentless_autonomous_gate_still_excludes_held_zw_wait_receive(){
    let scope=ReceiveScope::FileEntryZwWait(35);
    held_zw(scope,Some(35),None);
    PARENTLESS_AUTONOMOUS_FENCED.with(|v|v.set(true));
    let outcome=unsafe{receive_waiting(0,true,scope)};
    assert!(matches!(outcome,ReceiveOutcome::RetainedFailure(ReceiveRetention::AutonomousRetirement)));
    assert_eq!(BLOCKING_RECEIVES.with(Cell::get),0);
}
/// An uncertain autonomous chain with no enclosing parent fences ordinary root admission
/// before a Reply or Call is imported.
#[test]
fn fenced_parentless_autonomous_row_excludes_root_receive() {
    CHILD_PENDING.with(|pending| pending.set(false));
    PARENTLESS_AUTONOMOUS_FENCED.with(|pending| pending.set(true));
    REPLY_MAIN_SLOT.store(CHILD_REPLY, Ordering::Relaxed);
    let outcome = unsafe { receive_waiting(CHILD_REPLY, true, ReceiveScope::OrdinaryExecutor) };
    assert!(matches!(outcome, ReceiveOutcome::RetainedFailure(ReceiveRetention::AutonomousRetirement)));
    assert_eq!(REPLY_MAIN_SLOT.load(Ordering::Relaxed), CHILD_REPLY);
    assert_eq!(BLOCKING_RECEIVES.with(Cell::get), 0);
}
"##;

#[test]
fn a_refused_receive_child_ack_is_contained() {
    let functions = format!("{}\n{}\n{}",
        item(INGRESS, "impl ReceiveScope {"),
        item(INGRESS, "pub(crate) unsafe fn receive_waiting("),
        item(INGRESS, "unsafe fn receive_after_reply("));
    let functions = functions.replace("crate::", "crate::crate_paths::");
    let fixture = format!("{WORLD}\n{functions}\n{CASES}");
    let directory = std::env::temp_dir().join(format!(
        "nt-receive-child-ack-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(run.status.success(), "receive after a refused child ACK:\n{}{}",
        stdout, String::from_utf8_lossy(&run.stderr));
    assert!(stdout.contains("test result: ok. 20 passed"), "every case ran:\n{stdout}");
}

#[test]
fn retained_zw_wait_wake_uses_an_explicit_receive_outcome_and_exact_root_receipt(){
    let receive=include_str!("../../../components/ntos-executive/src/executor/receive.rs");
    let waiting=item(INGRESS,"pub(crate) unsafe fn receive_waiting(");
    assert!(waiting.contains("ReceiveOutcome::RetainedZwWaitReady("));
    assert!(waiting.contains("retained_zw_wait_receive_ready("));
    let settle=item(receive,"fn settle(");
    let retained=settle.find("ReceiveOutcome::RetainedZwWaitReady(").expect("typed held wake result");
    assert!(settle[retained..].contains("Turn::Rescan"));
    assert!(settle[retained..].contains("retained_zw_wait_receipt_exact("));
    let prepare=item(receive,"unsafe fn prepare_receive(");
    assert!(prepare.contains("ReceiveScope::FileEntryZwWait("));
    assert!(prepare.contains("queued_zw_wait_receive_scope("));
}
