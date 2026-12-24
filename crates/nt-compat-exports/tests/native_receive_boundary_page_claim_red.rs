//! Reproduce #612 at the native selected-Receive transfer boundary.
//!
//! The exact parent and child Reply must remain in their row while a different dispatch owns
//! the singleton win32k page. A read-only Ready observation cannot authorize a later transfer.

use std::process::Command;

const HOSTED: &str = include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");
const REFUSAL: &str = include_str!("../../../crates/nt-user-host/src/receive_boundary_refusal.rs");
const SETTLEMENT_STATE: &str =
    include_str!("../../../crates/nt-user-host/src/receive_settlement_state.rs");

/// The real refusal vocabulary, bound to this fixture's lane and page errors.
fn refusal_module() -> String {
    let module = REFUSAL.split_once("#[cfg(test)]").map_or(REFUSAL, |(module, _)| module);
    module
        .replace("use nt_component_suspension::LaneError;", "pub use crate::LaneError;")
        .replace("use nt_user_callback::SharedPageLeaseError;", "pub use crate::SharedPageLeaseError;")
}

fn function<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).expect("native selected-Receive boundary");
    let open = start + source[start..].find('{').expect("function body");
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unterminated native selected-Receive boundary")
}

#[test]
fn selected_receive_does_not_consume_a_parked_child_below_an_active_page_holder() {
    let boundary = [
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        function(HOSTED, "pub(crate) enum OuterBoundaryError {"),
        function(HOSTED, "impl OuterBoundaryError {"),
        function(HOSTED, "pub(crate) unsafe fn take_outer_boundary("),
        function(HOSTED, "unsafe fn take_settlement_boundary("),
        function(HOSTED, "pub(crate) unsafe fn take_waiting_boundary("),
        function(HOSTED, "fn selected(row: &HostedCall)"),
        function(HOSTED, "pub(crate) unsafe fn receive_child_pending()"),
        function(HOSTED, "pub(crate) unsafe fn receive_child_pending_exact("),
        function(HOSTED, "unsafe fn contain_lost_page("),
        function(HOSTED, "pub(crate) unsafe fn let_receive_parent_wait("),
        function(HOSTED, "pub(crate) unsafe fn release_hosted_reply("),
        function(HOSTED, "pub(crate) unsafe fn retire_finished_root_reply("),
    ].join("\n");
    let fixture = format!("{}\n{CASES}", SUPPORT
        .replace("/* NATIVE_BOUNDARY */", &boundary)
        .replace("/* RECEIVE_BOUNDARY_REFUSAL */", &refusal_module())
        .replace("/* RECEIVE_SETTLEMENT_STATE */",
            SETTLEMENT_STATE.split_once("#[cfg(test)]").map_or(SETTLEMENT_STATE, |(m, _)| m)));
    let directory = std::env::temp_dir().join(format!(
        "nt-receive-page-claim-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("receive_boundary.rs");
    let binary = directory.join("receive_boundary_tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native receive fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(result.status.success(), "native receive page claim regression:\n{}{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
static PAGE_HELD_BY_OTHER: AtomicBool = AtomicBool::new(false);
static PARENT_TRANSFER_EFFECTS: AtomicUsize = AtomicUsize::new(0);
static SETTLEMENT_REFUSED: AtomicBool = AtomicBool::new(false);
static CLAIM_ACTIVE: AtomicBool = AtomicBool::new(false);
static CLAIM_ROLLBACKS: AtomicUsize = AtomicUsize::new(0);
static CLAIM_ROLLBACK_REFUSED: AtomicBool = AtomicBool::new(false);
static CALLBACK_REFUSED: AtomicBool = AtomicBool::new(false);
static PAGE_REJECTED: AtomicBool = AtomicBool::new(false);
static PARENT_QUARANTINED: AtomicBool = AtomicBool::new(false);
static REPLY_MAIN_SLOT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub fn print_str(_: &[u8]) {}
pub fn print_u64(_: u64) {}
/// The one child of this fixture always owned Reply 79905.
pub trait ChildReply { fn reply(self) -> u64; fn admission_sequence(self) -> u64; }
impl ChildReply for u64 {
    fn reply(self) -> u64 { 79905 }
    fn admission_sequence(self) -> u64 { self }
}
mod root_reply_park {
    pub fn quarantine_current_hosted_reply() -> bool {
        crate::REPLY_MAIN_SLOT.swap(0, super::Ordering::SeqCst) != 0
    }
}
static INSTALL_REFUSED: AtomicBool = AtomicBool::new(false);
static RESOURCES: Mutex<Option<nested::ReceiveResources>> = Mutex::new(None);
static FENCED_RESOURCES: Mutex<Option<nested::ReceiveResources>> = Mutex::new(None);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error { Admission, PageBusy(ReceivePageProgressKey), Retain, Reply }
impl Error {
    pub fn diagnostic_code(self) -> u64 {
        match self { Error::Admission => 11, Error::PageBusy(_) => 12, Error::Retain => 8, Error::Reply => 9 }
    }
}
pub type SharedPageLeaseError = Error;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaneError { Busy }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceivePageProgressKey { pub parent: u64, pub child: u64 }
type ReceivePageBlocker = ReceivePageProgressKey;

mod nt_user_host {
    pub mod receive_page_progress { pub use crate::ReceivePageProgressKey; }
    pub mod receive_boundary_refusal {
        /* RECEIVE_BOUNDARY_REFUSAL */
    }
    pub mod receive_settlement_state {
        /* RECEIVE_SETTLEMENT_STATE */
    }
}

mod component_callback_transfer {
    use super::{CALLBACK_REFUSED, Error, Ordering};
    pub struct CallbackTransfer;
    impl CallbackTransfer {
        pub fn reserve() -> Result<Self, Error> {
            if CALLBACK_REFUSED.load(Ordering::SeqCst) { Err(Error::Retain) }
            else { Ok(Self) }
        }
    }
}

mod service_sec_image {
    pub(crate) use crate::component_callback_transfer::CallbackTransfer as GuiCallbackTransfer;
}

mod component_resume {
    use super::{nested, Error, PAGE_HELD_BY_OTHER, CLAIM_ACTIVE, CLAIM_ROLLBACKS,
        CLAIM_ROLLBACK_REFUSED, Ordering};
    pub struct Claim;
    impl Claim {
        pub fn return_no_effect(self) -> Result<(), (Error, Self)> {
            if CLAIM_ROLLBACK_REFUSED.load(Ordering::SeqCst) {
                return Err((Error::Retain, self));
            }
            if !CLAIM_ACTIVE.swap(false, Ordering::SeqCst) {
                return Err((Error::Retain, self));
            }
            CLAIM_ROLLBACKS.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }
    pub fn claim_receive_page(parent: &nested::Parent, child: u64)
        -> Result<Claim, crate::hosted::OuterBoundaryError> {
        use crate::hosted::OuterBoundaryError;
        use crate::nt_user_host::receive_boundary_refusal::{
            ReceiveBoundaryCause as Cause, ReceiveBoundaryCheck as Check};
        if parent.dispatch != 93 || child != 77 {
            return Err(OuterBoundaryError::refused(Check::FrameIdentity, Cause::None));
        }
        if crate::PAGE_REJECTED.load(Ordering::SeqCst) {
            return Err(OuterBoundaryError::refused(Check::PageRejected, Cause::Page(Error::Retain)));
        }
        if PAGE_HELD_BY_OTHER.load(Ordering::SeqCst) {
            return Err(OuterBoundaryError::PageBusy(crate::ReceivePageProgressKey {
                parent: parent.identity(), child }));
        }
        if CLAIM_ACTIVE.swap(true, Ordering::SeqCst) {
            return Err(OuterBoundaryError::refused(Check::PageFenced, Cause::None));
        }
        Ok(Claim)
    }
}

mod nested {
    use super::{component_callback_transfer, component_resume, Error, PARENT_TRANSFER_EFFECTS,
        FENCED_RESOURCES, INSTALL_REFUSED, ReceivePageProgressKey, RESOURCES,
        SETTLEMENT_REFUSED, Ordering};
    pub struct Parent { pub reply: u64, pub dispatch: u64 }
    impl Parent { pub fn identity(&self) -> u64 { self.dispatch } }
    pub struct ReceiveResources {
        pub page_claim: component_resume::Claim,
        pub callback_transfer: component_callback_transfer::CallbackTransfer,
    }
    pub struct Barrier { pub reply: u64, pub admission: u64 }
    impl Barrier { pub fn admission_key(&self) -> u64 { self.admission } }
    pub fn quarantine_refused_receive_parent(parent: &Parent) -> Result<(), Error> {
        if parent.dispatch != 93 { return Err(Error::Admission); }
        crate::PARENT_QUARANTINED.store(true, Ordering::SeqCst);
        Ok(())
    }
    pub fn install_receive_resources(parent: &Parent, key: ReceivePageProgressKey,
        resources: ReceiveResources) -> Result<(), (Error, ReceiveResources)> {
        if INSTALL_REFUSED.load(Ordering::SeqCst) {
            return Err((Error::Admission, resources));
        }
        if parent.identity() != key.parent || key.child != 77 {
            return Err((Error::Admission, resources));
        }
        let mut held = RESOURCES.lock().unwrap();
        if held.is_some() { return Err((Error::Retain, resources)); }
        *held = Some(resources);
        Ok(())
    }
    pub fn quarantine_uninstalled_receive_resources(_parent: &Parent,
        _key: ReceivePageProgressKey, resources: ReceiveResources) -> Result<(), Error> {
        let mut fenced = FENCED_RESOURCES.lock().unwrap();
        if fenced.is_some() { return Err(Error::Retain); }
        *fenced = Some(resources);
        Ok(())
    }
    pub fn rollback_unsettled_receive_resources(parent: &Parent, key: ReceivePageProgressKey)
        -> Result<(), Error> {
        if parent.identity() != key.parent || key.child != 77 { return Err(Error::Admission); }
        let resources = RESOURCES.lock().unwrap().take().ok_or(Error::Admission)?;
        resources.page_claim.return_no_effect().map_err(|(error, _)| error)
    }
    pub fn consume_receive_settlement(parent: &Parent, barrier: &mut Barrier)
        -> Result<(), Error> {
        if parent.reply != barrier.reply || parent.dispatch != 93 || barrier.admission != 77 {
            return Err(Error::Admission);
        }
        if SETTLEMENT_REFUSED.load(Ordering::SeqCst) { return Err(Error::Admission); }
        PARENT_TRANSFER_EFFECTS.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

mod hosted {
    use super::*;
    #[derive(Clone, Copy, Eq, PartialEq)]
    enum Completion { Acknowledged }
    struct ReceiveSettlement {
        state: nt_user_host::receive_settlement_state::ReceiveSettlementState<()>,
        parent: Option<nested::Parent>, barrier: nested::Barrier,
    }
    struct Recycled(u64);
    impl Recycled { fn reply(&self) -> u64 { self.0 } }
    struct HostedCall {
        receive_settlement: Option<ReceiveSettlement>, completion: Option<Completion>,
        admission: u64, delivered: bool, released: bool, call: Option<()>,
        recycled: Option<Recycled>, deferred_processor: Option<()>, deferred_timer: Option<()>,
    }
    fn row(receive: ReceiveSettlement, finished: bool, admission: u64) -> HostedCall {
        HostedCall {
            receive_settlement: Some(receive),
            completion: finished.then_some(Completion::Acknowledged),
            admission, delivered: true, released: false, call: (!finished).then_some(()),
            recycled: Some(Recycled(if admission == 77 { 79905 } else { 1 })),
            deferred_processor: None, deferred_timer: None,
        }
    }
    pub fn released() -> bool { unsafe { (&*core::ptr::addr_of!(CALLS))[0].as_ref().unwrap().released } }
    pub fn start_other_call() {
        unsafe {
            let row = (&mut *core::ptr::addr_of_mut!(CALLS))[0].as_mut().unwrap();
            row.call = Some(());
        }
    }
    pub fn quarantined() -> bool {
        unsafe { (&*core::ptr::addr_of!(CALLS))[0].as_ref().is_some_and(|row|
            row.receive_settlement.as_ref().is_some_and(|receive|
                receive.state.is_quarantined() && receive.parent.is_some())) }
    }
    static mut CALLS: Vec<Option<HostedCall>> = Vec::new();
    pub(crate) struct ReceiveSettlementBoundary {
        pub parent: Option<nested::Parent>, pub key: ReceivePageProgressKey,
        pub restore_pending: bool,
    }
    pub fn reset() {
        PAGE_HELD_BY_OTHER.store(false, Ordering::SeqCst);
        PARENT_TRANSFER_EFFECTS.store(0, Ordering::SeqCst);
        SETTLEMENT_REFUSED.store(false, Ordering::SeqCst);
        CLAIM_ACTIVE.store(false, Ordering::SeqCst);
        CLAIM_ROLLBACKS.store(0, Ordering::SeqCst);
        CLAIM_ROLLBACK_REFUSED.store(false, Ordering::SeqCst);
        CALLBACK_REFUSED.store(false, Ordering::SeqCst);
        INSTALL_REFUSED.store(false, Ordering::SeqCst);
        PAGE_REJECTED.store(false, Ordering::SeqCst);
        PARENT_QUARANTINED.store(false, Ordering::SeqCst);
        REPLY_MAIN_SLOT.store(0, Ordering::SeqCst);
        *RESOURCES.lock().unwrap() = None;
        *FENCED_RESOURCES.lock().unwrap() = None;
        unsafe {
            *core::ptr::addr_of_mut!(CALLS) = vec![Some(row(ReceiveSettlement {
                    state: nt_user_host::receive_settlement_state::ReceiveSettlementState::new(),
                    parent: Some(nested::Parent { reply: 79905, dispatch: 93 }),
                    barrier: nested::Barrier { reply: 79905, admission: 77 },
                }, true, 77))];
        }
    }
    /// Add a finished child whose parent already waits for the page, before the selected one.
    pub fn add_waiting(select_other: bool) {
        unsafe {
            let calls = &mut *core::ptr::addr_of_mut!(CALLS);
            let receive = calls[0].as_mut().unwrap().receive_settlement.as_mut().unwrap();
            receive.state.selected_mut().unwrap().wait_for_page();
            if select_other {
                calls.push(Some(row(ReceiveSettlement {
                        state: nt_user_host::receive_settlement_state::ReceiveSettlementState::new(),
                        parent: None, barrier: nested::Barrier { reply: 1, admission: 1 },
                    }, false, 1)));
            }
        }
    }
    pub fn waiting() -> bool {
        unsafe { (&*core::ptr::addr_of!(CALLS))[0].as_ref().is_some_and(|row|
            row.receive_settlement.as_ref().is_some_and(|receive|
                receive.state.is_waiting() && receive.parent.is_some())) }
    }
    pub fn retained() -> bool {
        unsafe { (&*core::ptr::addr_of!(CALLS))[0].as_ref().is_some_and(|row|
            row.receive_settlement.as_ref().is_some_and(|receive|
                receive.state.is_selected() && receive.parent.is_some())) }
    }
    /* NATIVE_BOUNDARY */
}

fn page_readiness() -> bool { !PAGE_HELD_BY_OTHER.load(Ordering::SeqCst) }
"#;

const CASES: &str = r#"
use nt_user_host::receive_boundary_refusal::{
    ReceiveBoundaryCause as Cause, ReceiveBoundaryCheck as Check, ReceiveBoundaryRefusal};
fn refused(check: Check, cause: Cause) -> ReceiveBoundaryRefusal {
    ReceiveBoundaryRefusal::new(check, cause)
}
#[test]
fn active_holder_keeps_selected_child_reply_and_parent() {
    hosted::reset();
    PARENT_TRANSFER_EFFECTS.store(0, Ordering::SeqCst);
    PAGE_HELD_BY_OTHER.store(true, Ordering::SeqCst);
    assert!(matches!(unsafe { hosted::take_outer_boundary() }, Err(hosted::OuterBoundaryError::PageBusy(_))),
        "Busy page must be a typed refusal before the one-shot Receive transfer");
    assert!(hosted::retained(), "exact child Reply and parent remain in CALLS");
    assert_eq!(PARENT_TRANSFER_EFFECTS.load(Ordering::SeqCst), 0,
        "no parent/settlement effect may precede the exclusive page claim");
}

#[test]
fn read_only_ready_then_foreign_enter_still_keeps_the_child() {
    hosted::reset();
    PARENT_TRANSFER_EFFECTS.store(0, Ordering::SeqCst);
    PAGE_HELD_BY_OTHER.store(false, Ordering::SeqCst);
    assert!(page_readiness(), "scheduling observation is initially Ready");
    PAGE_HELD_BY_OTHER.store(true, Ordering::SeqCst);
    assert!(matches!(unsafe { hosted::take_outer_boundary() }, Err(hosted::OuterBoundaryError::PageBusy(_))),
        "Ready preflight cannot authorize transfer after Busy");
    assert!(hosted::retained());
    assert_eq!(PARENT_TRANSFER_EFFECTS.load(Ordering::SeqCst), 0);
}

#[test]
fn cleared_holder_allows_exactly_one_transfer() {
    hosted::reset();
    PARENT_TRANSFER_EFFECTS.store(0, Ordering::SeqCst);
    PAGE_HELD_BY_OTHER.store(false, Ordering::SeqCst);
    let boundary = unsafe { hosted::take_outer_boundary() }.unwrap()
        .expect("clear page admits the exact selected Receive");
    let parent = boundary.parent.expect("original physical parent transferred");
    assert_eq!((parent.reply, parent.dispatch), (79905, 93));
    assert!(!hosted::retained());
    assert_eq!(PARENT_TRANSFER_EFFECTS.load(Ordering::SeqCst), 1);
    assert_eq!(boundary.key, ReceivePageProgressKey { parent: 93, child: 77 });
    assert!(!boundary.restore_pending);
    assert!(RESOURCES.lock().unwrap().is_some(),
        "the physical parent retains claim and callback storage after transfer");
    assert!(unsafe { hosted::take_outer_boundary() }.unwrap().is_none(),
        "one-shot settlement cannot transfer twice");
}

#[test]
fn no_effect_settlement_refusal_returns_claim_and_keeps_child() {
    hosted::reset();
    PARENT_TRANSFER_EFFECTS.store(0, Ordering::SeqCst);
    PAGE_HELD_BY_OTHER.store(false, Ordering::SeqCst);
    SETTLEMENT_REFUSED.store(true, Ordering::SeqCst);
    assert!(matches!(unsafe { hosted::take_outer_boundary() },
        Err(hosted::OuterBoundaryError::Refused(refusal)) if refusal == refused(
            Check::Consume, Cause::Ingress(Error::Admission.diagnostic_code()))),
        "the refusal names the consume check and its ingress error");
    assert!(hosted::retained(), "no-effect refusal keeps the child and parent");
    assert_eq!(PARENT_TRANSFER_EFFECTS.load(Ordering::SeqCst), 0);
    assert!(!CLAIM_ACTIVE.load(Ordering::SeqCst), "claim returned to Parked");
    assert_eq!(CLAIM_ROLLBACKS.load(Ordering::SeqCst), 1,
        "exact claim is rolled back once after a certified no-effect refusal");
    SETTLEMENT_REFUSED.store(false, Ordering::SeqCst);
    assert!(unsafe { hosted::take_outer_boundary() }.unwrap().is_some(),
        "the retained child can transfer once after the refusal clears");
}

#[test]
fn a_waiting_parent_leaves_the_loop_and_restores_once_when_the_page_clears() {
    hosted::reset();
    hosted::add_waiting(false);
    PAGE_HELD_BY_OTHER.store(true, Ordering::SeqCst);
    assert!(!unsafe { hosted::receive_child_pending() }, "other work runs");
    assert!(unsafe { hosted::take_outer_boundary() }.unwrap().is_none());
    for _ in 0..3 {
        assert!(unsafe { hosted::take_waiting_boundary() }.unwrap().is_none(), "the page is busy");
        assert!(hosted::waiting(), "a busy page changes nothing");
    }
    CALLBACK_REFUSED.store(true, Ordering::SeqCst);
    PAGE_HELD_BY_OTHER.store(false, Ordering::SeqCst);
    assert!(unsafe { hosted::take_waiting_boundary() }.unwrap().is_none(), "no storage yet");
    CALLBACK_REFUSED.store(false, Ordering::SeqCst);
    let boundary = unsafe { hosted::take_waiting_boundary() }.unwrap().expect("the page is free");
    assert_eq!(boundary.key, ReceivePageProgressKey { parent: 93, child: 77 });
    assert_eq!(boundary.parent.unwrap().reply, 79905);
    assert_eq!(PARENT_TRANSFER_EFFECTS.load(Ordering::SeqCst), 1);
    assert!(unsafe { hosted::take_waiting_boundary() }.unwrap().is_none(), "only once");
}

#[test]
fn a_waiting_parent_never_overtakes_a_selected_child() {
    hosted::reset();
    hosted::add_waiting(true);
    assert!(unsafe { hosted::take_waiting_boundary() }.unwrap().is_none());
    assert!(hosted::waiting() && !CLAIM_ACTIVE.load(Ordering::SeqCst));
}

#[test]
fn a_waiting_parents_real_refusal_is_reported() {
    hosted::reset();
    hosted::add_waiting(false);
    SETTLEMENT_REFUSED.store(true, Ordering::SeqCst);
    assert!(matches!(unsafe { hosted::take_waiting_boundary() },
        Err(hosted::OuterBoundaryError::Refused(refusal)) if refusal.check == Check::Consume));
}

/// #727 7f: missing callback storage is refused before the page claim. It no longer ends the
/// root: the parent waits outside the loop and restores once there is storage.
#[test]
fn callback_reservation_refusal_lets_the_parent_wait_before_any_page_claim() {
    hosted::reset();
    CALLBACK_REFUSED.store(true, Ordering::SeqCst);
    REPLY_MAIN_SLOT.store(79905, Ordering::SeqCst);
    assert!(unsafe { hosted::take_outer_boundary() }.unwrap().is_none());
    assert!(hosted::waiting() && !unsafe { hosted::receive_child_pending() });
    assert!(!CLAIM_ACTIVE.load(Ordering::SeqCst));
    assert_eq!(CLAIM_ROLLBACKS.load(Ordering::SeqCst), 0);
    assert_eq!(REPLY_MAIN_SLOT.load(Ordering::SeqCst), 0, "the finished Reply left the slot");
    assert!(hosted::released(), "its row can recycle after the transfer");
    CALLBACK_REFUSED.store(false, Ordering::SeqCst);
    assert!(unsafe { hosted::take_waiting_boundary() }.unwrap().is_some());
}

/// #727 7f: a page that is lost for good quarantines the parent and the settlement, whether
/// the child still owned the loop or its parent already waited. The loop goes on.
#[test]
fn a_lost_page_quarantines_the_parent_and_frees_the_loop() {
    for waits in [false, true] {
        hosted::reset();
        if waits { hosted::add_waiting(false); }
        PAGE_REJECTED.store(true, Ordering::SeqCst);
        let taken = unsafe {
            if waits { hosted::take_waiting_boundary() } else { hosted::take_outer_boundary() }
        };
        assert!(taken.unwrap().is_none(), "waits={waits}");
        assert!(hosted::quarantined() && PARENT_QUARANTINED.load(Ordering::SeqCst));
        assert!(!unsafe { hosted::receive_child_pending() });
        assert_eq!(PARENT_TRANSFER_EFFECTS.load(Ordering::SeqCst), 0);
        PAGE_REJECTED.store(false, Ordering::SeqCst);
        assert!(unsafe { hosted::take_outer_boundary() }.unwrap().is_none());
        assert!(unsafe { hosted::take_waiting_boundary() }.unwrap().is_none(), "never resumed");
    }
}

/// #727 7f: an ordinary child's Reply is still in the root's slot when the page is busy. The
/// page wait takes it out, or its first retry would refuse the slot and end the root.
#[test]
fn a_finished_reply_leaves_the_root_slot_and_a_live_one_stays() {
    hosted::reset();
    assert!(unsafe { hosted::retire_finished_root_reply() }, "an empty slot is ready");
    REPLY_MAIN_SLOT.store(79905, Ordering::SeqCst);
    assert!(unsafe { hosted::retire_finished_root_reply() });
    assert_eq!(REPLY_MAIN_SLOT.load(Ordering::SeqCst), 0);
    assert!(hosted::released() && hosted::retained(), "the child still owns the loop");
    hosted::start_other_call();
    REPLY_MAIN_SLOT.store(79905, Ordering::SeqCst);
    assert!(!unsafe { hosted::retire_finished_root_reply() }, "an unanswered Call keeps its slot");
    assert_eq!(REPLY_MAIN_SLOT.load(Ordering::SeqCst), 79905);
}

#[test]
fn refused_install_and_refused_rollback_quarantine_the_exact_claim() {
    hosted::reset();
    INSTALL_REFUSED.store(true, Ordering::SeqCst);
    CLAIM_ROLLBACK_REFUSED.store(true, Ordering::SeqCst);
    assert!(unsafe { hosted::take_outer_boundary() }.unwrap().is_none());
    assert!(hosted::quarantined(), "an uncertified rollback loses the page for good");
    assert_eq!(PARENT_TRANSFER_EFFECTS.load(Ordering::SeqCst), 0);
    assert!(FENCED_RESOURCES.lock().unwrap().is_some(),
        "failed rollback must retain the move-only claim and callback storage");
}
"#;
