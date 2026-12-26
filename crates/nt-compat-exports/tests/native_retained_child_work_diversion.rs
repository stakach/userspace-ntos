//! Execute the native retained-parent admission predicate with an absent backend pump.
//!
//! The durable physical parent, rather than a temporarily taken File continuation, must
//! authorize a scheduling hint. The separate worker admission still owns its final checks.

use std::process::Command;

const NESTED: &str = include_str!(
    "../../../components/ntos-executive/src/component_ingress_nested.rs"
);
const PROOF: &str = include_str!("../../nt-component-suspension/src/primary_child_work.rs");

#[test]
fn native_retained_parent_is_the_only_child_work_diversion_authority() {
    let start = NESTED.find("pub(crate) unsafe fn retained_child_work_divertible(")
        .expect("native retained child-work predicate");
    let end = NESTED[start..].find("\n/// A successful physical restore")
        .map(|offset| start + offset)
        .expect("native predicate boundary");
    let proof = PROOF.replace("//!", "//");
    let fixture = format!(
        "{SUPPORT}\nmod nt_component_suspension {{\n{proof}\n\
         #[derive(Clone, Copy, Debug, Eq, PartialEq)]\n\
         pub enum RetainedReplyKind {{ Stored, CheckedOut }}\n\
         }}\n{}\n{CASES}",
        &NESTED[start..end],
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-retained-child-work-{}-{}", std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native parent fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(result.status.success(), "native parent diversion regression:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LanePhase { Running, NestedExecution(u64), Suspended, Terminal }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PeerRoute { id: u64, lane: u64 }
impl PeerRoute { fn identity(self) -> RouteIdentity { RouteIdentity { lane: self.lane } } }
struct RouteIdentity { lane: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PhysicalSourceKind { Primary, SystemThread }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PhysicalDomain { Hosted(u64), Provider }
struct PhysicalSource { kind: PhysicalSourceKind, domain: PhysicalDomain }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParentPhase { Parked, RestorePending, RestoreAttempt, Quarantined }
struct Scope { route: PeerRoute, dispatch: u64, consumed: bool }
struct ScopeIdentity;
impl ScopeIdentity { fn sequence(&self) -> u64 { 0x51 } }
impl Scope {
    fn identity(&self) -> ScopeIdentity { ScopeIdentity }
    fn route(&self) -> PeerRoute { self.route }
    fn dispatch(&self) -> u64 { self.dispatch }
    fn is_consumed(&self) -> bool { self.consumed }
}
struct Hold { held: bool, canonical_pending: bool }
impl Hold {
    fn held(&self) -> bool { self.held }
    fn canonical_pending(&self) -> bool { self.canonical_pending }
}
struct Parent {
    route: PeerRoute, dispatch: u64, reply: u64, phase: ParentPhase,
    child_work_retained: bool, physical: Hold, scope: Option<Scope>,
}
struct Receiver {
    reply: u64, route: PeerRoute,
    kind: nt_component_suspension::RetainedReplyKind, admitted: bool,
}
struct RetainedReplyOwner {
    route: Option<PeerRoute>, kind: nt_component_suspension::RetainedReplyKind,
    admitted: bool,
}
impl Receiver {
    fn retained_reply_owner(&self, reply: u64) -> Option<RetainedReplyOwner> {
        (reply == self.reply).then_some(RetainedReplyOwner {
            route: Some(self.route), kind: self.kind, admitted: self.admitted,
        })
    }
}
struct Owner { receiver: Option<Receiver> }
struct Lanes { phase: LanePhase }
impl Lanes {
    fn phase(&self, lane: u64) -> Result<LanePhase, ()> {
        (lane == 16).then_some(self.phase).ok_or(())
    }
}
const ROUTE: PeerRoute = PeerRoute { id: 14, lane: 16 };
static mut PARENTS: Vec<Option<Parent>> = Vec::new();
static mut OWNER: Owner = Owner { receiver: None };
static mut LANES: Lanes = Lanes { phase: LanePhase::Terminal };
static mut SOURCE_KIND: PhysicalSourceKind = PhysicalSourceKind::Primary;
static mut SOURCE_DOMAIN: PhysicalDomain = PhysicalDomain::Hosted(14);
static mut CURRENT_DISPATCH: u64 = 0;
static mut CURRENT_REPLY: u64 = 0;
// A backend pump may be taken while its durable PARENTS row remains in place.
static mut BACKEND_PUMP: Option<u64> = None;
unsafe fn physical_source(route: PeerRoute) -> Result<PhysicalSource, ()> {
    (route == ROUTE).then_some(PhysicalSource {
        kind: SOURCE_KIND, domain: SOURCE_DOMAIN,
    }).ok_or(())
}
unsafe fn dispatch(route: PeerRoute) -> Result<u64, ()> {
    (route == ROUTE).then_some(CURRENT_DISPATCH).ok_or(())
}
unsafe fn current_reply(route: PeerRoute) -> Result<u64, ()> {
    (route == ROUTE).then_some(CURRENT_REPLY).ok_or(())
}
unsafe fn owner() -> &'static mut Owner { &mut *core::ptr::addr_of_mut!(OWNER) }
unsafe fn lanes() -> &'static mut Lanes { &mut *core::ptr::addr_of_mut!(LANES) }

fn reset() {
    unsafe {
        CURRENT_DISPATCH = 1697;
        CURRENT_REPLY = 0x3344;
        SOURCE_KIND = PhysicalSourceKind::Primary;
        SOURCE_DOMAIN = PhysicalDomain::Hosted(14);
        // What a nested suspension really leaves behind (#1198).
        LANES.phase = LanePhase::NestedExecution(0x51);
        OWNER.receiver = Some(Receiver {
            reply: CURRENT_REPLY, route: ROUTE,
            kind: nt_component_suspension::RetainedReplyKind::Stored, admitted: true,
        });
        BACKEND_PUMP = None;
        *core::ptr::addr_of_mut!(PARENTS) = vec![Some(Parent {
            route: ROUTE, dispatch: CURRENT_DISPATCH, reply: CURRENT_REPLY,
            phase: ParentPhase::RestorePending, child_work_retained: true,
            physical: Hold { held: true, canonical_pending: true },
            scope: Some(Scope { route: ROUTE, dispatch: CURRENT_DISPATCH, consumed: false }),
        })];
    }
}
unsafe fn parent() -> &'static mut Parent {
    (&mut *core::ptr::addr_of_mut!(PARENTS))[0].as_mut().unwrap()
}
"#;

const CASES: &str = r#"
#[test]
fn exact_retained_parent_diverts_even_while_backend_pump_is_taken() {
    reset();
    unsafe {
        assert!(BACKEND_PUMP.is_none());
        assert!(retained_child_work_divertible(ROUTE));
    }
}

#[test]
fn physical_source_and_current_reply_must_be_exact() {
    reset();
    unsafe {
        SOURCE_KIND = PhysicalSourceKind::SystemThread;
        assert!(!retained_child_work_divertible(ROUTE));
        SOURCE_KIND = PhysicalSourceKind::Primary;
        SOURCE_DOMAIN = PhysicalDomain::Provider;
        assert!(!retained_child_work_divertible(ROUTE));
        SOURCE_DOMAIN = PhysicalDomain::Hosted(14);
        CURRENT_REPLY += 1;
        assert!(!retained_child_work_divertible(ROUTE));
        CURRENT_REPLY -= 1;
        OWNER.receiver.as_mut().unwrap().kind =
            nt_component_suspension::RetainedReplyKind::CheckedOut;
        assert!(!retained_child_work_divertible(ROUTE));
        OWNER.receiver.as_mut().unwrap().kind =
            nt_component_suspension::RetainedReplyKind::Stored;
        OWNER.receiver.as_mut().unwrap().admitted = false;
        assert!(!retained_child_work_divertible(ROUTE));
    }
}

#[test]
fn stale_parent_identity_or_scope_cannot_divert() {
    reset();
    unsafe {
        parent().route.id += 1;
        assert!(!retained_child_work_divertible(ROUTE));
        parent().route = ROUTE;
        parent().dispatch += 1;
        assert!(!retained_child_work_divertible(ROUTE));
        parent().dispatch = CURRENT_DISPATCH;
        parent().reply += 1;
        assert!(!retained_child_work_divertible(ROUTE));
        parent().reply = CURRENT_REPLY;
        parent().scope.as_mut().unwrap().consumed = true;
        assert!(!retained_child_work_divertible(ROUTE));
        parent().scope.as_mut().unwrap().consumed = false;
        parent().scope.as_mut().unwrap().route.id += 1;
        assert!(!retained_child_work_divertible(ROUTE));
    }
}

#[test]
fn restore_or_uncertainty_revokes_diversion() {
    reset();
    unsafe {
        parent().phase = ParentPhase::RestoreAttempt;
        assert!(!retained_child_work_divertible(ROUTE));
        parent().phase = ParentPhase::Quarantined;
        assert!(!retained_child_work_divertible(ROUTE));
        parent().phase = ParentPhase::RestorePending;
        parent().child_work_retained = false;
        assert!(!retained_child_work_divertible(ROUTE));
        parent().child_work_retained = true;
        parent().physical.held = false;
        assert!(!retained_child_work_divertible(ROUTE));
        parent().physical.held = true;
        parent().physical.canonical_pending = false;
        assert!(!retained_child_work_divertible(ROUTE));
        parent().physical.canonical_pending = true;
        for phase in [LanePhase::Running, LanePhase::Suspended, LanePhase::NestedExecution(0x52)] {
            LANES.phase = phase;
            assert!(!retained_child_work_divertible(ROUTE));
        }
    }
}

#[test]
fn duplicate_exact_parent_rows_do_not_authorize_selection() {
    reset();
    unsafe {
        (&mut *core::ptr::addr_of_mut!(PARENTS)).push(Some(Parent {
            route: ROUTE, dispatch: CURRENT_DISPATCH, reply: CURRENT_REPLY,
            phase: ParentPhase::RestorePending, child_work_retained: true,
            physical: Hold { held: true, canonical_pending: true },
            scope: Some(Scope { route: ROUTE, dispatch: CURRENT_DISPATCH, consumed: false }),
        }));
        assert!(!retained_child_work_divertible(ROUTE));
    }
}
"#;
