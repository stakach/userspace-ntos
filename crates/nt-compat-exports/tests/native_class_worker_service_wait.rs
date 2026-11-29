//! A parked ordinary class CREATE must let its enclosing PnP receive unwind to the root.
//! The exact retained CONNECT source and its entered HOOK dispatch keep receiving.

use std::process::Command;

const PUMP: &str = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");

#[test]
fn class_worker_wait_distinguishes_ordinary_create_from_exact_connect_source() {
    // Execute the native decision itself. The surrounding native dependencies are represented
    // by physical-route and retained-source fixtures, not by a copied decision algorithm.
    let start = PUMP.find("pub(super) unsafe fn service_wait_yields(")
        .expect("native wait decision");
    let end = PUMP[start..].find("\n}\n").map(|offset| start + offset + 2)
        .expect("native wait decision end");
    let fixture = format!("{MOCKS}\nmod native {{ use super::*; {} }}\n{CASES}", &PUMP[start..end]);
    let directory = std::env::temp_dir().join(format!(
        "nt-class-worker-wait-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-test");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings", "--test"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native wait fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(result.status.success(), "native class wait policy:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr));
}

const MOCKS: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Route(u64);
impl Route { fn badge(self) -> u64 { self.0 } }

#[derive(Clone, Copy, Eq, PartialEq)]
enum ReqKind { Irp, Syscall }
struct Caps { kind: ReqKind }
#[derive(Clone, Copy)]
struct RetainedConnectSource { route: Route, dispatch: u64, reply: u64, pin_owned: bool }
#[derive(Clone, Copy)]
struct EnteredConnectHook {
    route: Route, dispatch: u64, reply: u64, active_irp: u64,
    owner_id: u64, provider_entered: bool, pin_owned: bool, alias_active: bool,
}
struct PumpChannel {
    caps: Caps, tcb: u64, reply_cap: u64, ingress_route: Option<Route>,
    dispatch: u64, active_irp: u64, class_worker: bool, autonomous: bool,
    connect_source: Option<RetainedConnectSource>,
    entered_hook: Option<EnteredConnectHook>,
}
fn autonomous(ch: &PumpChannel) -> bool { ch.autonomous }
fn active_pnp_start_receive() -> bool { true }
fn print_str(_: &[u8]) {}
fn print_u64(_: u64) {}

mod driver_launch {
    use super::*;
    pub mod hosted_class_irp_lane {
        use super::*;
        pub unsafe fn is_channel(ch: &PumpChannel) -> bool { ch.class_worker }
    }
    pub unsafe fn parked_hosted_connect_source_channel(ch: &PumpChannel) -> bool {
        ch.connect_source.is_some_and(|source| source.pin_owned
            && Some(source.route) == ch.ingress_route
            && source.dispatch == ch.dispatch && source.reply == ch.reply_cap)
    }
    pub unsafe fn entered_hosted_connect_hook_channel(ch: &PumpChannel) -> bool {
        ch.entered_hook.is_some_and(|hook| ch.class_worker && hook.owner_id != 0
            && hook.provider_entered && hook.pin_owned && hook.alias_active
            && Some(hook.route) == ch.ingress_route && hook.dispatch == ch.dispatch
            && hook.reply == ch.reply_cap && hook.active_irp == ch.active_irp)
    }
    pub fn hosted_connect_pending_reply_published() -> bool { false }
}
mod runtime {
    use super::*;
    #[derive(Clone, Copy)] pub enum Error { UnknownPeer }
    pub enum PhysicalDomain { Hosted(u64) }
    pub enum PhysicalSourceKind { DispatchWorker { ordinal: u64 } }
    pub struct PhysicalSource {
        pub domain: PhysicalDomain, pub kind: PhysicalSourceKind,
    }
    pub fn channel_route(ch: &PumpChannel) -> Result<Option<Route>, Error> {
        Ok(ch.ingress_route)
    }
    pub fn physical_source(_: Route) -> Result<PhysicalSource, Error> {
        Ok(PhysicalSource {
            domain: PhysicalDomain::Hosted(16),
            kind: PhysicalSourceKind::DispatchWorker { ordinal: 4 },
        })
    }
}
"#;

const CASES: &str = r#"
fn class_worker() -> PumpChannel {
    PumpChannel {
        caps: Caps { kind: ReqKind::Irp }, tcb: 255674, reply_cap: 78733,
        ingress_route: Some(Route(1152921504606847007)), dispatch: 766,
        active_irp: 0x0000010000000003,
        class_worker: true, autonomous: false, connect_source: None,
        entered_hook: None,
    }
}

#[test]
fn ordinary_create_parked_wait_yields_its_exact_class_worker() {
    let create = class_worker();
    assert!(unsafe { native::service_wait_yields(&create) },
        "ordinary CREATE has no retained CONNECT source; its parked Reply must be kept by the owner");
}

#[test]
fn exact_connect_source_keeps_receiving_until_its_lower_work_returns() {
    let mut connect = class_worker();
    connect.connect_source = Some(RetainedConnectSource {
        route: connect.ingress_route.unwrap(), dispatch: connect.dispatch,
        reply: connect.reply_cap, pin_owned: true,
    });
    assert!(!unsafe { native::service_wait_yields(&connect) });
}

#[test]
fn stale_connect_reply_cannot_keep_an_unrelated_class_wait_on_the_stack() {
    let mut create = class_worker();
    create.connect_source = Some(RetainedConnectSource {
        route: create.ingress_route.unwrap(), dispatch: create.dispatch,
        reply: create.reply_cap - 1, pin_owned: true,
    });
    assert!(unsafe { native::service_wait_yields(&create) });
}

fn entered_hook(ch: &PumpChannel) -> EnteredConnectHook {
    EnteredConnectHook {
        route: ch.ingress_route.unwrap(), dispatch: ch.dispatch,
        reply: ch.reply_cap, active_irp: ch.active_irp, owner_id: 1,
        provider_entered: true, pin_owned: true, alias_active: true,
    }
}

#[test]
fn entered_connect_hook_keeps_its_exact_class_worker_receiving() {
    let mut hook = class_worker();
    hook.entered_hook = Some(entered_hook(&hook));
    assert!(!unsafe { native::service_wait_yields(&hook) },
        "the entered CONNECT provider retains this HOOK dispatch and its physical Reply");
}

#[test]
fn entered_connect_hook_does_not_hold_a_different_class_create() {
    let mut create = class_worker();
    create.entered_hook = Some(entered_hook(&create));
    create.active_irp += 1;
    assert!(unsafe { native::service_wait_yields(&create) },
        "an ordinary CREATE on the class lane is not the retained HOOK IRP");
}

#[test]
fn entered_connect_hook_rejects_a_stale_reply() {
    let mut hook = class_worker();
    hook.entered_hook = Some(entered_hook(&hook));
    hook.reply_cap += 1;
    assert!(unsafe { native::service_wait_yields(&hook) },
        "a copied HOOK owner cannot confer authority over a replacement Reply");
}

#[test]
fn unentered_or_unpinned_connect_cannot_hold_a_hook_worker() {
    let mut hook = class_worker();
    let mut owner = entered_hook(&hook);
    owner.provider_entered = false;
    hook.entered_hook = Some(owner);
    assert!(unsafe { native::service_wait_yields(&hook) });
    owner.provider_entered = true;
    owner.pin_owned = false;
    hook.entered_hook = Some(owner);
    assert!(unsafe { native::service_wait_yields(&hook) });
}

#[test]
fn non_irp_call_does_not_take_dispatch_worker_policy() {
    let mut syscall = class_worker();
    syscall.caps.kind = ReqKind::Syscall;
    assert!(!unsafe { native::service_wait_yields(&syscall) });
}
"#;
