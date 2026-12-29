//! #601: a retained AddDevice member skips root-global storage work.
//! Execute the actual root maintenance branch and native holder policy with a
//! live exact parked turn, independent enterable background reserve, and idle
//! earlier passes. This proves a scheduling omission under these gates, not
//! the unobserved physical slot state of KVM 50587746083.

use std::process::Command;
const MAINT: &str = include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
const BLOCK: &str = include_str!("../../../components/ntos-executive/src/mounted_native_block.rs");
const PROGRESS: &str = include_str!("../../../components/ntos-executive/src/nested_root_progress.rs");
const SPAWN: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const EPOCH: &str = include_str!("../../nt-component-suspension/src/root_service.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let start = source.find(start).unwrap_or_else(|| panic!("missing {start}"));
    let end = source[start..].find(end).unwrap_or_else(|| panic!("missing {end}"));
    &source[start..start + end]
}
fn block<'a>(source: &'a str, start: &str) -> &'a str {
    let start = source.find(start).unwrap_or_else(|| panic!("missing {start}"));
    let open = source[start..].find('{').unwrap() + start;
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => { depth -= 1; if depth == 0 { return &source[start..=open+offset]; } }
            _ => {}
        }
    }
    panic!("unterminated block");
}

#[test]
fn retry_parent_has_an_independent_root_holder_attempt() {
    let branch = between(MAINT,
        "let add_device_decision = root_add_device_disposition(&nt_handler, reservation);",
        "trace_connect_add_device_boundary(5,");
    let ready = block(BLOCK, "pub(super) unsafe fn background_holder_ready(").replace("pub(super) ", "");
    let sector = block(BLOCK, "fn sector_ahead_of_holder(");
    let holder = between(PROGRESS,
        "if crate::driver_launch::mounted_native_background_holder_ready(scope) {",
        "\n    NestedRootProgress::Idle");
    let epoch = block(EPOCH, "pub const fn root_service_epoch_advances(");
    let wrapper = block(SPAWN, "pub(crate) unsafe fn service_parked_provider_work(");
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let policy = crates.join("nt-driver-start/src/add_device_root_policy.rs");
    let outer = crates.join("../components/ntos-executive/src/outer_native_io.rs");
    let fixture = format!(
        "#[path={policy:?}] mod nt_driver_start;\n#[path={outer:?}] mod outer_native_io;\n\
         mod nt_component_suspension {{ {epoch} }}\n{SUPPORT}\n{sector}\n{ready}\n\
         unsafe fn nested_holder_pass(host: &Host, scope: BackgroundHolderScope) -> NestedRootProgress {{\n{holder}\nNestedRootProgress::Idle\n}}\n\
         unsafe fn run_pass(nt_handler: Handler, awaiting_connect_child: bool,\n\
            mut add_device_service_steps: usize) -> bool {{\n\
         let reservation = 7; let mut lp = LoopState::default(); let still_parked = nt_handler.exact;\n\
         let ran_child = false; let mut add_device_scheduler_attempted = false;\n'root_settlement: loop {{\n{branch}\n\
         return false;\n}}\n}}\n{CASES}"
    ).replace("continue 'root_settlement;", "return true;")
        .replace("// ROOT_HOLDER_WRAPPER", wrapper);
    let dir = std::env::temp_dir().join(format!("nt-add-device-batch-holder-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let _remove = Remove(dir.clone());
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(built.status.success(), "AddDevice fixture compile:\n{}", String::from_utf8_lossy(&built.stderr));
    let ran = Command::new(binary).arg("--test-threads=1").output().unwrap();
    assert!(ran.status.success(), "AddDevice fixture:\n{}{}", String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

#[test]
fn turn_member_has_no_independent_root_storage_pass() {
    let pump = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");
    let boundary = between(pump, "// Root-global storage progress this receive's frame must drive", "let nested_file_ready =");
    assert!(boundary.contains("if nested_room {"));
    assert!(boundary.contains("nested_root_progress_pass(&NestedProgressHost::pump(ch, route))"));
    assert!(pump.contains("let off_member = !crate::executor::on_turn_member();"));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nt_driver_start::{ParkedAddDeviceReadiness, ParkedAddDeviceDisposition};
use outer_native_io::{BackgroundHolderScope, BackgroundHolderStep};
static ROUTE: AtomicBool = AtomicBool::new(true);
static RESERVE: AtomicBool = AtomicBool::new(true);
static ENTERABLE: AtomicBool = AtomicBool::new(true);
static SECTOR: AtomicBool = AtomicBool::new(false);
static SECTOR_KNOWN: AtomicBool = AtomicBool::new(true);
static WRITE_WAITS: AtomicBool = AtomicBool::new(false);
static SERVICE_ACTIVE: AtomicBool = AtomicBool::new(false);
static RUNNING_LANE: AtomicBool = AtomicBool::new(false);
static mut PENDING: Option<()> = None;
static HOLDER: AtomicU64 = AtomicU64::new(0);
static SCHEDULER: AtomicU64 = AtomicU64::new(0);
static EPOCH_ADVANCE: AtomicU64 = AtomicU64::new(0);
/// Provider work the root pass can still advance, and how much of it ran.
static PROVIDER_DUE: AtomicU64 = AtomicU64::new(0);
static PROVIDER: AtomicU64 = AtomicU64::new(0);
struct Handler { exact: bool, readiness: ParkedAddDeviceReadiness }
fn root_add_device_disposition(handler: &Handler, reservation: u64) -> Option<(ParkedAddDeviceDisposition,u64)> {
    assert_eq!(reservation, 7);
    handler.exact.then_some((nt_driver_start::parked_add_device_disposition(handler.readiness), 97))
}
#[derive(Default)] struct LoopState { ingress: Ingress }
#[derive(Default)] struct Ingress { parked_turns: ParkedTurns }
#[derive(Default)] struct ParkedTurns;
impl ParkedTurns { fn note_budget_remaining(&mut self) {} }
mod ipc_message { pub struct SavedMessageBuffer; impl SavedMessageBuffer { pub fn capture() -> Self { Self } } }
mod native_disk_relation {
    pub fn native_storage_route() -> Option<()> { super::ROUTE.load(super::Ordering::Relaxed).then_some(()) }
}
mod registry_mutation_work {
    pub fn provider_write_awaits_reserve() -> bool {
        crate::WRITE_WAITS.load(crate::Ordering::Acquire)
    }
}
mod mounted_volume {
    pub fn mounted_sector_claimable() -> Option<bool> {
        use super::*;
        SECTOR_KNOWN.load(Ordering::Relaxed).then(|| SECTOR.load(Ordering::Relaxed))
    }
}
mod writable_fs { pub mod native_snapshot_io {
    pub unsafe fn background_owner_holds_reserve() -> bool { crate::RESERVE.load(crate::Ordering::Relaxed) }
    pub unsafe fn background_outer_io_queued() -> bool { crate::ENTERABLE.load(crate::Ordering::Relaxed) }
}}
unsafe fn pending_settleable_for_holder() -> bool { false }
static LENT: AtomicBool = AtomicBool::new(false);
unsafe fn registry_storage_route() -> Option<((), Option<()>)> {
    native_disk_relation::native_storage_route().map(|route| (route, None))
        .or_else(|| LENT.load(Ordering::Relaxed).then_some(((), Some(()))))
}
mod driver_launch {
    use super::*;
    pub struct ComponentSchedulerScope;
    #[derive(Clone, Copy)]
    pub struct Sample;
    impl Sample { pub fn is_empty(&self) -> bool { true } }
    impl ComponentSchedulerScope {
        pub fn enter() -> Self { Self }
        pub fn service_irq_yield(&self, _: u64) -> Result<Sample, ()> {
            SCHEDULER.fetch_add(1, Ordering::Relaxed); Ok(Sample)
        }
    }
    pub fn note_root_scheduler_service() { EPOCH_ADVANCE.fetch_add(1, Ordering::Relaxed); }
    pub unsafe fn mounted_native_background_holder_ready(scope: BackgroundHolderScope) -> bool { background_holder_ready(scope) }
    pub fn mounted_native_block_nested_ready() -> bool { false }
    pub unsafe fn service_mounted_native_background_holder(scope: BackgroundHolderScope) -> usize {
        assert_eq!(scope.step(PENDING.is_some(), false,
            mounted_volume::mounted_sector_claimable(), ENTERABLE.load(Ordering::Relaxed)), BackgroundHolderStep::Enter);
        HOLDER.fetch_add(1, Ordering::Relaxed); 1
    }
}
mod spawn_hosts {
    pub unsafe fn service_parked_provider_progress(scope: super::BackgroundHolderScope) -> bool {
        if super::PROVIDER_DUE.load(super::Ordering::Relaxed) != 0 {
            super::PROVIDER_DUE.fetch_sub(1, super::Ordering::Relaxed);
            super::PROVIDER.fetch_add(1, super::Ordering::Relaxed);
            return true;
        }
        matches!(super::nested_holder_pass(&super::Host, scope), super::NestedRootProgress::Progressed)
    }
    pub(super) use super::shared_ingress;
    // ROOT_HOLDER_WRAPPER
}
mod shared_ingress { pub mod owner { pub mod runtime {
    pub unsafe fn running_lane() -> Option<()> {
        crate::RUNNING_LANE.load(crate::Ordering::Relaxed).then_some(())
    }
}}}
enum NestedRootProgress { Progressed, Idle, Stopped(()) }
struct Host;
enum Stage { NestedBackgroundHolder }
impl Host {
    fn enter_stage(&self, _: Stage) -> Option<()> { None }
    fn scheduler_work_pending(&self) -> bool { false }
    fn trace_background_holder(&self, _: (bool,bool,bool,bool), _: usize) {}
    fn note_progress(&self, _: Stage, _: bool) {}
    fn bracket<R>(&self, service: impl FnOnce() -> R) -> Result<R,()> { Ok(service()) }
}
"#;
const CASES: &str = r#"
fn reset() {
    ROUTE.store(true, Ordering::Relaxed); RESERVE.store(true, Ordering::Relaxed);
    ENTERABLE.store(true, Ordering::Relaxed); SECTOR.store(false, Ordering::Relaxed);
    SECTOR_KNOWN.store(true, Ordering::Relaxed); WRITE_WAITS.store(false, Ordering::Relaxed);
    SERVICE_ACTIVE.store(false, Ordering::Relaxed); unsafe { PENDING = None; }
    RUNNING_LANE.store(false, Ordering::Relaxed);
    HOLDER.store(0, Ordering::Relaxed); SCHEDULER.store(0, Ordering::Relaxed);
    EPOCH_ADVANCE.store(0, Ordering::Relaxed);
    PROVIDER_DUE.store(0, Ordering::Relaxed); PROVIDER.store(0, Ordering::Relaxed);
}
fn retry_parent(exact: bool) -> Handler {
    Handler { exact, readiness: ParkedAddDeviceReadiness { retry_parent: true, ..Default::default() }}
}
#[test]
fn retry_parent_must_not_strand_an_enterable_exact_holder() {
    reset();
    unsafe {
        assert!(background_holder_ready(BackgroundHolderScope::YieldToOuter));
        let progressed = run_pass(retry_parent(true), false, 0);
        assert_eq!(HOLDER.load(Ordering::Relaxed), 1, "RetryParent strands enterable holder");
        assert!(progressed);
    }
    assert_eq!(SCHEDULER.load(Ordering::Relaxed), 0);
    assert_eq!(EPOCH_ADVANCE.load(Ordering::Relaxed), 0,
        "independent storage work cannot satisfy the member's scheduler service epoch");
}
/// Boot stall of KVM 52542863559 (#494): the mouse's AddDevice child was refused because the
/// ACPI driver's lane waited on its own registry write. That write runs only in a root pass,
/// and the parked turn never reached one: the refused child and the write waited on each other.
#[test]
fn a_refused_child_must_not_strand_the_provider_work_its_lane_waits_on() {
    for readiness in [
        ParkedAddDeviceReadiness { child_ready: true, ..Default::default() },
        ParkedAddDeviceReadiness { retry_parent: true, ..Default::default() },
        ParkedAddDeviceReadiness { awaiting_own_wake: true, ..Default::default() },
    ] {
        reset(); RESERVE.store(false, Ordering::Relaxed); PROVIDER_DUE.store(1, Ordering::Relaxed);
        let progressed = unsafe { run_pass(Handler { exact: true, readiness }, false, 0) };
        assert_eq!(PROVIDER.load(Ordering::Relaxed), 1, "the parked turn strands provider work");
        assert!(progressed, "the refused child is selected again after that work");
        assert_eq!(EPOCH_ADVANCE.load(Ordering::Relaxed), 0);
        assert!(!unsafe { run_pass(Handler { exact: true, readiness }, false, 0) },
            "without work the turn parks");
    }
}
#[test]
fn parked_provider_work_keeps_the_turn_fences() {
    let child = ParkedAddDeviceReadiness { child_ready: true, ..Default::default() };
    // An absent parent, a CONNECT child, a spent budget, a running lane, an uncertain parent.
    for case in 0..5 {
        reset(); RESERVE.store(false, Ordering::Relaxed); PROVIDER_DUE.store(1, Ordering::Relaxed);
        RUNNING_LANE.store(case == 3, Ordering::Relaxed);
        let readiness = if case == 4 { ParkedAddDeviceReadiness { blocked: true, ..child } } else { child };
        assert!(!unsafe { run_pass(Handler { exact: case != 0, readiness }, case == 1,
            if case == 2 { 8 } else { 0 }) });
        assert_eq!(PROVIDER.load(Ordering::Relaxed), 0, "case {case}");
    }
}
#[test]
fn existing_owed_scheduler_route_still_runs() {
    reset();
    let handler = Handler { exact: true, readiness: ParkedAddDeviceReadiness {
        awaits_root_scheduler_service: true, ..Default::default() } };
    assert!(unsafe { run_pass(handler, false, 0) });
    assert_eq!(HOLDER.load(Ordering::Relaxed), 1);
    assert_eq!(SCHEDULER.load(Ordering::Relaxed), 1);
    assert_eq!(EPOCH_ADVANCE.load(Ordering::Relaxed), 1);
}
#[test]
fn absent_parent_or_awaiting_connect_preserves_the_fence() {
    for (exact, awaiting_connect) in [(false,false), (true,true)] {
        reset(); assert!(!unsafe { run_pass(retry_parent(exact), awaiting_connect, 0) });
        assert_eq!(HOLDER.load(Ordering::Relaxed), 0);
        assert_eq!(EPOCH_ADVANCE.load(Ordering::Relaxed), 0);
    }
}
#[test]
fn queued_sector_cannot_strand_the_independent_reserve_in_exact_retry_parent() {
    reset();
    SECTOR.store(true, Ordering::Relaxed);
    // An ordinary or nested pass still leaves a queued foreground sector to the
    // outer service owner. This parked root RetryParent excludes that owner.
    assert!(!unsafe { background_holder_ready(BackgroundHolderScope::YieldToOuter) });
    assert!(matches!(unsafe { nested_holder_pass(&Host, BackgroundHolderScope::YieldToOuter) }, NestedRootProgress::Idle));
    assert_eq!(HOLDER.load(Ordering::Relaxed), 0);
    let progressed = unsafe { run_pass(retry_parent(true), false, 0) };
    assert_eq!(HOLDER.load(Ordering::Relaxed), 1,
        "exact parked root RetryParent strands the independently enterable reserve holder behind an unadmittable queued sector");
    assert!(progressed);
    assert!(SECTOR.load(Ordering::Relaxed), "the existing foreground owner stays queued");
    assert_eq!(SCHEDULER.load(Ordering::Relaxed), 0);
    assert_eq!(EPOCH_ADVANCE.load(Ordering::Relaxed), 0);
}
#[test]
fn a_lent_hidden_route_serves_the_reserve_holder_past_an_unservable_sector() {
    reset(); ROUTE.store(false, Ordering::Relaxed); SECTOR.store(true, Ordering::Relaxed);
    assert!(!unsafe { background_holder_ready(BackgroundHolderScope::YieldToOuter) });
    LENT.store(true, Ordering::Relaxed);
    let ready = unsafe { background_holder_ready(BackgroundHolderScope::YieldToOuter) };
    LENT.store(false, Ordering::Relaxed);
    assert!(ready, "no owner can serve that sector while the route is hidden");
}
#[test]
fn queued_sector_without_exact_retry_parent_scope_preserves_foreground_priority() {
    for case in 0..4 {
        reset(); SECTOR.store(true, Ordering::Relaxed);
        let handler = if case == 0 { retry_parent(false) }
            else if case == 1 { Handler { exact: true, readiness: ParkedAddDeviceReadiness {
                awaits_root_scheduler_service: true, ..Default::default() } } }
            else { retry_parent(true) };
        let awaiting_connect = case == 2;
        let budget = if case == 3 { 8 } else { 0 };
        let _ = unsafe { run_pass(handler, awaiting_connect, budget) };
        assert_eq!(HOLDER.load(Ordering::Relaxed), 0);
    }
}
#[test]
fn unavailable_slot_reserve_or_route_never_admits_even_with_queued_sector() {
    for sector in [false, true] {
        for case in 0..6 {
            reset(); SECTOR.store(sector, Ordering::Relaxed);
            match case {
                0 => unsafe { PENDING = Some(()); },
                1 => ROUTE.store(false, Ordering::Relaxed),
                2 => ENTERABLE.store(false, Ordering::Relaxed),
                3 => RESERVE.store(false, Ordering::Relaxed),
                4 => RUNNING_LANE.store(true, Ordering::Relaxed),
                _ => SECTOR_KNOWN.store(false, Ordering::Relaxed),
            }
            assert!(!unsafe { run_pass(retry_parent(true), false, 0) });
            assert_eq!(HOLDER.load(Ordering::Relaxed), 0);
            assert_eq!(EPOCH_ADVANCE.load(Ordering::Relaxed), 0);
        }
    }
}
#[test]
fn pre_return_native_service_guard_excludes_the_holder_observation() {
    reset();
    SERVICE_ACTIVE.store(true, Ordering::Relaxed);
    assert!(!unsafe { background_holder_ready(BackgroundHolderScope::YieldToOuter) });
    assert!(!unsafe { run_pass(retry_parent(true), false, 0) });
    assert_eq!(HOLDER.load(Ordering::Relaxed), 0);
}
#[test]
fn running_lane_keeps_its_own_exact_continuation() {
    reset();
    RUNNING_LANE.store(true, Ordering::Relaxed);
    assert!(unsafe { background_holder_ready(BackgroundHolderScope::YieldToOuter) });
    assert!(!unsafe { run_pass(retry_parent(true), false, 0) });
    assert_eq!(HOLDER.load(Ordering::Relaxed), 0);
    assert_eq!(SCHEDULER.load(Ordering::Relaxed), 0);
    assert_eq!(EPOCH_ADVANCE.load(Ordering::Relaxed), 0);
    RUNNING_LANE.store(false, Ordering::Relaxed);
    assert!(unsafe { run_pass(retry_parent(true), false, 0) });
    assert_eq!(HOLDER.load(Ordering::Relaxed), 1);
}
#[test]
fn exhausted_root_service_budget_does_not_reenter() {
    reset(); assert!(!unsafe { run_pass(retry_parent(true), false, 8) });
    assert_eq!(HOLDER.load(Ordering::Relaxed), 0);
    assert_eq!(EPOCH_ADVANCE.load(Ordering::Relaxed), 0);
}
"#;
