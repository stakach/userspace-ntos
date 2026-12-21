//! Actual post-START video publication and exact deferred owner fixture.
//! Native context, route identity and physical entry are fixture boundaries.
use std::process::Command;
const START: &str = include_str!("../../../components/ntos-executive/src/hosted_pnp_start.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const CUTOVER: &str = include_str!("../../nt-pnp-context/src/native_cutover_admission.rs");
const VIDEO: &str = include_str!("../../../components/ntos-executive/src/video_device.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const MAINTENANCE: &str = include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");

fn item<'a>(source: &'a str, signature: &str, end: &str) -> &'a str {
    let start = source.find(signature).expect(signature);
    let end = start + source[start..].find(end).expect(signature) + end.len();
    &source[start..end]
}
#[test]
fn actual_video_route_deferred_owner_preserves_new_create_until_root() {
    let cutover = CUTOVER.split_once("\n#[cfg(test)]").unwrap().0;
    let root_gate = item(DRIVER, "pub(crate) unsafe fn hosted_video_create_root_ready(", "\n}");
    let support = SUPPORT.replace("VIDEO_ROOT_READY_HELPER", root_gate);
    let mut fixture = format!("mod native_cutover {{ {cutover} }}\n{support}");
    for signature in ["fn hosted_display_service_registry_path(",
        "fn hosted_video_route_candidate(", "unsafe fn try_publish_hosted_video_route(",
        "fn record_video_route_publication("] {
        fixture.push('\n');
        fixture.push_str(item(START, signature, "\n}"));
    }
    fixture.push_str("\nmod video_device {\nuse super::*;\n#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n");
    fixture.push_str(item(VIDEO, "pub(crate) enum VideoPublicationProgress", "\n}"));
    fixture.push('\n');
    fixture.push_str(item(VIDEO, "impl VideoPublicationProgress", "\n}"));
    fixture.push_str(VIDEO_EFFECTS);
    fixture.push_str("\n}\nimpl Batch {\n");
    fixture.push_str(item(START, "unsafe fn schedule_initial_bus_relations(", "\n    }"));
    // The actual pending-video branch, with unrelated lifecycle work omitted.
    let branch = item(START,
        "if let Some((devnode_index, owner, enqueue_relations_after_publish)) = self.pending_video_publication {",
        "\n            }");
    fixture.push_str("\nunsafe fn drive_pending_video(&mut self) -> OwnedHostedPnpStartProgress { loop {\n");
    fixture.push_str(branch);
    fixture.push_str("\nreturn OwnedHostedPnpStartProgress::OtherWork; } }\n}\n");
    fixture.push_str(CASES);
    let dir = std::env::temp_dir().join(format!("nt-video-root-admission-{}-{}",
        std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("fixture.rs"); let binary = dir.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compile = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compile.status.success(), "actual video owner fixture compile:\n{}",
        String::from_utf8_lossy(&compile.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(dir);
    assert!(result.status.success(), "actual video owner fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}
#[test]
fn deferred_video_remains_a_root_completion_redrive_candidate() {
    let redrive = item(START, "pub(crate) fn needs_completion_redrive(&self)", "\n    }");
    assert!(redrive.contains("self.pending_video_publication.is_some()"));
    let selector = item(SERVICE, "fn pending_driver_start_redrive_needed(", "\n}");
    assert!(selector.contains("pending.batch.needs_completion_redrive()"));
    assert!(MAINTENANCE.contains("pending_driver_start_redrive_needed(&nt_handler)"));
}
const SUPPORT: &str = r#"
use native_cutover::{CutoverPhase, DeferredVideoOwner};
use std::sync::{Mutex, atomic::{AtomicBool, AtomicU64, Ordering}};
const DEVICE: u64 = 1099511627859;
static CUTOVER: Mutex<CutoverPhase> = Mutex::new(CutoverPhase::NativePublished);
static RUNNING_PARENT: AtomicBool = AtomicBool::new(false);
static CONTINUING: AtomicBool = AtomicBool::new(false);
static GENERATION: AtomicU64 = AtomicU64::new(2);
static MAKE_PENDING: AtomicBool = AtomicBool::new(false);
static ENTERED: AtomicBool = AtomicBool::new(false);
static PUBLISHES: AtomicU64 = AtomicU64::new(0);
static RESUMES: AtomicU64 = AtomicU64::new(0);
static VIDEO_ROUTE_STAGE: AtomicU64 = AtomicU64::new(0);
fn current_win32k_provider_domain() -> Option<u64> { Some(1) }
mod boot_storage_dma_handoff {
    pub fn native_storage_cutover_phase() -> super::CutoverPhase { *super::CUTOVER.lock().unwrap() }
}
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    pub unsafe fn running_lane() -> Option<u64> {
        crate::RUNNING_PARENT.load(crate::Ordering::Relaxed).then_some(7)
    }
} } } }
mod driver_launch {
    use super::*;
    mod component_scheduler { pub mod service_continuation {
        pub unsafe fn continuing_service() -> bool {
            crate::CONTINUING.load(crate::Ordering::Relaxed)
        }
    } }
    VIDEO_ROOT_READY_HELPER
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct HostedVideoPublicationIdentity { pub device_id: u64, generation: u64 }
    pub fn hosted_device_video_port_initialized(device_id: u64) -> bool { device_id == DEVICE }
    pub fn hosted_video_publication_identity(device_id: u64) -> Option<HostedVideoPublicationIdentity> {
        (device_id == DEVICE).then_some(HostedVideoPublicationIdentity {
            device_id, generation: GENERATION.load(Ordering::Relaxed)
        })
    }
    pub fn hosted_video_publication_identity_is_live(identity: HostedVideoPublicationIdentity) -> bool {
        hosted_video_publication_identity(identity.device_id) == Some(identity)
    }
    pub fn hosted_video_route_info(device_id: u64) -> Option<()> { (device_id == DEVICE).then_some(()) }
}
mod win32k_subsystem {
    pub unsafe fn try_allocate_root_provider_pool_allocation(_: u64) -> Result<u64, ()> {
        panic!("actual projection allocation is outside the fixture")
    }
}
mod nt_status {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct NtStatus;
    impl NtStatus {
        pub const INVALID_DEVICE_REQUEST: Self = Self;
        pub const INVALID_PARAMETER: Self = Self;
        pub const UNSUCCESSFUL: Self = Self;
    }
}
type Identity = driver_launch::HostedVideoPublicationIdentity;
struct VideoRouteObservation;
impl VideoRouteObservation { fn enter(_:u64) -> Self { Self } }
#[derive(Default)]
struct HostedPnpStartReport {
    video_route_attempted_count: u64, video_route_published: bool,
    video_route_published_count: u64, errors: u64,
}
fn remember_error(report: &mut HostedPnpStartReport, _: nt_status::NtStatus) { report.errors += 1; }
fn print_hosted_video_route_published(_: &str, _: &str, _: u64, _: bool) {}
struct Devnode { instance_id: String }
struct Spec { service_name: String, devnodes: Vec<Devnode> }
struct Batch {
    spec: Spec, report: HostedPnpStartReport,
    pending_video_publication: Option<(usize, DeferredVideoOwner<Identity>, bool)>, relations: u64,
}
#[derive(Debug, PartialEq, Eq)]
enum OwnedHostedPnpStartProgress { AwaitingCompletion, OtherWork }
impl Batch {
    unsafe fn enqueue_initial_bus_relations(&mut self, _: u64) -> OwnedHostedPnpStartProgress {
        self.relations += 1; OwnedHostedPnpStartProgress::AwaitingCompletion
    }
}
fn reset() -> Batch {
    *CUTOVER.lock().unwrap() = CutoverPhase::NativePublished;
    for flag in [&RUNNING_PARENT, &CONTINUING, &MAKE_PENDING, &ENTERED] { flag.store(false, Ordering::Relaxed); }
    GENERATION.store(2, Ordering::Relaxed);
    for counter in [&PUBLISHES, &RESUMES, &VIDEO_ROUTE_STAGE] { counter.store(0, Ordering::Relaxed); }
    Batch { spec: Spec { service_name: "display".into(), devnodes: vec![Devnode { instance_id: "instance".into() }] },
        report: HostedPnpStartReport::default(), pending_video_publication: None, relations: 0 }
}
fn count(counter: &AtomicU64) -> u64 { counter.load(Ordering::Relaxed) }
fn assert_deferred(batch: &Batch, identity: Identity, relations_after: bool) {
    assert_eq!(batch.pending_video_publication, Some((0, DeferredVideoOwner::new(identity), relations_after)));
    assert_eq!(batch.report.errors, 0);
    assert_eq!(batch.report.video_route_published_count, 0);
}
"#;
const VIDEO_EFFECTS: &str = r#"
pub struct HostedVideoDeviceRegistration<'a> {
    pub device_id: u64, pub service_registry_path: &'a [u8],
    pub allocate_projection: unsafe fn(u64) -> Result<u64, ()>,
}
pub unsafe fn video_publication_pending_for(device_id: u64) -> bool {
    device_id == DEVICE && ENTERED.load(Ordering::Relaxed)
}
pub unsafe fn publish_hosted_video_device_route(reg: &HostedVideoDeviceRegistration<'_>) -> VideoPublicationProgress {
    assert_eq!(reg.device_id, DEVICE);
    assert!(!reg.service_registry_path.is_empty());
    assert!(!ENTERED.load(Ordering::Relaxed), "must not replay an entered publication");
    PUBLISHES.fetch_add(1, Ordering::Relaxed);
    if MAKE_PENDING.load(Ordering::Relaxed) {
        ENTERED.store(true, Ordering::Relaxed);
        VideoPublicationProgress::Pending
    } else { VideoPublicationProgress::Published }
}
pub unsafe fn resume_hosted_video_device_route(device_id: u64) -> VideoPublicationProgress {
    assert_eq!(device_id, DEVICE);
    assert!(ENTERED.swap(false, Ordering::Relaxed));
    RESUMES.fetch_add(1, Ordering::Relaxed);
    VideoPublicationProgress::Published
}
"#;
const CASES: &str = r#"
fn nested_fresh_create_waits_and_advances_on_root(parent: bool, continuing: bool) {
    let mut batch = reset();
    let identity = driver_launch::hosted_video_publication_identity(DEVICE).unwrap();
    RUNNING_PARENT.store(parent, Ordering::Relaxed);
    CONTINUING.store(continuing, Ordering::Relaxed);
    // Native publication may retain a File after entering. It must not reach
    // that effect boundary at all in this first, nested-only attempt.
    MAKE_PENDING.store(true, Ordering::Relaxed);
    assert_eq!(unsafe { batch.schedule_initial_bus_relations(0, DEVICE) },
        OwnedHostedPnpStartProgress::AwaitingCompletion);
    assert_deferred(&batch, identity, true);
    assert_eq!(count(&PUBLISHES), 0, "fresh CREATE reached native entry under nested-only owner");
    assert_eq!(count(&VIDEO_ROUTE_STAGE), 6);
    assert_eq!(batch.report.video_route_attempted_count, 0);
    assert_eq!(batch.relations, 0);
    assert_eq!(unsafe { batch.drive_pending_video() }, OwnedHostedPnpStartProgress::AwaitingCompletion);
    assert_deferred(&batch, identity, true);
    assert_eq!(count(&PUBLISHES), 0, "still nested retry must remain no-effect");
    assert_eq!(count(&RESUMES), 0);
    RUNNING_PARENT.store(false, Ordering::Relaxed);
    CONTINUING.store(false, Ordering::Relaxed);
    MAKE_PENDING.store(false, Ordering::Relaxed);
    assert_eq!(unsafe { batch.drive_pending_video() }, OwnedHostedPnpStartProgress::AwaitingCompletion);
    assert_eq!(count(&PUBLISHES), 1);
    assert_eq!(count(&RESUMES), 0);
    assert_eq!(batch.report.video_route_attempted_count, 1);
    assert_eq!(batch.report.video_route_published_count, 1);
    assert_eq!(batch.relations, 1);
    assert!(batch.pending_video_publication.is_none());
}
#[test]
fn fresh_under_running_parent_defers_without_effect() {
    nested_fresh_create_waits_and_advances_on_root(true, false);
}
#[test]
fn fresh_under_continuing_service_defers_without_effect() {
    nested_fresh_create_waits_and_advances_on_root(false, true);
}
#[test]
fn ordinary_root_publishes_and_enqueues_once() {
    let mut batch = reset();
    assert_eq!(unsafe { batch.schedule_initial_bus_relations(0, DEVICE) },
        OwnedHostedPnpStartProgress::AwaitingCompletion);
    assert_eq!(count(&PUBLISHES), 1);
    assert_eq!(count(&RESUMES), 0);
    assert_eq!(batch.report.video_route_published_count, 1);
    assert_eq!(batch.relations, 1);
    assert!(batch.pending_video_publication.is_none());
}
#[test]
fn entered_open_keeps_original_owner_during_nesting_and_cutover() {
    let mut batch = reset();
    let identity = driver_launch::hosted_video_publication_identity(DEVICE).unwrap();
    MAKE_PENDING.store(true, Ordering::Relaxed);
    unsafe { batch.schedule_initial_bus_relations(0, DEVICE); }
    assert_deferred(&batch, identity, true);
    assert_eq!(count(&PUBLISHES), 1);
    RUNNING_PARENT.store(true, Ordering::Relaxed);
    *CUTOVER.lock().unwrap() = CutoverPhase::NativeUnpublished;
    assert_eq!(unsafe { batch.drive_pending_video() }, OwnedHostedPnpStartProgress::AwaitingCompletion);
    assert_eq!(count(&PUBLISHES), 1);
    assert_eq!(count(&RESUMES), 1);
    assert_eq!(batch.relations, 1);
    assert_eq!(batch.report.video_route_published_count, 1);
    assert!(batch.pending_video_publication.is_none());
}
#[test]
fn cutover_deferred_route_waits_for_root_without_replaying_relations() {
    let mut batch = reset();
    let identity = driver_launch::hosted_video_publication_identity(DEVICE).unwrap();
    *CUTOVER.lock().unwrap() = CutoverPhase::NativeUnpublished;
    unsafe { batch.schedule_initial_bus_relations(0, DEVICE); }
    assert_deferred(&batch, identity, false);
    assert_eq!(batch.relations, 1);
    assert_eq!(count(&PUBLISHES), 0);
    assert_eq!(unsafe { batch.drive_pending_video() }, OwnedHostedPnpStartProgress::AwaitingCompletion);
    assert_eq!(count(&PUBLISHES), 0);
    *CUTOVER.lock().unwrap() = CutoverPhase::NativePublished;
    CONTINUING.store(true, Ordering::Relaxed);
    MAKE_PENDING.store(true, Ordering::Relaxed);
    assert_eq!(unsafe { batch.drive_pending_video() }, OwnedHostedPnpStartProgress::AwaitingCompletion);
    assert_deferred(&batch, identity, false);
    assert_eq!(count(&PUBLISHES), 0, "deferred callback must not enter from nested owner");
    assert_eq!(count(&VIDEO_ROUTE_STAGE), 6);
    CONTINUING.store(false, Ordering::Relaxed);
    MAKE_PENDING.store(false, Ordering::Relaxed);
    assert_eq!(unsafe { batch.drive_pending_video() }, OwnedHostedPnpStartProgress::OtherWork);
    assert_eq!(count(&PUBLISHES), 1);
    assert_eq!(batch.relations, 1);
    assert!(batch.pending_video_publication.is_none());
}
#[test]
fn changed_deferred_identity_never_enters_new_route() {
    let mut batch = reset();
    *CUTOVER.lock().unwrap() = CutoverPhase::NativeUnpublished;
    unsafe { batch.schedule_initial_bus_relations(0, DEVICE); }
    GENERATION.store(3, Ordering::Relaxed);
    *CUTOVER.lock().unwrap() = CutoverPhase::NativePublished;
    assert_eq!(unsafe { batch.drive_pending_video() }, OwnedHostedPnpStartProgress::OtherWork);
    assert_eq!(count(&PUBLISHES), 0);
    assert_eq!(count(&RESUMES), 0);
    assert_eq!(batch.report.errors, 1);
    assert_eq!(batch.relations, 1);
    assert!(batch.pending_video_publication.is_none());
}
"#;
