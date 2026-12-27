//! A driver reads the current thread from the KPCR of the lane it runs on. Root wrote the
//! request's caller there only on the primary, so a request that ran on a worker lane saw the
//! worker's own thread: AFD's `listen` failed whenever its primary was busy (#1181).

const PROJECTION: &str =
    include_str!("../../../components/ntos-executive/src/driver_thread_projection.rs");
const THREADS: &str =
    include_str!("../../../components/ntos-executive/src/hosted_thread_resources.rs");

fn function<'a>(source: &'a str, head: &str) -> &'a str {
    source.split_once(head).unwrap_or_else(|| panic!("{head}")).1
        .split_once("\n}\n").expect("function end").0
}

#[test]
fn a_worker_lane_is_projected_like_the_primary() {
    let lane = function(PROJECTION, "unsafe fn lane(route: PeerRoute)");
    assert!(lane.contains("PhysicalSourceKind::Primary")
        && lane.contains("PhysicalSourceKind::DispatchWorker"),
        "RED: only the primary carries its caller's thread");
    assert!(lane.contains("hosted_worker_kpcr(worker)"),
        "a worker is projected into its own KPCR, never the primary's");
    assert!(lane.contains("tcb != source.tcb"), "the KPCR belongs to the exact physical lane");
}

#[test]
fn one_policy_decides_every_entry() {
    let enter = function(PROJECTION, "pub(crate) unsafe fn enter(");
    let decide = enter.find(".entry(route, dispatch, lane.primary").expect("entry policy");
    let own = enter.find("ProjectionEntry::KeepOwn { return Ok(()); }").expect("startup");
    let caller = enter.find("provider_registry_caller::resolve(channel)").expect("caller");
    assert!(decide < own && own < caller, "a starting worker has no caller to resolve");
}

#[test]
fn a_stopped_worker_releases_its_caller_before_its_pages() {
    let retire = function(THREADS, "unsafe fn retire_thread_scoped(");
    let stopped = retire.find("shared_retired = true").expect("ingress retirement");
    let release = retire.find("driver_thread_projection::retire_stopped(").expect("release");
    let pages = retire.find("!retire(runtime.construction, true)").expect("page retirement");
    assert!(stopped < release && release < pages);
}
