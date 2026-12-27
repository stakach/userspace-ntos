//! A frame that a driver has locked with `MmProbeAndLockPages` outlives its owner (#1180).
//!
//! `nt_mdl::page_lock` covers the counting. These tests cover where the executive asks it.

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const RECYCLE: &str = include_str!("../../../components/ntos-executive/src/frame_recycle.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const CLEANUP: &str =
    include_str!("../../../components/ntos-executive/src/client_frame_cleanup.rs");

fn body(source: &'static str, signature: &str) -> &'static str {
    source
        .split_once(signature)
        .unwrap_or_else(|| panic!("{signature}"))
        .1
        .split_once("\n}\n")
        .unwrap()
        .0
}

fn position(text: &str, needle: &str) -> usize {
    text.find(needle).unwrap_or_else(|| panic!("{needle}"))
}

#[test]
fn a_frame_is_offered_to_the_locks_before_it_is_recycled() {
    let publish = body(RECYCLE, "pub(super) unsafe fn publish(frame: u64)");
    assert!(position(publish, "locked_pages::adopt(frame)?") < position(publish, "publish_inner("));
    let legacy = body(MAIN, "unsafe fn vm_frame_return_to_free_list(frame: u64)");
    assert!(
        position(legacy, "locked_pages::adopt(frame)") < position(legacy, ".try_recycle(frame)")
    );
}

/// Every place that puts a frame into the free pool is one of the two above, or belongs to the
/// process and thread objects, which no caller has as memory.
#[test]
fn no_other_path_recycles_a_frame() {
    assert_eq!(MAIN.matches(".try_recycle(").count(), 1);
    assert_eq!(RECYCLE.matches(".publish_reserved(").count(), 1);
    assert_eq!(
        RECYCLE.matches("publish_inner(").count(),
        3,
        "the function and its two callers"
    );
}

#[test]
fn a_locked_page_is_not_paged_out() {
    let pageout = body(CLEANUP, "pub(super) unsafe fn pageout(");
    assert!(
        position(pageout, "locked_pages::holds(record.owned_backing_cap)")
            < position(pageout, ".begin_reclaim_exact(")
    );
}

#[test]
fn a_driver_that_ends_releases_its_locks_before_its_mdls() {
    let release = position(LAUNCH, "locked_pages::release_domain(domain)");
    assert!(
        release
            < position(
                LAUNCH,
                ".revoke_domain(domain.domain_id.raw(), domain.cookie)"
            )
    );
}
