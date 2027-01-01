//! Durable heap headroom counts what the heap can still commit, not only what is mapped now.

#[path = "../../../components/ntos-executive/src/allocator_headroom.rs"]
mod allocator_headroom;

use allocator_headroom::DurableExtent;

const PAGE: usize = 0x1000;
/// Allocator metadata ahead of the first allocation (`allocator::DATA - HEAP_BASE`) in the
/// logged runs, before the small-block cache words were added.
const METADATA: usize = 152;
/// The same today.
const METADATA_NOW: usize = PAGE - 100_662_648 % PAGE;
/// `EXECUTIVE_DURABLE_HEAP_FRAMES` in the logged runs: the 88 MiB root reservation of the time
/// less its transient lane.
const RESERVATION: usize = 21504 * PAGE;
/// `BOOT_HIVE_FLUSH_POST_CHECKPOINT_HEADROOM`.
const PRESERVE: usize = 0x18_0000;

/// The extent behind a `[cm-flush] ... insufficient-headroom heap-headroom=N` line: `N` was the
/// committed bytes above the bump mark while `committed_frames` were mapped.
fn logged(committed_frames: usize, logged_headroom: usize) -> DurableExtent {
    let committed_end = committed_frames * PAGE;
    DurableExtent {
        bump_end: committed_end - logged_headroom,
        committed_end,
        reservation_end: RESERVATION,
        backing_free: usize::MAX,
    }
}

/// KVM run 43554476320, both refusals: 15872 of 21504 frames were committed, so more than
/// 22 MiB of the reservation was still uncommitted when `NtFlushKey` on SOFTWARE was refused.
#[test]
fn the_logged_software_hive_refusals_had_room_in_the_reservation() {
    for (logged_headroom, required) in [(3_658_272, 4_623_969), (2_095_952, 4_624_207)] {
        let extent = logged(15872, logged_headroom);
        assert_eq!(extent.committed_free(), logged_headroom);
        assert!(extent.committed_free() < required, "the old comparison refused");
        assert_eq!(extent.growable(), (21504 - 15872) * PAGE);
        assert!(extent.obtainable() >= required, "obtainable={}", extent.obtainable());
    }
}

#[test]
fn a_reservation_that_cannot_cover_the_image_is_still_refused() {
    let image = 3 * 1024 * 1024;
    let required = image + PRESERVE;
    // Fully committed, with less than the image and its preserved reserve left.
    let full = DurableExtent {
        bump_end: RESERVATION - required + 1,
        committed_end: RESERVATION,
        reservation_end: RESERVATION,
        backing_free: usize::MAX,
    };
    assert_eq!(full.growable(), 0);
    assert!(full.obtainable() < required);
    // Uncommitted pages count, but only up to the reservation.
    let nearly = DurableExtent {
        bump_end: RESERVATION - required + 1,
        committed_end: RESERVATION - 512 * PAGE,
        reservation_end: RESERVATION,
        backing_free: usize::MAX,
    };
    assert_eq!(nearly.obtainable(), required - 1);
    let exact = DurableExtent { bump_end: RESERVATION - required, ..nearly };
    assert_eq!(exact.obtainable(), required);
}

/// A spawned component's heap is mapped whole: its reservation is its commitment.
#[test]
fn an_eagerly_mapped_heap_has_nothing_to_grow() {
    let extent = DurableExtent {
        bump_end: METADATA + 4096,
        committed_end: 128 * PAGE,
        reservation_end: 128 * PAGE,
        backing_free: 0,
    };
    assert_eq!(extent.growable(), 0);
    assert_eq!(extent.obtainable(), extent.committed_free());
}

/// A reservation is address space. With 22 MiB of it uncommitted but 1 MiB of Untyped memory
/// left, a 4.6 MiB image cannot be built, and admission must say so before the commitment fails.
#[test]
fn uncommitted_reservation_counts_only_as_far_as_memory_can_back_it() {
    let extent = DurableExtent { backing_free: 1 << 20, ..logged(15872, 2_095_952) };
    assert_eq!(extent.growable(), 1 << 20);
    assert_eq!(extent.obtainable(), 2_095_952 + (1 << 20));
    assert!(extent.obtainable() < 4_624_207);
    let exhausted = DurableExtent { backing_free: 0, ..extent };
    assert_eq!(exhausted.obtainable(), exhausted.committed_free());
    // Memory beyond the reservation does not enlarge it.
    let plentiful = DurableExtent { backing_free: 1 << 30, ..extent };
    assert_eq!(plentiful.growable(), (21504 - 15872) * PAGE);
}

/// When a 2 MiB commitment step cannot be backed, the pages the allocation needs still may be.
#[test]
fn the_commit_floor_is_the_requested_page_count_inside_the_reservation() {
    use allocator_headroom::commit_floor;
    let (current, reserved) = (21_000u64, 21_504u64);
    let committed = current as usize * PAGE;
    assert_eq!(commit_floor(current, committed, reserved), None, "already committed");
    assert_eq!(commit_floor(current, committed + 1, reserved), Some(current + 1));
    assert_eq!(commit_floor(current, committed + 3 * PAGE + 1, reserved), Some(current + 4));
    assert_eq!(commit_floor(current, RESERVATION, reserved), Some(reserved));
    assert_eq!(commit_floor(current, RESERVATION + 1, reserved), None, "past the reservation");
}

/// A refused commitment fails the allocation that needed it; it must not stop the executive.
#[test]
fn a_refused_root_heap_commitment_is_an_allocation_failure() {
    let main = include_str!("../../../components/ntos-executive/src/main.rs");
    let commit = main
        .split("unsafe fn map_own_heap_frames(").nth(1).unwrap()
        .split("\nunsafe fn ").next().unwrap();
    assert!(!commit.contains("panic!"), "commitment refusal must return false");
    assert!(commit.contains("cnode_delete_recycle_r(slot)"), "a refused run returns its frames");
    let allocator = include_str!("../../../components/ntos-executive/src/allocator.rs");
    assert!(allocator.contains("crate::root_untyped_free_bytes()"));
}

/// The hive checkpoint admission asks for what the heap can obtain.
#[test]
fn hive_checkpoint_admission_reads_obtainable_headroom() {
    let handler = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
    let admission = handler
        .split("fn checkpoint_non_system_boot_mutable_hive_preserving_headroom(").nth(1).unwrap()
        .split("\n    fn ").next().unwrap();
    assert!(admission.contains("crate::allocator::obtainable()"));
    assert!(!admission.contains("crate::allocator::remaining()"));
}

/// #1506, KVM run 53076786685: 27,136 frames were committed when an allocation needed 9.3 MB and
/// 14 MiB of Untyped memory were left. Trying took all of it, in two passes.
#[test]
fn a_growth_that_does_not_fit_is_refused_before_it_takes_anything() {
    use allocator_headroom::{backing_for_heap, commit_target_within};
    let mib = 1usize << 20;
    let left = backing_for_heap((14 * mib) as u64, (14 * mib) as u64);
    assert!(left < 14 * mib, "page tables and replies still need some");
    assert_eq!(commit_target_within(27_136, 29_696, Some(29_220), 8 * mib), None);
    assert_eq!(commit_target_within(27_136, 29_696, Some(29_220), 9 * mib), Some(29_220));
    assert_eq!(commit_target_within(27_136, 29_696, Some(29_220), 10 * mib), Some(29_696));
    assert_eq!(commit_target_within(27_136, 29_696, None, 9 * mib), None);
    assert_eq!(backing_for_heap(0, 0), 0);
    // With several blocks, the pieces left in each do not add up to one batch.
    assert_eq!(backing_for_heap((14 * mib) as u64, mib as u64 / 2), mib / 2);
}

/// KVM run 53083150327: a registry write needed 494 more frames with 4,333,568 bytes left.
#[test]
fn a_growth_that_fits_is_granted_when_memory_is_short() {
    use allocator_headroom::{backing_for_heap, commit_floor, commit_target_within};
    let (committed, requested_end) = (100_662_648 + METADATA_NOW, 102_684_704 + METADATA_NOW);
    assert_eq!(committed % PAGE, 0);
    let current = (committed / PAGE) as u64;
    let floor = commit_floor(current, requested_end, 64_512);
    assert_eq!(floor, Some(current + 494));
    assert_eq!(commit_target_within(current, current + 512, floor, backing_for_heap(4_333_568, 4_333_568)),
        Some(current + 512));
}

#[test]
fn a_growth_and_its_headroom_use_the_same_limit() {
    const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
    const ALLOCATOR: &str = include_str!("../../../components/ntos-executive/src/allocator.rs");
    let grow = &MAIN[MAIN.find("unsafe fn grow_own_heap(").unwrap()..];
    let grow = &grow[..grow.find("\n}\n").unwrap()];
    assert!(grow.find("root_commit_within_backing(").unwrap() < grow.find("map_own_heap_frames(").unwrap());
    assert_eq!(grow.matches("map_own_heap_frames(").count(), 1, "one try: a second takes more");
    assert_eq!(ALLOCATOR.matches("backing_for_heap(").count(), 1);
    let decide = &ALLOCATOR[ALLOCATOR.find("fn root_commit_within_backing(").unwrap()..];
    assert!(decide[..decide.find("\n}\n").unwrap()].contains("floor, root_heap_backing())"));
    assert!(ALLOCATOR.contains("backing_free: if root { root_heap_backing() } else { 0 }"));
}

/// #1551: pages a component touches while it holds no lock, so that none is missing later.
#[test]
fn a_reserved_heap_is_touched_ahead_of_its_bump_mark() {
    use allocator_headroom::{pages_ahead, TOUCH_AHEAD, TOUCH_STEP};
    let end = 64 * TOUCH_AHEAD;
    // From the start of the heap: a page below the bump mark may be allocated and still unused.
    assert_eq!(pages_ahead(5 * PAGE + 8, 0, end), 0..TOUCH_STEP);
    // Every entry goes one step further until the distance is reached.
    let (bump, mut touched, mut entries) = (5 * PAGE + 8, 0, 0);
    loop {
        let pages = pages_ahead(bump, touched, end);
        if pages.is_empty() {
            break;
        }
        assert_eq!(pages.start, touched);
        assert!(pages.len() <= TOUCH_STEP && pages.end % PAGE == 0);
        touched = pages.end;
        entries += 1;
    }
    assert!(touched >= bump + TOUCH_AHEAD && touched < bump + TOUCH_AHEAD + PAGE);
    assert!(entries <= TOUCH_AHEAD / TOUCH_STEP + 1);
    // The mark went on by less than a page: nothing to do.
    assert!(pages_ahead(bump + 16, touched, end).is_empty());
    // Never past the reservation.
    assert_eq!(pages_ahead(end - PAGE, end - 2 * PAGE, end), end - 2 * PAGE..end);
    assert!(pages_ahead(end, end, end).is_empty());
}
