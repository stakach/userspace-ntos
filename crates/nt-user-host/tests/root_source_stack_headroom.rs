//! The root stack probe must identify one selected source Work without entering it.
//! These are value-only measurements; the caller retains all native work and effects.
//! If live logs need duplicate suppression, the caller owns that bounded policy.

use nt_component_suspension::{peer_registry::PeerIdentity, LaneHandle};
use nt_user_host::root_source_stack_headroom::{
    measure_selected_source_work, should_trace_selected_source_work, RootStackMap,
    SourceWorkKind, SourceWorkSelection,
    SourceWorkStackError, SourceWorkStackSample, SourceWorkStackWitness,
};

const ROOT_TCB: u64 = 0x55;
const STACK_TOP: u64 = 0x20_0000;
const STACK_BASE: u64 = 0x10_0000;

fn root_stack() -> RootStackMap {
    // rootserver maps 256 guarded 4 KiB stack pages and enters at top - 8.
    RootStackMap::from_entry_rsp(ROOT_TCB, STACK_TOP - 8, 256, 4096).unwrap()
}

fn selected(kind: SourceWorkKind, source_generation: u64) -> SourceWorkSelection {
    SourceWorkSelection {
        kind,
        row_index: 2,
        route_endpoint: 13,
        route_badge: 15,
        physical: PeerIdentity {
            domain: 7,
            domain_generation: 11,
            executor: 17,
            lane: LaneHandle {
                index: 3,
                generation: 19,
            },
        },
        dispatch_lane: LaneHandle {
            index: 3,
            generation: 19,
        },
        dispatch_epoch: 23,
        source_generation,
        token: 29,
        reply: 31,
    }
}

fn sample(
    root_tcb: u64,
    caller_rsp: u64,
    source_entry_rsp: u64,
    selected_rsp: u64,
) -> SourceWorkStackSample {
    SourceWorkStackSample {
        root_tcb,
        pass_sequence: 37,
        caller_rsp,
        source_entry_rsp,
        selected_rsp,
        receive_depth: 5,
        scheduler_depth: 2,
    }
}

fn assert_value_only<T: Copy + Eq + core::fmt::Debug>(_: T) {}

#[test]
fn exact_selected_source_work_reports_root_headroom_and_nested_chain_bytes() {
    let stack = root_stack();
    assert_eq!(stack.base(), STACK_BASE);
    assert_eq!(stack.top(), STACK_TOP);

    let owner = selected(SourceWorkKind::Ioctl, 41);
    let witness = measure_selected_source_work(
        stack,
        Some(owner),
        sample(ROOT_TCB, 0x18_0000, 0x17_c000, 0x17_7000),
    )
    .unwrap();

    assert_value_only(witness);
    assert_eq!(witness.owner(), owner);
    assert_eq!(witness.pass_sequence(), 37);
    assert_eq!(witness.caller_headroom_bytes(), 0x8_0000);
    assert_eq!(witness.source_entry_headroom_bytes(), 0x7_c000);
    assert_eq!(witness.selected_headroom_bytes(), 0x7_7000);
    assert_eq!(witness.nested_chain_bytes(), 0x4000);
    assert_eq!(witness.source_frame_bytes(), 0x5000);
    assert_eq!(witness.receive_depth(), 5);
    assert_eq!(witness.scheduler_depth(), 2);
}

#[test]
fn unknown_owner_or_foreign_root_stack_cannot_produce_a_witness() {
    let stack = root_stack();
    let owner = selected(SourceWorkKind::Pnp, 43);
    let valid = sample(ROOT_TCB, 0x18_0000, 0x17_c000, 0x17_7000);

    assert_eq!(
        measure_selected_source_work(stack, None, valid),
        Err(SourceWorkStackError::UnknownSelection),
    );
    assert_eq!(
        measure_selected_source_work(
            stack,
            Some(owner),
            sample(0x56, 0x18_0000, 0x17_c000, 0x17_7000),
        ),
        Err(SourceWorkStackError::ForeignRoot),
    );
    assert_eq!(
        measure_selected_source_work(
            stack,
            Some(owner),
            sample(ROOT_TCB, STACK_BASE - 8, 0x17_c000, 0x17_7000),
        ),
        Err(SourceWorkStackError::ForeignStackPointer),
    );
    assert_eq!(
        measure_selected_source_work(
            stack,
            Some(owner),
            sample(ROOT_TCB, 0x18_0000, STACK_BASE - 8, 0x17_7000),
        ),
        Err(SourceWorkStackError::ForeignStackPointer),
    );
    assert_eq!(
        measure_selected_source_work(
            stack,
            Some(owner),
            sample(ROOT_TCB, 0x18_0000, 0x17_c000, STACK_BASE - 8),
        ),
        Err(SourceWorkStackError::ForeignStackPointer),
    );
    assert_eq!(
        measure_selected_source_work(
            stack,
            Some(owner),
            sample(ROOT_TCB, 0x17_0000, 0x18_0000, 0x16_0000),
        ),
        Err(SourceWorkStackError::NonDescendingStack),
    );
    assert_eq!(
        measure_selected_source_work(
            stack,
            Some(owner),
            sample(ROOT_TCB, 0x18_0000, 0x17_0000, 0x17_8000),
        ),
        Err(SourceWorkStackError::NonDescendingStack),
    );
}

#[test]
fn source_kind_and_generation_remain_part_of_the_exact_selected_identity() {
    let stack = root_stack();
    let owner = selected(SourceWorkKind::Fsd, 47);
    let location = sample(ROOT_TCB, 0x18_0000, 0x17_c000, 0x17_7000);
    let first: SourceWorkStackWitness =
        measure_selected_source_work(stack, Some(owner), location).unwrap();
    assert_eq!(first.owner(), owner);
    assert_eq!(first.selected_headroom_bytes(), 0x7_7000);

    let other_kind = selected(SourceWorkKind::Pnp, 47);
    let later_generation = selected(SourceWorkKind::Fsd, 48);
    assert_eq!(
        measure_selected_source_work(stack, Some(other_kind), location)
            .unwrap()
            .owner(),
        other_kind,
    );
    assert_eq!(
        measure_selected_source_work(stack, Some(later_generation), location)
            .unwrap()
            .owner(),
        later_generation,
    );
    assert_ne!(first.owner(), other_kind);
    assert_ne!(first.owner(), later_generation);
}

#[test]
fn selected_work_must_belong_to_its_exact_route_lane() {
    let stack = root_stack();
    let location = sample(ROOT_TCB, 0x18_0000, 0x17_c000, 0x17_7000);
    let mut owner = selected(SourceWorkKind::Ioctl, 53);
    owner.dispatch_lane.generation += 1;
    assert_eq!(
        measure_selected_source_work(stack, Some(owner), location),
        Err(SourceWorkStackError::MismatchedOwner),
    );
}

#[test]
fn first_valid_pnp_and_fsd_receipts_survive_global_ioctl_sampling() {
    let prior_ioctl_low_water = 900_000;
    let higher_headroom = 920_000;
    let mut seen = SourceWorkKind::Ioctl.trace_bit();
    let pnp_bit = SourceWorkKind::Pnp.trace_bit();
    let fsd_bit = SourceWorkKind::Fsd.trace_bit();

    // After eight IOCTL samples, the global quota and low-water filter would
    // hide the first PnP and FSD selections unless each kind gets one receipt.
    assert!(should_trace_selected_source_work(
        9, higher_headroom, prior_ioctl_low_water, seen & pnp_bit == 0,
    ));
    seen |= pnp_bit;
    assert!(should_trace_selected_source_work(
        10, higher_headroom, prior_ioctl_low_water, seen & fsd_bit == 0,
    ));
    seen |= fsd_bit;
    assert!(!should_trace_selected_source_work(
        11, higher_headroom, prior_ioctl_low_water, seen & pnp_bit == 0,
    ));
    assert_eq!(seen.count_ones(), 3);

    // Existing global quota, powers of two, and lower headroom still report.
    assert!(should_trace_selected_source_work(8, higher_headroom, prior_ioctl_low_water, false));
    assert!(should_trace_selected_source_work(16, higher_headroom, prior_ioctl_low_water, false));
    assert!(should_trace_selected_source_work(17, 899_999, prior_ioctl_low_water, false));
}
