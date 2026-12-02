//! KVM 46816201725: a parked NtUserProcessConnect copied another dispatch's
//! 34-WCHAR winlogon text from the global ARG page as a successful USERCONNECT.

use super::{capture_userconnect_output, ArgSlotLease, ArgSlotPool, DispatchContext,
            DispatchReturn, SharedPageClientIdentity, SharedPageLeaseIdentity,
            SharedPageProvisionalIdentity, UserconnectOutputClaim, USERCONNECT_BYTES,
            USERCONNECT_SLOT_BYTES};

const SHARED_ARG: u64 = 0x100_071a_0000;
const CAPTURE_BASE: u64 = SHARED_ARG + 0x3000;
const PROCESS_CONNECT: u64 = 0x10fa;

fn owner(dispatch_id: u64, ssn: u64, pi: u32) -> SharedPageProvisionalIdentity {
    SharedPageProvisionalIdentity {
        dispatch_id,
        client: SharedPageClientIdentity {
            pi, pid: pi as u64 * 8 + 1, generation: 3,
            tid: pi as u64 * 16 + 1, badge: pi as u64 + 30, tcb: pi as u64 + 0x400,
        },
        request_ssn: ssn,
        request_kind: 1,
    }
}

fn entered(owner: SharedPageProvisionalIdentity) -> SharedPageLeaseIdentity {
    SharedPageLeaseIdentity {
        dispatch: DispatchContext {
            lane: nt_component_suspension::LaneHandle { index: 11, generation: 1 },
            dispatch_id: owner.dispatch_id,
            ssn: owner.request_ssn,
            ..DispatchContext::EMPTY
        },
        client: owner.client,
    }
}

fn claim(owner: SharedPageProvisionalIdentity, lease: ArgSlotLease) -> UserconnectOutputClaim {
    UserconnectOutputClaim {
        owner,
        exact: entered(owner),
        lease,
        capture_base: CAPTURE_BASE,
        provider_va: CAPTURE_BASE + lease.slot() as u64 * USERCONNECT_SLOT_BYTES,
        returned: Some(DispatchReturn::HandlerReturned(0)),
        status: 0,
    }
}

fn real_userconnect() -> [u8; USERCONNECT_BYTES] {
    let mut bytes = [0u8; USERCONNECT_BYTES];
    bytes[0x10..0x18].copy_from_slice(&0x9a96_1010u64.to_le_bytes());
    bytes[0x18..0x20].copy_from_slice(&0x9a96_2000u64.to_le_bytes());
    bytes[0x28..0x30].copy_from_slice(&0xff0b_2000_00u64.to_le_bytes());
    bytes
}

fn winlogon_text_in_shared_page() -> [u8; USERCONNECT_BYTES] {
    let mut bytes = [0u8; USERCONNECT_BYTES];
    let text = " Loading your personal settings...";
    assert_eq!(text.encode_utf16().count(), 34);
    for (offset, character) in text.encode_utf16().enumerate() {
        bytes[offset * 2..offset * 2 + 2].copy_from_slice(&character.to_le_bytes());
    }
    // All three old `staged_userconnect_has_sharedinfo` fields are nonzero.
    assert_eq!(u64::from_le_bytes(bytes[0x10..0x18].try_into().unwrap()), 0x0075_006f_0079_0020);
    assert_eq!(u64::from_le_bytes(bytes[0x18..0x20].try_into().unwrap()), 0x0065_0070_0020_0072);
    assert_eq!(u64::from_le_bytes(bytes[0x28..0x30].try_into().unwrap()), 0x0073_0020_006c_0061);
    bytes
}

#[test]
fn amd64_userconnect_captures_the_full_slot_including_its_pointer_sized_tail() {
    // ReactOS's 0x124 assertion is guarded by _M_IX86. The installed AMD64
    // user32 passes sizeof(USERCONNECT) == 0x240, as KVM 46822997415 showed.
    // A truncated but otherwise authentic prefix must not be published.
    assert_eq!(USERCONNECT_BYTES, 0x240);
    assert_eq!(USERCONNECT_SLOT_BYTES as usize, USERCONNECT_BYTES);

    let mut slots = ArgSlotPool::<1>::new();
    let process_connect = owner(3186, PROCESS_CONNECT, 7);
    let lease = slots.reserve(process_connect).unwrap();
    slots.enter(process_connect, entered(process_connect)).unwrap();
    let mut expected = [0u8; USERCONNECT_BYTES];
    expected[0x10..0x18].copy_from_slice(&0x9a96_1010u64.to_le_bytes());
    expected[0x18..0x20].copy_from_slice(&0x9a96_2000u64.to_le_bytes());
    expected[0x28..0x30].copy_from_slice(&0xff0b_2000_00u64.to_le_bytes());
    expected[0x238..0x240].copy_from_slice(&0x1234_5678_9abc_def0u64.to_le_bytes());
    let physical = [(CAPTURE_BASE + lease.slot() as u64 * USERCONNECT_SLOT_BYTES, expected)];
    let captured = capture(&slots, claim(process_connect, lease), &physical).unwrap();
    assert_eq!(captured, expected, "the last AMD64 USERCONNECT word must survive capture");
}

/// Read each physical stand-in by provider VA, as the native adapter must.
/// Supplying arbitrary bytes alongside a claimed VA would not test provenance.
fn capture<const N: usize>(
    slots: &ArgSlotPool<N>,
    claim: UserconnectOutputClaim,
    memory: &[(u64, [u8; USERCONNECT_BYTES])],
) -> Option<[u8; USERCONNECT_BYTES]> {
    capture_userconnect_output(slots, claim, |provider_va, output| {
        let Some((_, bytes)) = memory.iter().find(|(va, _)| *va == provider_va) else {
            return false;
        };
        if output.len() != USERCONNECT_BYTES {
            return false;
        }
        output.copy_from_slice(bytes);
        true
    })
}

#[test]
fn exact_entered_slot_returns_only_its_own_userconnect_after_nested_text_marshal() {
    let mut slots = ArgSlotPool::<2>::new();
    let outer = owner(3186, PROCESS_CONNECT, 21);
    let outer_lease = slots.reserve(outer).unwrap();
    slots.enter(outer, entered(outer)).unwrap();
    assert_eq!(slots.entered_lease(outer, entered(outer), outer_lease.slot()), Some(outer_lease));
    assert_eq!(slots.entered_lease(owner(3186, PROCESS_CONNECT, 8), entered(outer), outer_lease.slot()), None);
    assert_eq!(slots.entered_lease(outer, entered(owner(3187, PROCESS_CONNECT, 21)), outer_lease.slot()), None);
    let nested = owner(3187, 0x11d9, 8);
    let nested_lease = slots.reserve(nested).unwrap();
    slots.enter(nested, entered(nested)).unwrap();

    let expected = real_userconnect();
    let text = winlogon_text_in_shared_page();
    let outer_claim = claim(outer, outer_lease);
    let nested_va = CAPTURE_BASE + nested_lease.slot() as u64 * USERCONNECT_SLOT_BYTES;
    let memory = [(outer_claim.provider_va, expected),
                  (SHARED_ARG, text),
                  (nested_va, expected)];
    assert_ne!(outer_claim.provider_va, SHARED_ARG);
    assert_eq!(capture(&slots, outer_claim, &memory), Some(expected));
    assert_eq!(capture(&slots,
        UserconnectOutputClaim { provider_va: SHARED_ARG, ..outer_claim }, &memory), None,
        "a nonzero UTF-16 shared page belongs to the nested text dispatch");
    assert_eq!(capture(&slots,
        UserconnectOutputClaim {
            lease: nested_lease,
            provider_va: nested_va,
            ..outer_claim
        }, &memory), None, "another dispatch's slot is not the outer output");
}

#[test]
fn stale_slot_generation_and_missing_physical_terminal_cannot_publish_output() {
    let mut slots = ArgSlotPool::<1>::new();
    let outer = owner(3186, PROCESS_CONNECT, 21);
    let lease = slots.reserve(outer).unwrap();
    slots.enter(outer, entered(outer)).unwrap();
    let exact = claim(outer, lease);
    let bytes = real_userconnect();
    let memory = [(exact.provider_va, bytes)];
    for returned in [None, Some(DispatchReturn::Refused(0)),
                     Some(DispatchReturn::HandlerReturned(1))] {
        assert_eq!(capture(&slots,
            UserconnectOutputClaim { returned, ..exact }, &memory), None);
    }

    slots.complete(entered(outer), DispatchReturn::HandlerReturned(0), 0, true).unwrap();
    let replacement = owner(3190, PROCESS_CONNECT, 21);
    let fresh = slots.reserve(replacement).unwrap();
    slots.enter(replacement, entered(replacement)).unwrap();
    assert_eq!(fresh.slot(), lease.slot());
    assert_ne!(fresh.generation(), lease.generation());
    assert_eq!(capture(&slots, exact, &memory), None,
        "a reused numeric slot cannot authenticate the old dispatch");
}
