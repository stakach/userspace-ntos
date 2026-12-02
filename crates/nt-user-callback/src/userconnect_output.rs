//! Exact output ownership for a parked NtUserProcessConnect dispatch.

use crate::{ArgSlotLease, ArgSlotPool, DispatchReturn, SharedPageLeaseIdentity,
            SharedPageProvisionalIdentity};

/// AMD64 USERCONNECT, including its pointer-sized SHAREDINFO and WNDMSG tail.
/// ReactOS's 0x124 sizeof assertion applies only to x86.
pub const USERCONNECT_BYTES: usize = 0x240;
pub const USERCONNECT_SLOT_BYTES: u64 = 0x240;

/// The provider-visible output address and exact entered dispatch that owns it.
#[derive(Clone, Copy, Debug)]
pub struct UserconnectOutputClaim {
    pub owner: SharedPageProvisionalIdentity,
    pub exact: SharedPageLeaseIdentity,
    pub lease: ArgSlotLease,
    pub capture_base: u64,
    pub provider_va: u64,
    pub returned: Option<DispatchReturn>,
    pub status: u64,
}

/// Capture only from the exact entered provider slot after the physical handler returned.
/// The reader receives the authenticated slot address; a shared marshal page or another
/// dispatch's slot is never read on this path.
pub fn capture_userconnect_output<const N: usize>(
    slots: &ArgSlotPool<N>,
    claim: UserconnectOutputClaim,
    mut read_provider: impl FnMut(u64, &mut [u8]) -> bool,
) -> Option<[u8; USERCONNECT_BYTES]> {
    let expected_va = claim.capture_base.checked_add(
        (claim.lease.slot() as u64).checked_mul(USERCONNECT_SLOT_BYTES)?,
    )?;
    if claim.capture_base == 0
        || claim.provider_va != expected_va
        || claim.owner.request_ssn != 0x10fa
        || claim.exact.dispatch.ssn != 0x10fa
        || claim.exact.dispatch.dispatch_id != claim.owner.dispatch_id
        || claim.exact.client != claim.owner.client
        || claim.status != 0
        || !slots.owns(claim.lease, claim.owner)
        || slots.can_complete(claim.exact, claim.returned?, claim.status, true).is_err()
    {
        return None;
    }
    let mut output = [0u8; USERCONNECT_BYTES];
    read_provider(claim.provider_va, &mut output).then_some(output)
}
