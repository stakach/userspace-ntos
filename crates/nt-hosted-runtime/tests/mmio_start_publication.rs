//! Which register maps of a driver keep its StartDevice from being published. Runs the production
//! policy against the real per-call ledger; the resource manager is only its mapping query.

use nt_hosted_runtime::{
    MmioRequest, MmioRequestAuthority, MmioRequestBacking, MmioRequestLedger, MmioRequestOwner,
    MmioRequestPhase,
};
use nt_pnp_context::{ContextLeaseIdentity, ContextRegistry};
use nt_status::NtStatus;

const SH_RESOURCE_ADDRESS_KIND_MEMORY: u8 = 1;
const PHYS: u64 = 0x7fb7_d0e8;
const LEN: u64 = 36;
const VA: u64 = 0x7000_00e8;
const RESOURCE_ID: u64 = 61;
const MAPPING_ID: u64 = 101;

struct SharedAddressResource {
    kind: u8,
    resource_index: u8,
}

#[path = "../../../components/ntos-executive/src/hosted_mmio_publication_policy.rs"]
mod hosted_mmio_publication_policy;

fn lease() -> ContextLeaseIdentity {
    let mut registry = ContextRegistry::new();
    registry.publish((), ()).unwrap();
    registry.acquire_active().unwrap().identity()
}

fn owner(
    domain_cookie: u64,
    device_id: u64,
    context_lease: ContextLeaseIdentity,
) -> MmioRequestOwner {
    MmioRequestOwner {
        domain_id: 7,
        domain_cookie,
        authority: MmioRequestAuthority::Pnp {
            device_id,
            context_lease,
        },
    }
}

fn request(owner: MmioRequestOwner, physical_start: u64) -> MmioRequest {
    MmioRequest {
        owner,
        physical_start,
        length: LEN,
        cache: 0,
    }
}

fn mapped(ledger: &mut MmioRequestLedger, owner: MmioRequestOwner, physical_start: u64, va: u64) {
    let receipt = ledger.prepare(request(owner, physical_start)).unwrap();
    ledger
        .complete(
            receipt,
            va,
            MmioRequestBacking::Assigned {
                resource_id: RESOURCE_ID,
                mapping_id: MAPPING_ID,
            },
        )
        .unwrap();
}

fn publication(
    ledger: Option<&MmioRequestLedger>,
    owner: MmioRequestOwner,
    mapping_info: impl FnMut(u64) -> Option<(u64, u64, u64)>,
) -> Result<(), NtStatus> {
    publication_for_resources(
        &[SharedAddressResource {
            kind: SH_RESOURCE_ADDRESS_KIND_MEMORY,
            resource_index: 0,
        }],
        ledger,
        owner,
        mapping_info,
    )
}

fn publication_for_resources(
    resources: &[SharedAddressResource],
    ledger: Option<&MmioRequestLedger>,
    owner: MmioRequestOwner,
    mapping_info: impl FnMut(u64) -> Option<(u64, u64, u64)>,
) -> Result<(), NtStatus> {
    hosted_mmio_publication_policy::validate_receipts(
        resources,
        ledger,
        owner,
        mapping_info,
        |index| (index < 2).then_some(RESOURCE_ID + u64::from(index)),
    )
}

fn live(mapping_id: u64) -> Option<(u64, u64, u64)> {
    (mapping_id == MAPPING_ID).then_some((RESOURCE_ID, PHYS, LEN))
}

/// An AMD PCnet card has its registers in ports and in memory, and its driver uses the ports.
#[test]
fn a_driver_need_not_map_the_memory_it_was_given() {
    let owner = owner(11, 23, lease());
    assert_eq!(publication(None, owner, |_| None), Ok(()));
    assert_eq!(publication(Some(&MmioRequestLedger::new()), owner, |_| None), Ok(()));
}

#[test]
fn a_map_may_stay_or_be_undone() {
    let owner = owner(11, 23, lease());
    let mut ledger = MmioRequestLedger::new();
    mapped(&mut ledger, owner, PHYS, VA);
    assert_eq!(publication(Some(&ledger), owner, live), Ok(()));

    let (receipt, _) = ledger.begin_unmap(owner, VA, LEN).unwrap();
    assert_eq!(publication(Some(&ledger), owner, live), Err(NtStatus::DEVICE_BUSY));
    ledger.acknowledge_unmap(receipt).unwrap();
    assert_eq!(ledger.phase(receipt), None, "a finished call leaves nothing behind");
    assert_eq!(publication(Some(&ledger), owner, |_| None), Ok(()));
}

#[test]
fn a_map_with_an_unknown_outcome_blocks() {
    let owner = owner(11, 23, lease());
    let mut ledger = MmioRequestLedger::new();
    let pending = ledger.prepare(request(owner, PHYS)).unwrap();
    assert_eq!(publication(Some(&ledger), owner, live), Err(NtStatus::DEVICE_BUSY));
    ledger.mark_map_uncertain(pending).unwrap();
    assert_eq!(publication(Some(&ledger), owner, live), Err(NtStatus::DEVICE_BUSY));

    let mut ledger = MmioRequestLedger::new();
    mapped(&mut ledger, owner, PHYS, VA);
    let (receipt, _) = ledger.begin_unmap(owner, VA, LEN).unwrap();
    ledger.mark_unmap_uncertain(receipt).unwrap();
    assert_eq!(publication(Some(&ledger), owner, live), Err(NtStatus::DEVICE_BUSY));
}

#[test]
fn a_map_that_is_not_of_the_assigned_memory_blocks() {
    let owner = owner(11, 23, lease());
    let mut ledger = MmioRequestLedger::new();
    mapped(&mut ledger, owner, PHYS, VA);
    assert_eq!(
        publication(Some(&ledger), owner, |_| Some((RESOURCE_ID, PHYS + 0x1000, LEN))),
        Err(NtStatus::DEVICE_BUSY)
    );
    let ports = [SharedAddressResource { kind: 2, resource_index: 0 }];
    assert_eq!(
        publication_for_resources(&ports, Some(&ledger), owner, live),
        Err(NtStatus::DEVICE_BUSY)
    );
}

#[test]
fn the_maps_of_another_device_do_not_matter() {
    let context = lease();
    let mut ledger = MmioRequestLedger::new();
    ledger.prepare(request(owner(11, 24, context), PHYS)).unwrap();
    assert_eq!(publication(Some(&ledger), owner(11, 23, context), |_| None), Ok(()));
}
