//! Retained provider targets for pending buffered device controls.

use super::*;
use nt_provider_wait::{ProviderAllocationPin, ProviderStackLanePin};

#[must_use = "retain the target until the exact operation is terminal and acknowledged"]
pub(super) enum PinnedIoctlOutput {
    None,
    Stack(ProviderStackLanePin),
    Pool(ProviderAllocationPin),
    Image,
}

#[derive(Clone, Copy)]
pub(crate) enum RootIoctlOutputTarget {
    Pool {
        provider: nt_provider_wait::ProviderDomainIdentity,
        identity: shared_pool::AllocationIdentity,
        address: u64,
        length: u64,
    },
    Image {
        provider: nt_provider_wait::ProviderDomainIdentity,
        map_owner: u64,
        address: u64,
        length: u64,
    },
}

fn writable_image_range(address: u64, length: u64) -> bool {
    let Some(end) = address.checked_add(length) else {
        return false;
    };
    if length == 0 || address < WIN32K_CODE_VA || end > WIN32K_CODE_VA + WIN32K_IMAGE_BYTES {
        return false;
    }
    let first = ((address - WIN32K_CODE_VA) / 0x1000) as usize;
    let last = ((end - 1 - WIN32K_CODE_VA) / 0x1000) as usize;
    code_rights()[first..=last]
        .iter()
        .all(|&rights| rights == RW_NX)
}

/// Pin exactly the caller-visible target. The stack receipt also fences activation retirement;
/// the allocation receipt makes an ExFreePool* call refuse the allocation until publication ends.
pub(super) unsafe fn pin_output(
    activation: ProviderStackEventActivation,
    address: u64,
    length: u64,
) -> Result<PinnedIoctlOutput, i32> {
    if length == 0 {
        return Ok(PinnedIoctlOutput::None);
    }
    if address == 0 || address.checked_add(length).is_none() {
        return Err(STATUS_INVALID_PARAMETER_I32);
    }
    {
        let mut metadata = ProviderMetadataGuard::acquire();
        if let Some(catalog) = provider_input::stack_catalog_mut(&mut metadata) {
            if catalog.resolve(address, length).is_ok() {
                return catalog
                    .pin_active_range(activation, address, length)
                    .map(|(_, pin)| PinnedIoctlOutput::Stack(pin))
                    .map_err(|_| STATUS_ACCESS_VIOLATION_I32);
            }
        }
    }
    if provider_pool_contains(address) {
        let pin = with_provider_allocations(|catalog| catalog.pin_containing(address, length))
            .ok_or(STATUS_NOT_SUPPORTED_I32)?
            .map(|(_, pin)| pin)
            .map_err(|_| STATUS_ACCESS_VIOLATION_I32)?;
        // The component pin owns this allocation; root validates physical provenance
        // after its retained Call has been parked, before any device effect.
        return Ok(PinnedIoctlOutput::Pool(pin));
    }
    // CODE_RIGHTS is finalized by the root loader; the provider's copy may still contain its
    // default rights. This is only preliminary admission. Root capture checks its own loaded
    // image rights before the operation is issued or any completion target is written.
    if writable_image_range(address, length)
        && WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire) != 0
        && registered_provider_wait_domain().is_some()
    {
        return Ok(PinnedIoctlOutput::Image);
    }
    Err(STATUS_ACCESS_VIOLATION_I32)
}

pub(super) unsafe fn release_output(pin: PinnedIoctlOutput) {
    let released = match pin {
        PinnedIoctlOutput::None | PinnedIoctlOutput::Image => true,
        PinnedIoctlOutput::Stack(pin) => {
            let mut metadata = ProviderMetadataGuard::acquire();
            provider_input::stack_catalog_mut(&mut metadata)
                .is_some_and(|catalog| catalog.release_pin(pin).is_ok())
        }
        PinnedIoctlOutput::Pool(pin) => {
            with_provider_allocations(|catalog| catalog.release_pin(pin).is_ok()) == Some(true)
        }
    };
    if !released {
        crate::provider_bugcheck::report(0xc4, [W32_FILE_IOCTL_LABEL, 0, 0, 1]);
    }
}

/// Root-side non-stack provenance. The root's CODE_RIGHTS is authoritative for image writes.
/// A stack target must instead use the retained physical lane's authenticated alias; this
/// function deliberately cannot turn an arbitrary pointer into one.
pub(crate) unsafe fn try_capture_root_output(
    address: u64,
    length: u64,
) -> Result<Option<RootIoctlOutputTarget>, RootPoolError> {
    let provider = registered_provider_wait_domain().ok_or(RootPoolError::InvalidIdentity)?;
    if length == 0 || address == 0 || address.checked_add(length).is_none() {
        return Ok(None);
    }
    if provider_pool_contains(address) {
        if !provider_pool_ready() { return Err(RootPoolError::InvalidIdentity); }
        let _guard = try_provider_pool_lock().ok_or(RootPoolError::BusyNoEffect)?;
        let location = match shared_pool::containing_allocation(
            &ProviderPoolMemory,
            address - WIN32K_POOL_VADDR,
            length,
        ) {
            Ok(location) => Some(location),
            Err(shared_pool::PoolError::Corrupt) => return Err(RootPoolError::Indeterminate),
            Err(_) => None,
        };
        return Ok(location.map(|location| RootIoctlOutputTarget::Pool {
            provider,
            identity: location.identity,
            address,
            length,
        }));
    }
    if writable_image_range(address, length) {
        let map_owner = WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire);
        if map_owner != 0 {
            return Ok(Some(RootIoctlOutputTarget::Image {
                provider,
                map_owner,
                address,
                length,
            }));
        }
    }
    Ok(None)
}

/// Legacy root callers retain their existing synchronous contract. Buffered IOCTL admission
/// uses the typed one-attempt variant above because its original Call may hold the pool lock.
pub(crate) unsafe fn capture_root_output(
    address: u64,
    length: u64,
) -> Option<RootIoctlOutputTarget> {
    loop {
        match try_capture_root_output(address, length) {
            Ok(target) => return target,
            Err(RootPoolError::BusyNoEffect) => crate::yield_now(),
            Err(_) => return None,
        }
    }
}

impl RootIoctlOutputTarget {
    pub(crate) fn address(self) -> u64 {
        match self {
            Self::Pool { address, .. } | Self::Image { address, .. } => address,
        }
    }

    pub(crate) fn length(self) -> u64 {
        match self {
            Self::Pool { length, .. } | Self::Image { length, .. } => length,
        }
    }

    pub(crate) unsafe fn try_is_live(self) -> Result<bool, RootPoolError> {
        match self {
            Self::Pool {
                provider,
                identity,
                address,
                length,
            } => {
                if registered_provider_wait_domain() != Some(provider) {
                    return Ok(false);
                }
                if !provider_pool_ready() {
                    return Err(RootPoolError::InvalidIdentity);
                }
                let _guard = try_provider_pool_lock().ok_or(RootPoolError::BusyNoEffect)?;
                match shared_pool::containing_allocation(
                    &ProviderPoolMemory,
                    address - WIN32K_POOL_VADDR,
                    length,
                ) {
                    Ok(location) => Ok(location.identity == identity),
                    Err(shared_pool::PoolError::Corrupt) => Err(RootPoolError::Indeterminate),
                    Err(_) => Ok(false),
                }
            }
            Self::Image {
                provider,
                map_owner,
                address,
                length,
            } => {
                Ok(registered_provider_wait_domain() == Some(provider)
                    && WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire) == map_owner
                    && writable_image_range(address, length))
            }
        }
    }

    /// Buffered IOCTL publication still uses its older boolean target contract. Keep that
    /// caller working until its retained terminal owner handles Busy separately.
    pub(crate) unsafe fn is_live(self) -> bool {
        self.try_is_live().unwrap_or(false)
    }
}
