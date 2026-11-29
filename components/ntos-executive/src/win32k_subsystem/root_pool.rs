//! Root-owned shared allocations never access component-private allocation metadata.
//!
//! Private catalog admission requires an unpinned, newly allocated shared block under the
//! physical pool lock. These receipts instead install an exclusive native pin before publishing
//! any address, so private input, Event, and Timer lookup cannot adopt their backing. Embedded
//! File/device objects are exposed only through canonical projections and their retirement
//! preflights, not through component-private allocation leases.

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RootPoolError {
    BusyNoEffect,
    InvalidIdentity,
    InsufficientResources,
    Indeterminate,
}

#[derive(Clone, Copy)]
pub(crate) struct RootProviderPoolAllocation {
    packet: ProviderPoolPacketLease,
    pin: SharedPoolPin,
}

impl RootProviderPoolAllocation {
    pub(crate) fn address(self) -> u64 {
        self.packet.address()
    }
    pub(crate) fn length(self) -> u64 {
        self.packet.length as u64
    }
    pub(crate) fn packet_lease(self) -> ProviderPoolPacketLease {
        self.packet
    }
}

fn pool_error(error: shared_pool::PoolError) -> RootPoolError {
    match error {
        shared_pool::PoolError::OutOfMemory
        | shared_pool::PoolError::GenerationExhausted
        | shared_pool::PoolError::ArenaExhausted
        | shared_pool::PoolError::PinExhausted => RootPoolError::InsufficientResources,
        shared_pool::PoolError::Corrupt => RootPoolError::Indeterminate,
        _ => RootPoolError::InvalidIdentity,
    }
}

unsafe fn validate_packet_range(lease: ProviderPoolPacketLease) -> Result<(), RootPoolError> {
    let provider = crate::current_win32k_provider_domain().ok_or(RootPoolError::InvalidIdentity)?;
    if provider != lease.provider
        || !provider_pool_contains(lease.pointer)
        || lease.length == 0
        || lease.length as u64 > lease.capacity
        || !lease.pointer.checked_add(lease.capacity).is_some_and(|end| {
            end <= WIN32K_POOL_VADDR + WIN32K_POOL_FRAMES * 0x1000
        })
        || registered_provider_wait_domain() != Some(lease.provider)
        || !provider_pool_ready()
    {
        return Err(RootPoolError::InvalidIdentity);
    }
    Ok(())
}

// The caller owns the physical pool lock; this helper never enters a private catalog.
unsafe fn validate_packet_locked(lease: ProviderPoolPacketLease) -> Result<(), RootPoolError> {
    if registered_provider_wait_domain() != Some(lease.provider) {
        return Err(RootPoolError::InvalidIdentity);
    }
    let memory = ProviderPoolMemory;
    let offset = lease.pointer - WIN32K_POOL_VADDR;
    let identity = shared_pool::allocation_identity(&memory, offset).map_err(pool_error)?;
    let capacity = shared_pool::allocation_capacity(&memory, offset).map_err(pool_error)?;
    if identity != lease.allocation || capacity != lease.capacity {
        return Err(RootPoolError::InvalidIdentity);
    }
    Ok(())
}

unsafe fn capture_packet_preflight(
    pointer: u64,
    length: usize,
    generation: u64,
) -> Result<nt_provider_wait::ProviderDomainIdentity, RootPoolError> {
    let provider = crate::current_win32k_provider_domain().ok_or(RootPoolError::InvalidIdentity)?;
    if generation == 0 || !provider_pool_contains(pointer) || length == 0
        || length as u64 >= WIN32K_POOL_FRAMES * 0x1000
        || !pointer.checked_add(length as u64).is_some_and(|end| {
            end <= WIN32K_POOL_VADDR + WIN32K_POOL_FRAMES * 0x1000
        })
        || registered_provider_wait_domain() != Some(provider)
        || !provider_pool_ready()
    {
        return Err(RootPoolError::InvalidIdentity);
    }
    Ok(provider)
}

/// The physical pool lock is held. A generation from the authenticated provider Call names
/// the exact pinned packet; a later allocation at the same address cannot replace it.
unsafe fn capture_packet_identity_locked(
    memory: &ProviderPoolMemory,
    pointer: u64,
    length: usize,
    generation: u64,
) -> Result<(shared_pool::AllocationIdentity, u64), RootPoolError> {
    let offset = pointer - WIN32K_POOL_VADDR;
    let allocation = shared_pool::allocation_identity(memory, offset).map_err(pool_error)?;
    let capacity = shared_pool::allocation_capacity(memory, offset).map_err(pool_error)?;
    if allocation.allocation_generation != generation || capacity < length as u64 {
        return Err(RootPoolError::InvalidIdentity);
    }
    Ok((allocation, capacity))
}

/// Capture a component-owned query packet and pin its exact generation in one physical-lock
/// scope. Busy has no pool effect; the caller must retain its original Call and Reply for retry.
pub(crate) unsafe fn try_capture_and_pin_root_provider_pool_packet(
    pointer: u64,
    length: usize,
    generation: u64,
) -> Result<(ProviderPoolPacketLease, Vec<u8>, SharedPoolPin), RootPoolError> {
    let provider = capture_packet_preflight(pointer, length, generation)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length).map_err(|_| RootPoolError::InsufficientResources)?;
    bytes.resize(length, 0);
    let _pool = try_provider_pool_lock().ok_or(RootPoolError::BusyNoEffect)?;
    if registered_provider_wait_domain() != Some(provider) {
        return Err(RootPoolError::InvalidIdentity);
    }
    let mut memory = ProviderPoolMemory;
    let (allocation, capacity) = capture_packet_identity_locked(&memory, pointer, length, generation)?;
    let native = match shared_pool::pin_exclusive(&mut memory, allocation) {
        Ok(pin) => pin,
        Err(shared_pool::PoolError::Corrupt) => {
            // A pin-token write may have entered before the header write failed. Retain the
            // physical owner rather than reporting a retryable no-effect refusal.
            crate::provider_bugcheck::report(0xc4, [pointer, length as u64, generation, 119]);
        }
        Err(error) => return Err(pool_error(error)),
    };
    core::ptr::copy_nonoverlapping(pointer as *const u8, bytes.as_mut_ptr(), length);
    let lease = ProviderPoolPacketLease {
        pointer, length, provider, allocation, capacity,
    };
    let pin = SharedPoolPin { provider, allocation, native };
    Ok((lease, bytes, pin))
}

/// Copy the provider's already pinned packet in one root lock scope. The provider retains its
/// pin until the exact service Reply; root must not acquire a second pin. Busy reads no packet
/// bytes and leaves the original Call/Reply and generation in its retained Work.
pub(crate) unsafe fn try_capture_root_provider_pool_packet_by_generation(
    pointer: u64,
    length: usize,
    generation: u64,
) -> Result<(ProviderPoolPacketLease, Vec<u8>), RootPoolError> {
    let provider = capture_packet_preflight(pointer, length, generation)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length).map_err(|_| RootPoolError::InsufficientResources)?;
    bytes.resize(length, 0);
    let _pool = try_provider_pool_lock().ok_or(RootPoolError::BusyNoEffect)?;
    if registered_provider_wait_domain() != Some(provider) {
        return Err(RootPoolError::InvalidIdentity);
    }
    let memory = ProviderPoolMemory;
    let (allocation, capacity) = capture_packet_identity_locked(&memory, pointer, length, generation)?;
    core::ptr::copy_nonoverlapping(pointer as *const u8, bytes.as_mut_ptr(), length);
    Ok((ProviderPoolPacketLease { pointer, length, provider, allocation, capacity }, bytes))
}

pub(crate) unsafe fn try_capture_root_provider_pool_packet(
    lease: ProviderPoolPacketLease,
) -> Result<Vec<u8>, RootPoolError> {
    validate_packet_range(lease)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(lease.length).map_err(|_| RootPoolError::InsufficientResources)?;
    bytes.resize(lease.length, 0);
    let _pool = try_provider_pool_lock().ok_or(RootPoolError::BusyNoEffect)?;
    validate_packet_locked(lease)?;
    core::ptr::copy_nonoverlapping(lease.pointer as *const u8, bytes.as_mut_ptr(), lease.length);
    Ok(bytes)
}

/// A held component lock is not evidence that a retained packet has gone stale.
pub(crate) unsafe fn try_provider_pool_packet_lease_live(
    lease: ProviderPoolPacketLease,
) -> Result<bool, RootPoolError> {
    validate_packet_range(lease)?;
    let _pool = try_provider_pool_lock().ok_or(RootPoolError::BusyNoEffect)?;
    let memory = ProviderPoolMemory;
    let offset = lease.pointer - WIN32K_POOL_VADDR;
    let identity = shared_pool::allocation_identity(&memory, offset);
    let capacity = shared_pool::allocation_capacity(&memory, offset);
    match (identity, capacity) {
        (Ok(identity), Ok(capacity)) => Ok(identity == lease.allocation && capacity == lease.capacity),
        (Err(shared_pool::PoolError::Corrupt), _) | (_, Err(shared_pool::PoolError::Corrupt)) => {
            Err(RootPoolError::Indeterminate)
        }
        _ => Ok(false),
    }
}

pub(crate) unsafe fn try_publish_root_provider_pool_packet(
    lease: ProviderPoolPacketLease,
    bytes: &[u8],
) -> Result<(), RootPoolError> {
    if bytes.len() != lease.length {
        return Err(RootPoolError::InvalidIdentity);
    }
    validate_packet_range(lease)?;
    let _pool = try_provider_pool_lock().ok_or(RootPoolError::BusyNoEffect)?;
    validate_packet_locked(lease)?;
    core::ptr::copy_nonoverlapping(bytes.as_ptr(), lease.pointer as *mut u8, bytes.len());
    Ok(())
}

/// Release an exact component packet pin without waiting for a suspended component lane.
/// Busy changes neither the pin nor its allocation; callers retain both for a later root turn.
pub(crate) unsafe fn try_release_root_provider_pool_packet_pin(
    lease: ProviderPoolPacketLease,
    pin: SharedPoolPin,
) -> Result<(), RootPoolError> {
    if pin.provider != lease.provider || pin.allocation != lease.allocation {
        return Err(RootPoolError::InvalidIdentity);
    }
    validate_packet_range(lease)?;
    let _pool = try_provider_pool_lock().ok_or(RootPoolError::BusyNoEffect)?;
    validate_packet_locked(lease)?;
    match shared_pool::release_pin(&mut ProviderPoolMemory, pin.native) {
        Ok(()) => Ok(()),
        Err(shared_pool::PoolError::Corrupt) => {
            crate::provider_bugcheck::report(0xc4, [lease.pointer, lease.length as u64, 0, 120]);
        }
        // A release failure after lock entry cannot establish that the pin still exists.
        Err(_) => Err(RootPoolError::Indeterminate),
    }
}

pub(crate) unsafe fn try_allocate_root_provider_pool_allocation(
    length: u64,
) -> Result<RootProviderPoolAllocation, RootPoolError> {
    try_allocate_root_provider_pool_allocation_with(length, |_| {})
}

/// Initialize a root-owned packet before releasing the same lock that allocated and pinned it.
/// The initializer may only write the new packet; it must not reenter the pool.
pub(crate) unsafe fn try_allocate_root_provider_pool_allocation_with(
    length: u64,
    initialize: impl FnOnce(ProviderPoolPacketLease),
) -> Result<RootProviderPoolAllocation, RootPoolError> {
    let length = usize::try_from(length).map_err(|_| RootPoolError::InsufficientResources)?;
    if length == 0 || length as u64 >= WIN32K_POOL_FRAMES * 0x1000 {
        return Err(RootPoolError::InsufficientResources);
    }
    let provider = crate::current_win32k_provider_domain().ok_or(RootPoolError::InvalidIdentity)?;
    if registered_provider_wait_domain() != Some(provider) || !provider_pool_ready() {
        return Err(RootPoolError::InvalidIdentity);
    }
    let _pool = try_provider_pool_lock().ok_or(RootPoolError::BusyNoEffect)?;
    if registered_provider_wait_domain() != Some(provider) {
        return Err(RootPoolError::InvalidIdentity);
    }
    let mut memory = ProviderPoolMemory;
    let allocation = match shared_pool::allocate(&mut memory, length as u64, true) {
        Ok(allocation) => allocation,
        Err(shared_pool::PoolError::Corrupt) => {
            // The allocator may already have changed a header; never replay this allocation.
            crate::provider_bugcheck::report(0xc4, [length as u64, 0, 0, 115]);
        }
        Err(error) => return Err(pool_error(error)),
    };
    let native = match shared_pool::pin_exclusive(&mut memory, allocation.identity) {
        Ok(pin) => pin,
        Err(shared_pool::PoolError::Corrupt) => {
            crate::provider_bugcheck::report(0xc4, [allocation.payload_offset, length as u64, 0, 116]);
        }
        Err(error) => {
            // Known pin refusal precedes mutation; rollback remains inside this same lock.
            if shared_pool::free(&mut memory, allocation.payload_offset).is_err() {
                crate::provider_bugcheck::report(0xc4, [allocation.payload_offset, length as u64, 0, 117]);
            }
            return Err(pool_error(error));
        }
    };
    let owned = RootProviderPoolAllocation {
        packet: ProviderPoolPacketLease {
            pointer: WIN32K_POOL_VADDR + allocation.payload_offset,
            length,
            provider,
            allocation: allocation.identity,
            capacity: allocation.capacity,
        },
        pin: SharedPoolPin { provider, allocation: allocation.identity, native },
    };
    initialize(owned.packet);
    Ok(owned)
}

/// Only `Ok` consumes the caller's owned receipt; Busy and preflight failures retain it.
pub(crate) unsafe fn try_retire_root_provider_pool_allocation(
    allocation: RootProviderPoolAllocation,
) -> Result<(), RootPoolError> {
    let lease = allocation.packet;
    if allocation.pin.provider != lease.provider || allocation.pin.allocation != lease.allocation {
        return Err(RootPoolError::InvalidIdentity);
    }
    validate_packet_range(lease)?;
    let _pool = try_provider_pool_lock().ok_or(RootPoolError::BusyNoEffect)?;
    validate_packet_locked(lease)?;
    match shared_pool::retire_pinned(&mut ProviderPoolMemory, allocation.pin.native) {
        Ok(_) => Ok(()),
        Err(shared_pool::PoolError::Corrupt) => {
            // A partially changed free list cannot authorize either reuse or a stale retry.
            crate::provider_bugcheck::report(0xc4, [lease.pointer, lease.length as u64, 0, 118]);
        }
        Err(error) => Err(pool_error(error)),
    }
}

pub(crate) unsafe fn allocate_root_provider_pool_allocation(
    length: u64,
) -> Option<RootProviderPoolAllocation> {
    let length = usize::try_from(length).ok()?;
    if length == 0 {
        return None;
    }
    let provider = crate::current_win32k_provider_domain()?;
    if registered_provider_wait_domain() != Some(provider) {
        return None;
    }
    let _pool = provider_pool_lock()?;
    let mut memory = ProviderPoolMemory;
    let allocation = shared_pool::allocate(&mut memory, length as u64, true).ok()?;
    let native = match shared_pool::pin_exclusive(&mut memory, allocation.identity) {
        Ok(pin) => pin,
        Err(_) => {
            if shared_pool::free(&mut memory, allocation.payload_offset).is_err() {
                crate::provider_bugcheck::report(
                    0xc4,
                    [allocation.payload_offset, length as u64, 0, 114],
                );
            }
            return None;
        }
    };
    Some(RootProviderPoolAllocation {
        packet: ProviderPoolPacketLease {
            pointer: WIN32K_POOL_VADDR + allocation.payload_offset,
            length,
            provider,
            allocation: allocation.identity,
            capacity: allocation.capacity,
        },
        pin: SharedPoolPin {
            provider,
            allocation: allocation.identity,
            native,
        },
    })
}

/// The caller must retire canonical object, reference, and Event owners before this native effect.
/// A refusal leaves the exact receipt held; an address alone never authorizes freeing a replacement.
pub(crate) unsafe fn retire_root_provider_pool_allocation(
    allocation: RootProviderPoolAllocation,
) -> bool {
    if crate::current_win32k_provider_domain() != Some(allocation.packet.provider) {
        return false;
    }
    retire_pinned_root_provider_pool_packet(allocation.packet, allocation.pin)
}

/// Root catalog admission precedes any read of the optional shared GUI arena.
pub(crate) fn root_provider_pool_census() -> Option<ProviderPoolCensus> {
    let provider = crate::current_win32k_provider_domain()?;
    if registered_provider_wait_domain() != Some(provider) {
        return None;
    }
    Some(provider_pool_census())
}
