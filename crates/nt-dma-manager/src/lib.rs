//! # `nt-dma-manager` — the DMA Manager core
//!
//! The DMA adapter registry, common-buffer allocator, and fake logical-address
//! decoder (spec: NT DMA/MDL/IOMMU, Milestone 14, §9-§11, §19). DMA logical/device
//! addresses are **allocator-controlled fakes** — never real host physical addresses
//! (spec §10.4, §25). A device may DMA only to a common buffer or MDL slice mapped
//! for it (the IOMMU-facade policy, §19.2). `no_std` + `alloc`; holds no raw driver
//! pointers, only IDs + address/length values.

#![no_std]

extern crate alloc;

use alloc::vec::Vec;

mod coherent_window;
pub mod bounce;
pub mod shared_record;
pub use coherent_window::{CoherentReservationAlias, CoherentReservationGrant, CoherentWindowIdentity};
use coherent_window::{CoherentAliasRecord, CoherentReservation, CoherentReservationState, CoherentWindow};


/// Identifies the requester of a DMA operation (spec §10.1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DmaOwner {
    pub driver_host_id: u64,
    pub driver_host_cookie: u64,
    pub devnode_id: u64,
}

impl DmaOwner {
    pub fn new(driver_host_id: u64, driver_host_cookie: u64, devnode_id: u64) -> Self {
        Self {
            driver_host_id,
            driver_host_cookie,
            devnode_id,
        }
    }
}

/// Why a DMA operation was rejected (spec §17.4, §25).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DmaError {
    /// No such adapter / buffer / mapping (or stale after free).
    StaleId,
    /// The object belongs to a different owner.
    WrongOwner,
    /// The adapter was put back / the device is not usable.
    Inactive,
    /// A parameter (length / logical address) is out of the allowed range.
    OutOfRange,
    /// The logical address is not owned by / mapped for this device (§19.2).
    LogicalViolation,
    /// A live adapter already exists for this owner and address width with different properties.
    AdapterConflict,
    /// Live common buffers or transfer mappings still belong to this adapter.
    AdapterBusy,
    /// An uncertain DMA effect retains its original mapping and cannot be reused.
    Quarantined,
    /// The window has no room now. A transfer that holds a part of it will give that part back.
    WindowBusy,
    /// The window has no room, and nothing that holds a part of it is bound to end.
    WindowExhausted,
}

/// Bus-facing properties supplied by `IoGetDmaAdapter` after validating the caller's
/// `DEVICE_DESCRIPTION`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DmaAdapterRequest {
    pub scatter_gather: bool,
    pub maximum_length: u64,
    pub dma64: bool,
}

impl DmaAdapterRequest {
    /// `MaximumLength` says what the device can move in one transfer, not what the system must
    /// provide: a driver may give the largest value there is. The adapter then supports what fits
    /// in its window with one page more for an unaligned start, and the number of map registers
    /// tells the driver how much that is. `None` when not even one page fits.
    pub fn within_window(self, window_length: u64) -> Option<Self> {
        let largest = (window_length / DMA_PAGE_SIZE).checked_sub(1)? * DMA_PAGE_SIZE;
        (largest != 0).then(|| Self { maximum_length: self.maximum_length.min(largest), ..self })
    }
}

pub const NT5_DEVICE_DESCRIPTION_SIZE: usize = 40;
pub const NT5_DEVICE_DESCRIPTION_MAX_VERSION: u32 = 2;
const DMA_PAGE_SIZE: u64 = 0x1000;

const fn maximum_transfer_map_registers(maximum_length: u64) -> u32 {
    let pages = maximum_length
        .saturating_add(DMA_PAGE_SIZE - 1)
        / DMA_PAGE_SIZE;
    let registers = pages.saturating_add(1);
    if registers > u32::MAX as u64 {
        u32::MAX
    } else {
        registers as u32
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DeviceDescriptionError {
    BufferTooSmall,
    UnsupportedVersion,
    ReservedBitSet,
    InvalidDmaWidth,
    InvalidDmaSpeed,
    InvalidTransport,
}

/// Pointer-free NT5 `DEVICE_DESCRIPTION` supplied to `IoGetDmaAdapter`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Nt5DeviceDescription {
    pub version: u32,
    pub master: bool,
    pub scatter_gather: bool,
    pub demand_mode: bool,
    pub auto_initialize: bool,
    pub dma32: bool,
    pub ignore_count: bool,
    pub dma64: bool,
    pub bus_number: u32,
    pub dma_channel: u32,
    pub interface_type: i32,
    pub dma_width: u32,
    pub dma_speed: u32,
    pub maximum_length: u32,
    pub dma_port: u32,
}

impl Nt5DeviceDescription {
    pub fn parse(bytes: &[u8]) -> Result<Self, DeviceDescriptionError> {
        if bytes.len() < NT5_DEVICE_DESCRIPTION_SIZE {
            return Err(DeviceDescriptionError::BufferTooSmall);
        }
        let version = read_le_u32(&bytes[0..4]);
        if version > NT5_DEVICE_DESCRIPTION_MAX_VERSION {
            return Err(DeviceDescriptionError::UnsupportedVersion);
        }
        if bytes[10] != 0 {
            return Err(DeviceDescriptionError::ReservedBitSet);
        }
        let dma_width = read_le_u32(&bytes[24..28]);
        if dma_width >= 3 {
            return Err(DeviceDescriptionError::InvalidDmaWidth);
        }
        let dma_speed = read_le_u32(&bytes[28..32]);
        if dma_speed >= 5 {
            return Err(DeviceDescriptionError::InvalidDmaSpeed);
        }
        Ok(Self {
            version,
            master: bytes[4] != 0,
            scatter_gather: bytes[5] != 0,
            demand_mode: bytes[6] != 0,
            auto_initialize: bytes[7] != 0,
            dma32: bytes[8] != 0,
            ignore_count: bytes[9] != 0,
            dma64: bytes[11] != 0,
            bus_number: read_le_u32(&bytes[12..16]),
            dma_channel: read_le_u32(&bytes[16..20]),
            interface_type: read_le_u32(&bytes[20..24]) as i32,
            dma_width,
            dma_speed,
            maximum_length: read_le_u32(&bytes[32..36]),
            dma_port: read_le_u32(&bytes[36..40]),
        })
    }

    pub fn adapter_request(self) -> DmaAdapterRequest {
        DmaAdapterRequest {
            scatter_gather: self.scatter_gather,
            maximum_length: self.maximum_length as u64,
            dma64: self.dma64,
        }
    }

    /// Losslessly normalize the NT5 structure into the four message registers following the PDO.
    pub fn service_words(self) -> [u64; 4] {
        let flags = u8::from(self.master)
            | u8::from(self.scatter_gather) << 1
            | u8::from(self.demand_mode) << 2
            | u8::from(self.auto_initialize) << 3
            | u8::from(self.dma32) << 4
            | u8::from(self.ignore_count) << 5
            | u8::from(self.dma64) << 6;
        [
            self.version as u64 | (flags as u64) << 32,
            self.bus_number as u64 | (self.dma_channel as u64) << 32,
            self.interface_type as u32 as u64
                | (self.dma_width as u64) << 32
                | (self.dma_speed as u64) << 40,
            self.maximum_length as u64 | (self.dma_port as u64) << 32,
        ]
    }

    pub fn from_service_words(words: [u64; 4]) -> Result<Self, DeviceDescriptionError> {
        let flags = (words[0] >> 32) as u8;
        if words[0] >> 40 != 0 || flags & 0x80 != 0 || words[2] >> 48 != 0 {
            return Err(DeviceDescriptionError::InvalidTransport);
        }
        let description = Self {
            version: words[0] as u32,
            master: flags & 1 != 0,
            scatter_gather: flags & 2 != 0,
            demand_mode: flags & 4 != 0,
            auto_initialize: flags & 8 != 0,
            dma32: flags & 0x10 != 0,
            ignore_count: flags & 0x20 != 0,
            dma64: flags & 0x40 != 0,
            bus_number: words[1] as u32,
            dma_channel: (words[1] >> 32) as u32,
            interface_type: words[2] as u32 as i32,
            dma_width: (words[2] >> 32) as u8 as u32,
            dma_speed: (words[2] >> 40) as u8 as u32,
            maximum_length: words[3] as u32,
            dma_port: (words[3] >> 32) as u32,
        };
        if description.version > NT5_DEVICE_DESCRIPTION_MAX_VERSION {
            return Err(DeviceDescriptionError::UnsupportedVersion);
        }
        if description.dma_width >= 3 {
            return Err(DeviceDescriptionError::InvalidDmaWidth);
        }
        if description.dma_speed >= 5 {
            return Err(DeviceDescriptionError::InvalidDmaSpeed);
        }
        Ok(description)
    }
}

/// Result of an idempotent adapter request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DmaAdapterGrant {
    pub adapter_id: u64,
    pub num_map_registers: u32,
    pub created: bool,
}

struct Adapter {
    id: u64,
    owner: DmaOwner,
    num_map_registers: u32,
    sg_supported: bool,
    max_length: u64,
    dma64: bool,
    active: bool,
}

struct CommonBuffer {
    id: u64,
    adapter_id: u64,
    owner: DmaOwner,
    logical_base: u64,
    length: u64,
    backing_va: u64,
    active: bool,
}

struct CommonBufferAliasRecord {
    alias: CommonBufferAlias,
    owner: DmaOwner,
    active: bool,
}

struct Mapping {
    id: u64,
    adapter_id: u64,
    owner: DmaOwner,
    logical_base: u64,
    length: u64,
    backing_va: u64,
    active: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DmaLogicalRangeKind {
    CommonBuffer,
    TransferMapping,
    CoherentReservation,
}

/// One descriptor completed through an owner-scoped DMA translation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FixedDescriptorCompletion {
    pub descriptor_index: u64,
    pub descriptor_backing_va: u64,
    pub buffer_logical: u64,
    pub buffer_backing_va: u64,
    pub transfer_length: u64,
    pub range_kind: DmaLogicalRangeKind,
}

/// The result of `alloc_common_buffer`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CommonBufferGrant {
    pub common_buffer_id: u64,
    pub logical_base: u64,
}

/// A live SG view into an exact common-buffer generation. The view shares the existing
/// logical mapping; it does not create a second, overlapping transfer mapping.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CommonBufferAlias {
    alias_id: u64,
    common_buffer_id: u64,
    adapter_id: u64,
    pub logical_base: u64,
    pub backing_va: u64,
    pub length: u64,
}

/// The result of a `map_transfer`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MapGrant {
    pub mapping_id: u64,
    pub logical_base: u64,
    pub mapped_length: u64,
}

/// Layout for a fixed-size device descriptor ring whose records contain a
/// little-endian device/logical buffer address.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FixedDescriptorLayout {
    pub stride: usize,
    pub address_offset: usize,
    pub length_offset: Option<usize>,
    pub status_offset: Option<usize>,
    pub completion_status_mask: u8,
    pub min_buffer_probe_len: u64,
}

/// Observation produced from a live descriptor ring.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FixedDescriptorObservation {
    pub descriptor_count: u64,
    pub trailing_bytes: u64,
    pub descriptors_with_device_address: u64,
    pub descriptors_with_decodable_buffer: u64,
    pub descriptors_with_common_buffer: u64,
    pub descriptors_with_transfer_mapping: u64,
    pub descriptors_with_coherent_reservation: u64,
    pub descriptors_with_length: u64,
    pub completed_descriptors: u64,
    pub completed_common_buffer_descriptors: u64,
    pub completed_transfer_mapping_descriptors: u64,
    pub completed_coherent_reservation_descriptors: u64,
    pub malformed_descriptors: u64,
}

/// The canonical DMA state.
pub struct DmaManager {
    adapters: Vec<Adapter>,
    common_buffers: Vec<CommonBuffer>,
    common_buffer_aliases: Vec<CommonBufferAliasRecord>,
    coherent_windows: Vec<CoherentWindow>,
    coherent_reservations: Vec<CoherentReservation>,
    coherent_aliases: Vec<CoherentAliasRecord>,
    mappings: Vec<Mapping>,
    next_adapter_id: u64,
    next_cb_id: u64,
    next_alias_id: u64,
    next_coherent_reservation_id: u64,
    next_coherent_alias_id: u64,
    next_mapping_id: u64,
    next_logical: u64,
}

impl Default for DmaManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DmaManager {
    pub fn new() -> Self {
        Self {
            adapters: Vec::new(),
            common_buffers: Vec::new(),
            common_buffer_aliases: Vec::new(),
            coherent_windows: Vec::new(),
            coherent_reservations: Vec::new(),
            coherent_aliases: Vec::new(),
            mappings: Vec::new(),
            next_adapter_id: 1,
            next_cb_id: 1,
            next_alias_id: 1,
            next_coherent_reservation_id: 1,
            next_coherent_alias_id: 1,
            next_mapping_id: 1,
            // Fake device-address space; each allocation gets a 64 KiB-aligned base.
            next_logical: 0x8000_0000,
        }
    }

    fn alloc_logical(&mut self) -> u64 {
        let l = self.next_logical;
        self.next_logical += 0x1_0000;
        l
    }

    /// `IoGetDmaAdapter` (spec §9): register a bus-master adapter for `owner`.
    ///
    /// NT exposes enough map registers for the maximum transfer plus one possible
    /// unaligned leading page. PCI scatter/gather adapters do not consume HAL map
    /// registers internally, but still report this value to their caller.
    pub fn register_adapter(
        &mut self,
        owner: DmaOwner,
        sg_supported: bool,
        max_length: u64,
        dma64: bool,
    ) -> u64 {
        let id = self.next_adapter_id;
        self.next_adapter_id += 1;
        self.adapters.push(Adapter {
            id,
            owner,
            num_map_registers: maximum_transfer_map_registers(max_length),
            sg_supported,
            max_length,
            dma64,
            active: true,
        });
        id
    }

    /// Resolve one live DMA adapter per address width for an exact hosted devnode generation.
    ///
    /// An exact retry returns the existing adapter. A data adapter may support 64-bit addresses
    /// while its common-buffer adapter requires 32-bit addresses. Other property changes cannot
    /// mutate a live adapter, and a retired owner generation never aliases a replacement ID.
    pub fn request_adapter(
        &mut self,
        owner: DmaOwner,
        request: DmaAdapterRequest,
    ) -> Result<DmaAdapterGrant, DmaError> {
        if owner.driver_host_id == 0
            || owner.driver_host_cookie == 0
            || owner.devnode_id == 0
            || request.maximum_length == 0
        {
            return Err(DmaError::OutOfRange);
        }
        if let Some(adapter) = self.adapters.iter().find(|adapter| {
            adapter.owner == owner && adapter.dma64 == request.dma64 && adapter.active
        }) {
            if adapter.sg_supported != request.scatter_gather
                || adapter.max_length != request.maximum_length
            {
                return Err(DmaError::AdapterConflict);
            }
            return Ok(DmaAdapterGrant {
                adapter_id: adapter.id,
                num_map_registers: adapter.num_map_registers,
                created: false,
            });
        }

        let adapter_id = self.register_adapter(
            owner,
            request.scatter_gather,
            request.maximum_length,
            request.dma64,
        );
        Ok(DmaAdapterGrant {
            adapter_id,
            num_map_registers: maximum_transfer_map_registers(request.maximum_length),
            created: true,
        })
    }

    pub fn num_map_registers(&self, adapter_id: u64) -> Option<u32> {
        self.adapters
            .iter()
            .find(|a| a.id == adapter_id)
            .map(|a| a.num_map_registers)
    }

    /// Maximum bytes in one transfer on an exact live adapter. An adapter ID alone does not
    /// confer authority; retired and foreign adapters cannot supply a dispatch limit.
    pub fn maximum_transfer_length_for_owner(
        &self, owner: DmaOwner, adapter_id: u64,
    ) -> Result<u64, DmaError> {
        Ok(self.adapter(adapter_id, owner)?.max_length)
    }

    /// Whether the adapter advertised scatter/gather support (spec §9.4).
    pub fn sg_supported(&self, adapter_id: u64) -> Option<bool> {
        self.adapters
            .iter()
            .find(|a| a.id == adapter_id)
            .map(|a| a.sg_supported)
    }

    /// Whether `cb_id` is a live common buffer, and its owning adapter.
    pub fn common_buffer_adapter(&self, cb_id: u64) -> Option<u64> {
        self.common_buffers
            .iter()
            .find(|c| c.id == cb_id && c.active)
            .map(|c| c.adapter_id)
    }

    fn adapter(&self, id: u64, owner: DmaOwner) -> Result<&Adapter, DmaError> {
        let a = self
            .adapters
            .iter()
            .find(|a| a.id == id)
            .ok_or(DmaError::StaleId)?;
        if a.owner != owner {
            return Err(DmaError::WrongOwner);
        }
        if !a.active {
            return Err(DmaError::Inactive);
        }
        Ok(a)
    }

    /// `PutDmaAdapter` — release the adapter (spec §9.3).
    pub fn put_adapter(&mut self, adapter_id: u64) {
        if let Some(a) = self.adapters.iter_mut().find(|a| a.id == adapter_id) {
            a.active = false;
        }
    }

    /// Release one exact live adapter. Native projections use this owner-checked
    /// operation so a stale or foreign projection cannot retire another device's
    /// DMA authority. A live buffer or mapping prevents retirement even if a native record
    /// appears empty; the broker remains authoritative until the matching Free is observed.
    pub fn put_adapter_for_owner(
        &mut self,
        owner: DmaOwner,
        adapter_id: u64,
    ) -> Result<(), DmaError> {
        let has_other_owner = self
            .adapters
            .iter()
            .any(|adapter| adapter.id == adapter_id && adapter.active && adapter.owner != owner);
        let adapter = self
            .adapters
            .iter_mut()
            .find(|adapter| adapter.id == adapter_id && adapter.active && adapter.owner == owner)
            .ok_or(if has_other_owner {
                DmaError::WrongOwner
            } else {
                DmaError::StaleId
            })?;
        if self.common_buffers.iter().any(|common| {
            common.active && common.owner == owner && common.adapter_id == adapter_id
        }) || self.mappings.iter().any(|mapping| {
            mapping.active && mapping.owner == owner && mapping.adapter_id == adapter_id
        }) || self.coherent_aliases.iter().any(|alias| {
            alias.active && alias.owner == owner && alias.alias.adapter_id == adapter_id
        }) || self.coherent_reservations.iter().any(|reservation| {
            reservation.owner == owner && reservation.state == CoherentReservationState::Quarantined
        }) {
            return Err(DmaError::AdapterBusy);
        }
        adapter.active = false;
        Ok(())
    }

    /// `AllocateCommonBuffer` (spec §11.1): allocate a fake logical address for a
    /// common buffer backed by `backing_va` (a real Driver-Host address). Validates
    /// the adapter is owned + active and the allocation fits the device's address-bit
    /// limit (§10.4). `DEVICE_DESCRIPTION.MaximumLength` limits one transfer, not a
    /// persistent common-buffer allocation.
    pub fn alloc_common_buffer(
        &mut self,
        owner: DmaOwner,
        adapter_id: u64,
        length: u64,
        backing_va: u64,
    ) -> Result<CommonBufferGrant, DmaError> {
        let logical_base = self.alloc_logical();
        self.register_common_buffer_at(owner, adapter_id, logical_base, length, backing_va)
    }

    /// Register a broker-provided common buffer at a caller-selected device logical address.
    /// This is used when a trusted bus/PnP broker already installed an IOMMU mapping and the
    /// driver-visible logical address must match that mapping.
    pub fn register_common_buffer_at(
        &mut self,
        owner: DmaOwner,
        adapter_id: u64,
        logical_base: u64,
        length: u64,
        backing_va: u64,
    ) -> Result<CommonBufferGrant, DmaError> {
        let dma64 = self.adapter(adapter_id, owner)?.dma64;
        if logical_base == 0 || length == 0 {
            return Err(DmaError::OutOfRange);
        }
        let logical_end = logical_base
            .checked_add(length)
            .ok_or(DmaError::OutOfRange)?;
        if !dma64 && logical_end > 0x1_0000_0000 {
            return Err(DmaError::OutOfRange);
        }
        if self.logical_range_in_use(owner, logical_base, length) {
            return Err(DmaError::LogicalViolation);
        }
        let id = self.next_cb_id;
        self.next_cb_id += 1;
        self.common_buffers.push(CommonBuffer {
            id,
            adapter_id,
            owner,
            logical_base,
            length,
            backing_va,
            active: true,
        });
        Ok(CommonBufferGrant {
            common_buffer_id: id,
            logical_base,
        })
    }

    /// Idempotently learn a broker-provided common buffer. Exact live replays return the
    /// existing grant; overlaps or mismatched metadata still fail.
    pub fn ensure_common_buffer_at(
        &mut self,
        owner: DmaOwner,
        adapter_id: u64,
        logical_base: u64,
        length: u64,
        backing_va: u64,
    ) -> Result<CommonBufferGrant, DmaError> {
        if let Some(existing) = self.common_buffers.iter().find(|c| {
            c.active
                && c.owner == owner
                && c.adapter_id == adapter_id
                && c.logical_base == logical_base
                && c.length == length
                && c.backing_va == backing_va
        }) {
            return Ok(CommonBufferGrant {
                common_buffer_id: existing.id,
                logical_base,
            });
        }
        self.register_common_buffer_at(owner, adapter_id, logical_base, length, backing_va)
    }

    /// Borrow a fully covered part of one live common buffer as a DMA scatter/gather view.
    /// The buffer's ID is its generation: a later allocation at the same logical address
    /// cannot satisfy an old request. The caller must end the view before freeing the buffer.
    pub fn begin_common_buffer_alias(
        &mut self,
        owner: DmaOwner,
        adapter_id: u64,
        common_buffer_id: u64,
        backing_va: u64,
        length: u64,
    ) -> Result<CommonBufferAlias, DmaError> {
        self.adapter(adapter_id, owner)?;
        let common = self.common_buffers.iter().find(|common| {
            common.id == common_buffer_id && common.active
        }).ok_or(DmaError::StaleId)?;
        if common.owner != owner || common.adapter_id != adapter_id {
            return Err(DmaError::WrongOwner);
        }
        let offset = backing_va.checked_sub(common.backing_va).ok_or(DmaError::OutOfRange)?;
        if length == 0 || offset >= common.length || length > common.length - offset {
            return Err(DmaError::OutOfRange);
        }
        let logical_base = common.logical_base.checked_add(offset).ok_or(DmaError::OutOfRange)?;
        let alias_id = self.next_alias_id;
        self.next_alias_id = alias_id.checked_add(1).ok_or(DmaError::OutOfRange)?;
        let alias = CommonBufferAlias {
            alias_id,
            common_buffer_id,
            adapter_id,
            logical_base,
            backing_va,
            length,
        };
        let record = CommonBufferAliasRecord {
            alias,
            owner,
            active: true,
        };
        if let Some(slot) = self.common_buffer_aliases.iter_mut().find(|slot| !slot.active) {
            *slot = record;
        } else {
            self.common_buffer_aliases.push(record);
        }
        Ok(alias)
    }

    /// End only the exact alias generation. A duplicate or stale release cannot release a
    /// later alias, even when it covers the same common-buffer bytes.
    pub fn end_common_buffer_alias(
        &mut self,
        owner: DmaOwner,
        alias: CommonBufferAlias,
    ) -> Result<(), DmaError> {
        let record = self.common_buffer_aliases.iter_mut()
            .find(|record| record.alias.alias_id == alias.alias_id && record.active)
            .ok_or(DmaError::StaleId)?;
        if record.owner != owner {
            return Err(DmaError::WrongOwner);
        }
        if record.alias != alias {
            return Err(DmaError::OutOfRange);
        }
        record.active = false;
        Ok(())
    }

    fn common_buffer_has_live_alias(&self, common_buffer_id: u64) -> bool {
        self.common_buffer_aliases.iter().any(|alias| {
            alias.active && alias.alias.common_buffer_id == common_buffer_id
        })
    }

    fn conflicting_logical_end_for_owner(
        &self, owner: DmaOwner, logical: u64, length: u64,
    ) -> Result<Option<u64>, DmaError> {
        if logical == 0 || length == 0 {
            return Err(DmaError::OutOfRange);
        }
        let end = logical.checked_add(length).ok_or(DmaError::OutOfRange)?;
        let ranges = self.common_buffers.iter()
            .filter(|claim| claim.active && claim.owner == owner)
            .map(|claim| (claim.logical_base, claim.length))
            .chain(self.mappings.iter()
                .filter(|claim| claim.active && claim.owner == owner)
                .map(|claim| (claim.logical_base, claim.length)))
            .chain(self.coherent_reservations.iter()
                .filter(|claim| claim.owner == owner
                    && claim.state != CoherentReservationState::Released)
                .map(|claim| (claim.logical_base, claim.length)));
        let mut furthest_end: Option<u64> = None;
        for (base, range_length) in ranges {
            let range_end = base.checked_add(range_length).ok_or(DmaError::OutOfRange)?;
            if logical < range_end && base < end {
                furthest_end = Some(furthest_end.map_or(range_end, |previous| previous.max(range_end)));
            }
        }
        Ok(furthest_end)
    }

    fn logical_range_in_use(&self, owner: DmaOwner, logical_base: u64, length: u64) -> bool {
        match self.conflicting_logical_end_for_owner(owner, logical_base, length) {
            Ok(conflict) => conflict.is_some(),
            Err(_) => true,
        }
    }

    /// Furthest end-exclusive address of live owner claims overlapping a candidate range.
    /// Check every adapter of this owner because all of them share the same logical grant.
    pub fn conflicting_logical_end(
        &self, owner: DmaOwner, adapter_id: u64, logical: u64, length: u64,
    ) -> Result<Option<u64>, DmaError> {
        self.adapter(adapter_id, owner)?;
        self.conflicting_logical_end_for_owner(owner, logical, length)
    }

    /// `FreeCommonBuffer` (spec §11.2): validate the logical address + length belong
    /// to a live common buffer owned by `owner`, then revoke it.
    pub fn free_common_buffer(
        &mut self,
        owner: DmaOwner,
        logical_base: u64,
        length: u64,
    ) -> Result<(), DmaError> {
        let has_other_owner = self
            .common_buffers
            .iter()
            .any(|c| c.logical_base == logical_base && c.active && c.owner != owner);
        let cb = self
            .common_buffers
            .iter()
            .find(|c| c.logical_base == logical_base && c.active && c.owner == owner)
            .ok_or(if has_other_owner {
                DmaError::WrongOwner
            } else {
                DmaError::StaleId
            })?;
        if cb.length != length {
            return Err(DmaError::OutOfRange);
        }
        let cb_id = cb.id;
        if self.common_buffer_has_live_alias(cb_id) {
            return Err(DmaError::AdapterBusy);
        }
        let cb = self.common_buffers.iter_mut().find(|c| c.id == cb_id).unwrap();
        cb.active = false;
        Ok(())
    }

    /// Free a common buffer through the exact adapter that created it. Native callback
    /// forwarding uses this before the component clears its allocation record.
    pub fn free_common_buffer_for_adapter(
        &mut self,
        owner: DmaOwner,
        adapter_id: u64,
        logical_base: u64,
        length: u64,
    ) -> Result<(), DmaError> {
        self.adapter(adapter_id, owner)?;
        let cb = self
            .common_buffers
            .iter()
            .find(|cb| cb.active && cb.owner == owner && cb.logical_base == logical_base)
            .ok_or(DmaError::StaleId)?;
        if cb.adapter_id != adapter_id {
            return Err(DmaError::WrongOwner);
        }
        if cb.length != length {
            return Err(DmaError::OutOfRange);
        }
        let cb_id = cb.id;
        if self.common_buffer_has_live_alias(cb_id) {
            return Err(DmaError::AdapterBusy);
        }
        let cb = self.common_buffers.iter_mut().find(|entry| entry.id == cb_id).unwrap();
        cb.active = false;
        Ok(())
    }

    /// Retire the exact generation returned by `register_common_buffer_at`. A stale native
    /// Free callback cannot release a new allocation at the same logical address.
    pub fn free_common_buffer_for_adapter_id(
        &mut self,
        owner: DmaOwner,
        adapter_id: u64,
        common_buffer_id: u64,
        logical_base: u64,
        length: u64,
    ) -> Result<(), DmaError> {
        self.adapter(adapter_id, owner)?;
        let cb = self.common_buffers.iter().find(|cb| cb.id == common_buffer_id)
            .ok_or(DmaError::StaleId)?;
        if !cb.active || cb.logical_base != logical_base {
            return Err(DmaError::StaleId);
        }
        if cb.owner != owner || cb.adapter_id != adapter_id {
            return Err(DmaError::WrongOwner);
        }
        if cb.length != length {
            return Err(DmaError::OutOfRange);
        }
        if self.common_buffer_has_live_alias(common_buffer_id) {
            return Err(DmaError::AdapterBusy);
        }
        let cb = self.common_buffers.iter_mut().find(|cb| cb.id == common_buffer_id).unwrap();
        cb.active = false;
        Ok(())
    }

    /// Check a provider record against the root's pre-publication claim.
    pub fn common_buffer_claim_matches(
        &self,
        owner: DmaOwner,
        adapter_id: u64,
        common_buffer_id: u64,
        logical_base: u64,
        length: u64,
        backing_va: u64,
    ) -> bool {
        self.common_buffers.iter().any(|cb| cb.active
            && cb.id == common_buffer_id
            && cb.owner == owner
            && cb.adapter_id == adapter_id
            && cb.logical_base == logical_base
            && cb.length == length
            && cb.backing_va == backing_va)
    }

    /// Resolve the exact live common-buffer generation behind a native allocation result.
    /// The caller must independently authenticate the device and its DMA grant before using
    /// this read-only lookup; a logical address or component VA alone is not authority.
    pub fn common_buffer_claim_at(
        &self,
        owner: DmaOwner,
        logical_base: u64,
        length: u64,
        backing_va: u64,
    ) -> Option<(u64, u64)> {
        if logical_base == 0 || length == 0 || backing_va == 0
            || logical_base.checked_add(length).is_none()
            || backing_va.checked_add(length).is_none()
        {
            return None;
        }
        self.common_buffers.iter().find(|cb| {
            cb.active && cb.owner == owner && cb.logical_base == logical_base
                && cb.length == length && cb.backing_va == backing_va
                && self.adapter(cb.adapter_id, owner).is_ok()
        }).map(|cb| (cb.adapter_id, cb.id))
    }

    /// Resolve a fully covered part of one live common-buffer generation. A provider and a
    /// dependent may use different virtual aliases; the caller supplies the backing VA that
    /// was registered for this owner, after translating through its authenticated DMA grant.
    pub fn common_buffer_claim_covering(
        &self,
        owner: DmaOwner,
        logical: u64,
        length: u64,
        backing_va: u64,
    ) -> Option<(u64, u64)> {
        if logical == 0 || length == 0 || backing_va == 0
            || logical.checked_add(length).is_none()
            || backing_va.checked_add(length).is_none()
        {
            return None;
        }
        self.common_buffers.iter().find(|cb| {
            let Some(offset) = logical.checked_sub(cb.logical_base) else {
                return false;
            };
            cb.active && cb.owner == owner && offset <= cb.length
                && length <= cb.length - offset
                && cb.backing_va.checked_add(offset) == Some(backing_va)
                && self.adapter(cb.adapter_id, owner).is_ok()
        }).map(|cb| (cb.adapter_id, cb.id))
    }

    /// Whether the exact claim that a free call was about is still accounted for. A library may
    /// free later, from a work item, so the claim is live until then and retired after.
    pub fn common_buffer_claim_known(
        &self,
        owner: DmaOwner,
        adapter_id: u64,
        common_buffer_id: u64,
        logical_base: u64,
        length: u64,
    ) -> bool {
        self.common_buffers.iter().any(|cb| cb.id == common_buffer_id
            && cb.owner == owner
            && cb.adapter_id == adapter_id
            && cb.logical_base == logical_base
            && cb.length == length)
    }

    /// Decode an owner-scoped device logical address to the backing Driver-Host address — the
    /// IOMMU-facade lookup a simulated device uses to touch memory (spec §19.2). Only
    /// resolves addresses within a live common buffer or active mapping; a device
    /// cannot reach unowned memory.
    pub fn decode_owner_logical(
        &self,
        owner: DmaOwner,
        logical: u64,
        length: u64,
    ) -> Result<u64, DmaError> {
        self.decode_owner_logical_with_kind(owner, logical, length)
            .map(|decoded| decoded.0)
    }

    /// Owner-scoped logical decode with the backing range class. Device models use
    /// this when their behavior must distinguish persistent common buffers from
    /// one-shot packet-transfer mappings while preserving the same IOMMU boundary as
    /// [`Self::decode_owner_logical`].
    pub fn decode_owner_logical_with_kind(
        &self,
        owner: DmaOwner,
        logical: u64,
        length: u64,
    ) -> Result<(u64, DmaLogicalRangeKind), DmaError> {
        for cb in self
            .common_buffers
            .iter()
            .filter(|c| c.active && c.owner == owner)
        {
            let end = logical.checked_add(length).ok_or(DmaError::OutOfRange)?;
            let cb_end = cb
                .logical_base
                .checked_add(cb.length)
                .ok_or(DmaError::OutOfRange)?;
            if logical >= cb.logical_base && end <= cb_end {
                return Ok((
                    cb.backing_va + (logical - cb.logical_base),
                    DmaLogicalRangeKind::CommonBuffer,
                ));
            }
        }
        for m in self
            .mappings
            .iter()
            .filter(|m| m.active && m.owner == owner)
        {
            let end = logical.checked_add(length).ok_or(DmaError::OutOfRange)?;
            let map_end = m
                .logical_base
                .checked_add(m.length)
                .ok_or(DmaError::OutOfRange)?;
            if logical >= m.logical_base && end <= map_end {
                return Ok((
                    m.backing_va + (logical - m.logical_base),
                    DmaLogicalRangeKind::TransferMapping,
                ));
            }
        }
        for reservation in self.coherent_reservations.iter().filter(|reservation| {
            reservation.owner == owner && reservation.state != CoherentReservationState::Released
        }) {
            let end = logical.checked_add(length).ok_or(DmaError::OutOfRange)?;
            let reservation_end = reservation.logical_base.checked_add(reservation.length)
                .ok_or(DmaError::OutOfRange)?;
            if logical >= reservation.logical_base && end <= reservation_end {
                return Ok((
                    reservation.backing_va + (logical - reservation.logical_base),
                    DmaLogicalRangeKind::CoherentReservation,
                ));
            }
        }
        Err(DmaError::LogicalViolation)
    }

    /// Legacy single-device decode helper. New device simulations should use
    /// [`Self::decode_owner_logical`] so identical IOVAs in different device domains
    /// remain unambiguous.
    pub fn decode_logical(&self, logical: u64, length: u64) -> Result<u64, DmaError> {
        for cb in self.common_buffers.iter().filter(|c| c.active) {
            let end = logical.checked_add(length).ok_or(DmaError::OutOfRange)?;
            let cb_end = cb
                .logical_base
                .checked_add(cb.length)
                .ok_or(DmaError::OutOfRange)?;
            if logical >= cb.logical_base && end <= cb_end {
                return Ok(cb.backing_va + (logical - cb.logical_base));
            }
        }
        for m in self.mappings.iter().filter(|m| m.active) {
            let end = logical.checked_add(length).ok_or(DmaError::OutOfRange)?;
            let map_end = m
                .logical_base
                .checked_add(m.length)
                .ok_or(DmaError::OutOfRange)?;
            if logical >= m.logical_base && end <= map_end {
                return Ok(m.backing_va + (logical - m.logical_base));
            }
        }
        for reservation in self.coherent_reservations.iter().filter(|reservation| {
            reservation.state != CoherentReservationState::Released
        }) {
            let end = logical.checked_add(length).ok_or(DmaError::OutOfRange)?;
            let reservation_end = reservation.logical_base.checked_add(reservation.length)
                .ok_or(DmaError::OutOfRange)?;
            if logical >= reservation.logical_base && end <= reservation_end {
                return Ok(reservation.backing_va + (logical - reservation.logical_base));
            }
        }
        Err(DmaError::LogicalViolation)
    }

    /// Observe a live fixed-size descriptor ring through the same owner-scoped
    /// logical-address decoder that a simulated device uses. The ring itself must be
    /// a live DMA object for `owner`; every non-zero descriptor buffer address is
    /// counted as decodable only if it resolves inside that owner's DMA domain.
    pub fn observe_fixed_descriptor_ring(
        &self,
        owner: DmaOwner,
        descriptor_logical: u64,
        descriptor_backing_va: u64,
        ring: &[u8],
        layout: FixedDescriptorLayout,
    ) -> Result<FixedDescriptorObservation, DmaError> {
        if ring.is_empty()
            || layout.stride == 0
            || layout.address_offset.checked_add(8).is_none()
            || layout.address_offset + 8 > layout.stride
            || layout
                .length_offset
                .map(|offset| offset.checked_add(2).is_none() || offset + 2 > layout.stride)
                .unwrap_or(false)
            || layout
                .status_offset
                .map(|offset| offset >= layout.stride)
                .unwrap_or(false)
            || layout.min_buffer_probe_len == 0
        {
            return Err(DmaError::OutOfRange);
        }
        let ring_len = ring.len() as u64;
        let decoded_ring = self.decode_owner_logical(owner, descriptor_logical, ring_len)?;
        if decoded_ring != descriptor_backing_va {
            return Err(DmaError::LogicalViolation);
        }

        let descriptor_count = ring.len() / layout.stride;
        let mut observation = FixedDescriptorObservation {
            descriptor_count: descriptor_count as u64,
            trailing_bytes: (ring.len() % layout.stride) as u64,
            ..FixedDescriptorObservation::default()
        };
        let mut index = 0usize;
        while index < descriptor_count {
            let base = index * layout.stride;
            let address = read_le_u64(&ring[base + layout.address_offset..]);
            let length = layout
                .length_offset
                .map(|offset| read_le_u16(&ring[base + offset..]) as u64)
                .unwrap_or(layout.min_buffer_probe_len);
            if length != 0 {
                observation.descriptors_with_length += 1;
            }
            if let Some(offset) = layout.status_offset {
                if ring[base + offset] & layout.completion_status_mask != 0 {
                    observation.completed_descriptors += 1;
                }
            }
            let completed = layout
                .status_offset
                .map(|offset| ring[base + offset] & layout.completion_status_mask != 0)
                .unwrap_or(false);
            if address != 0 {
                observation.descriptors_with_device_address += 1;
                let probe_len = if length == 0 {
                    layout.min_buffer_probe_len
                } else {
                    length
                };
                match self.decode_owner_logical_with_kind(owner, address, probe_len) {
                    Ok((_, DmaLogicalRangeKind::CommonBuffer)) => {
                        observation.descriptors_with_decodable_buffer += 1;
                        observation.descriptors_with_common_buffer += 1;
                        if completed {
                            observation.completed_common_buffer_descriptors += 1;
                        }
                    }
                    Ok((_, DmaLogicalRangeKind::TransferMapping)) => {
                        observation.descriptors_with_decodable_buffer += 1;
                        observation.descriptors_with_transfer_mapping += 1;
                        if completed {
                            observation.completed_transfer_mapping_descriptors += 1;
                        }
                    }
                    Ok((_, DmaLogicalRangeKind::CoherentReservation)) => {
                        observation.descriptors_with_decodable_buffer += 1;
                        observation.descriptors_with_coherent_reservation += 1;
                        if completed {
                            observation.completed_coherent_reservation_descriptors += 1;
                        }
                    }
                    Err(_) => observation.malformed_descriptors += 1,
                }
            }
            index += 1;
        }
        Ok(observation)
    }

    /// Complete one fixed-size device descriptor after validating both the descriptor
    /// ring and the descriptor-owned buffer through the owner-scoped DMA decoder.
    ///
    /// This is the device side of a bus-master write-back: callers may write a final
    /// length first (for receive descriptors whose length is produced by hardware),
    /// then OR the descriptor status byte with `status_bits`.
    pub fn complete_fixed_descriptor_at(
        &self,
        owner: DmaOwner,
        descriptor_logical: u64,
        descriptor_backing_va: u64,
        ring: &mut [u8],
        layout: FixedDescriptorLayout,
        descriptor_index: usize,
        write_length: Option<u16>,
        status_bits: u8,
    ) -> Result<FixedDescriptorCompletion, DmaError> {
        if ring.is_empty()
            || layout.stride == 0
            || layout.address_offset.checked_add(8).is_none()
            || layout.address_offset + 8 > layout.stride
            || layout
                .length_offset
                .map(|offset| offset.checked_add(2).is_none() || offset + 2 > layout.stride)
                .unwrap_or(false)
            || layout
                .status_offset
                .map(|offset| offset >= layout.stride)
                .unwrap_or(true)
            || layout.min_buffer_probe_len == 0
            || status_bits == 0
        {
            return Err(DmaError::OutOfRange);
        }
        let ring_len = ring.len() as u64;
        let decoded_ring = self.decode_owner_logical(owner, descriptor_logical, ring_len)?;
        if decoded_ring != descriptor_backing_va {
            return Err(DmaError::LogicalViolation);
        }

        let descriptor_count = ring.len() / layout.stride;
        if descriptor_index >= descriptor_count {
            return Err(DmaError::OutOfRange);
        }
        let base = descriptor_index * layout.stride;
        let address = read_le_u64(&ring[base + layout.address_offset..]);
        if address == 0 {
            return Err(DmaError::LogicalViolation);
        }
        let descriptor_length = layout
            .length_offset
            .map(|offset| read_le_u16(&ring[base + offset..]) as u64)
            .unwrap_or(layout.min_buffer_probe_len);
        let transfer_length = match write_length {
            Some(length) if length != 0 => length as u64,
            Some(_) => return Err(DmaError::OutOfRange),
            None if descriptor_length != 0 => descriptor_length,
            None => layout.min_buffer_probe_len,
        };
        let (buffer_backing_va, range_kind) =
            self.decode_owner_logical_with_kind(owner, address, transfer_length)?;

        if let Some(length) = write_length {
            let offset = layout.length_offset.ok_or(DmaError::OutOfRange)?;
            ring[base + offset..base + offset + 2].copy_from_slice(&length.to_le_bytes());
        }
        let status_offset = layout.status_offset.ok_or(DmaError::OutOfRange)?;
        ring[base + status_offset] |= status_bits;

        Ok(FixedDescriptorCompletion {
            descriptor_index: descriptor_index as u64,
            descriptor_backing_va: descriptor_backing_va + base as u64,
            buffer_logical: address,
            buffer_backing_va,
            transfer_length,
            range_kind,
        })
    }

    /// `MapTransfer` (spec §12.2): map a `[backing_va, backing_va+length)` slice to a
    /// fresh logical address for a packet transfer, clipping to the adapter maximum.
    pub fn map_transfer(
        &mut self,
        owner: DmaOwner,
        adapter_id: u64,
        backing_va: u64,
        length: u64,
    ) -> Result<MapGrant, DmaError> {
        let max_length = self.adapter(adapter_id, owner)?.max_length;
        if length == 0 {
            return Err(DmaError::OutOfRange);
        }
        let mapped_length = length.min(max_length);
        let logical_base = self.alloc_logical();
        self.register_mapping_at(owner, adapter_id, logical_base, backing_va, mapped_length)
    }

    /// Register a packet-transfer mapping at a caller-selected device logical address.
    /// Bus/IOMMU brokers use this when the driver-visible IOVA was allocated in a
    /// component-local map-register table and the canonical manager must learn the same
    /// address for later device decode/revocation.
    pub fn register_mapping_at(
        &mut self,
        owner: DmaOwner,
        adapter_id: u64,
        logical_base: u64,
        backing_va: u64,
        length: u64,
    ) -> Result<MapGrant, DmaError> {
        let (max_length, dma64) = {
            let a = self.adapter(adapter_id, owner)?;
            (a.max_length, a.dma64)
        };
        if logical_base == 0 || length == 0 || length > max_length {
            return Err(DmaError::OutOfRange);
        }
        let logical_end = logical_base
            .checked_add(length)
            .ok_or(DmaError::OutOfRange)?;
        if !dma64 && logical_end > 0x1_0000_0000 {
            return Err(DmaError::OutOfRange);
        }
        if self.logical_range_in_use(owner, logical_base, length) {
            return Err(DmaError::LogicalViolation);
        }
        let id = self.next_mapping_id;
        self.next_mapping_id += 1;
        self.mappings.push(Mapping {
            id,
            adapter_id,
            owner,
            logical_base,
            length,
            backing_va,
            active: true,
        });
        Ok(MapGrant {
            mapping_id: id,
            logical_base,
            mapped_length: length,
        })
    }

    /// Idempotently learn a broker-provided packet-transfer mapping. Exact live
    /// replays return the existing grant; overlaps or mismatched metadata still fail.
    pub fn ensure_mapping_at(
        &mut self,
        owner: DmaOwner,
        adapter_id: u64,
        logical_base: u64,
        backing_va: u64,
        length: u64,
    ) -> Result<MapGrant, DmaError> {
        if let Some(existing) = self.mappings.iter().find(|m| {
            m.active
                && m.adapter_id == adapter_id
                && m.owner == owner
                && m.logical_base == logical_base
                && m.length == length
                && m.backing_va == backing_va
        }) {
            return Ok(MapGrant {
                mapping_id: existing.id,
                logical_base,
                mapped_length: length,
            });
        }
        self.register_mapping_at(owner, adapter_id, logical_base, backing_va, length)
    }

    /// Verify an already registered packet mapping by its canonical ID and exact range.
    /// Replaying a shared projection must never create a mapping after its owner retired it.
    pub fn mapping_matches(
        &self,
        owner: DmaOwner,
        mapping_id: u64,
        logical_base: u64,
        backing_va: u64,
        length: u64,
    ) -> bool {
        self.mappings.iter().any(|mapping| mapping.active
            && mapping.id == mapping_id && mapping.owner == owner
            && mapping.logical_base == logical_base && mapping.backing_va == backing_va
            && mapping.length == length)
    }

    /// `FreeMapRegisters` / `PutScatterGatherList` — release a mapping (spec §12.4).
    pub fn free_mapping(&mut self, mapping_id: u64) -> Result<(), DmaError> {
        let m = self
            .mappings
            .iter_mut()
            .find(|m| m.id == mapping_id && m.active)
            .ok_or(DmaError::StaleId)?;
        m.active = false;
        Ok(())
    }

    /// Owner-validated mapping release used by hosted bus brokers.
    pub fn free_mapping_for_owner(
        &mut self,
        owner: DmaOwner,
        mapping_id: u64,
    ) -> Result<(), DmaError> {
        let has_other_owner = self
            .mappings
            .iter()
            .any(|m| m.id == mapping_id && m.active && m.owner != owner);
        let m = self
            .mappings
            .iter_mut()
            .find(|m| m.id == mapping_id && m.active && m.owner == owner)
            .ok_or(if has_other_owner {
                DmaError::WrongOwner
            } else {
                DmaError::StaleId
            })?;
        m.active = false;
        Ok(())
    }

    /// Release a transfer mapping through the exact adapter that created it. A native
    /// FreeMapRegisters receipt identifies the logical range, not the manager's private ID.
    pub fn free_mapping_for_adapter(
        &mut self,
        owner: DmaOwner,
        adapter_id: u64,
        logical_base: u64,
        length: u64,
    ) -> Result<(), DmaError> {
        self.adapter(adapter_id, owner)?;
        let mapping = self
            .mappings
            .iter_mut()
            .find(|mapping| {
                mapping.active && mapping.owner == owner && mapping.logical_base == logical_base
            })
            .ok_or(DmaError::StaleId)?;
        if mapping.adapter_id != adapter_id {
            return Err(DmaError::WrongOwner);
        }
        if mapping.length != length {
            return Err(DmaError::OutOfRange);
        }
        mapping.active = false;
        Ok(())
    }

    /// Driver-host fault / device remove cleanup (spec §15.3, §17.4): revoke every
    /// common buffer + mapping owned by `owner`. Returns `(buffers, mappings)` revoked.
    pub fn revoke_owner(&mut self, owner: DmaOwner) -> (usize, usize) {
        for alias in self.common_buffer_aliases.iter_mut() {
            if alias.owner == owner {
                alias.active = false;
            }
        }
        for reservation in self.coherent_reservations.iter_mut().filter(|reservation| {
            reservation.owner == owner && reservation.state == CoherentReservationState::Active
        }) {
            // The SG alias may have ended before the consumer's terminal acknowledgement.
            // Revocation cannot infer that the retained data owner released this slice.
            reservation.state = CoherentReservationState::Quarantined;
        }
        for window in self.coherent_windows.iter_mut().filter(|window| {
            window.owner == owner && window.state == CoherentReservationState::Active
        }) {
            window.state = if self.coherent_reservations.iter().any(|reservation| {
                reservation.owner == owner && reservation.window == window.identity
                    && reservation.state == CoherentReservationState::Quarantined
            }) {
                CoherentReservationState::Quarantined
            } else {
                CoherentReservationState::Released
            };
        }
        let mut b = 0;
        for cb in self.common_buffers.iter_mut() {
            if cb.owner == owner && cb.active {
                cb.active = false;
                b += 1;
            }
        }
        let mut m = 0;
        for mp in self.mappings.iter_mut() {
            if mp.owner == owner && mp.active {
                mp.active = false;
                m += 1;
            }
        }
        for a in self.adapters.iter_mut() {
            if a.owner == owner {
                a.active = false;
            }
        }
        (b, m)
    }
}

fn read_le_u16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

fn read_le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn read_le_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> DmaOwner {
        DmaOwner::new(1, 100, 10)
    }

    #[test]
    fn a_device_without_a_transfer_limit_gets_what_its_window_holds() {
        let request = |maximum_length| DmaAdapterRequest {
            scatter_gather: true,
            maximum_length,
            dma64: true,
        };
        let window = 0x20_0000;
        let limited = request(u32::MAX as u64).within_window(window).unwrap();
        assert_eq!(limited, request(window - 0x1000));
        assert_eq!(maximum_transfer_map_registers(limited.maximum_length) as u64, window / 0x1000);
        assert_eq!(request(1522).within_window(window), Some(request(1522)));
        assert_eq!(request(1522).within_window(0x1fff), None);
        assert_eq!(request(1522).within_window(0), None);
    }

    #[test]
    fn stale_common_buffer_id_cannot_retire_reallocated_logical_range() {
        let mut dma = DmaManager::new();
        let adapter = dma.register_adapter(owner(), true, 4096, true);
        let first = dma.register_common_buffer_at(owner(), adapter, 0x4000, 512, 0x20_0000)
            .unwrap();
        dma.free_common_buffer_for_adapter_id(
            owner(), adapter, first.common_buffer_id, 0x4000, 512,
        ).unwrap();
        let second = dma.register_common_buffer_at(owner(), adapter, 0x4000, 512, 0x20_0000)
            .unwrap();
        assert_ne!(first.common_buffer_id, second.common_buffer_id);
        assert_eq!(dma.free_common_buffer_for_adapter_id(
            owner(), adapter, first.common_buffer_id, 0x4000, 512,
        ), Err(DmaError::StaleId));
        assert!(!dma.common_buffer_claim_matches(
            owner(), adapter, first.common_buffer_id, 0x4000, 512, 0x20_0000,
        ));
        assert!(dma.common_buffer_claim_matches(
            owner(), adapter, second.common_buffer_id, 0x4000, 512, 0x20_0000,
        ));
        assert_eq!(dma.decode_owner_logical(owner(), 0x4000, 512), Ok(0x20_0000));
    }

    #[test]
    fn common_buffer_lookup_requires_exact_live_owner_and_generation() {
        let mut dma = DmaManager::new();
        let foreign = DmaOwner::new(2, 200, 20);
        let adapter = dma.register_adapter(owner(), true, 4096, true);
        let foreign_adapter = dma.register_adapter(foreign, true, 4096, true);
        let first = dma.register_common_buffer_at(owner(), adapter, 0x4000, 512, 0x20_0000)
            .unwrap();
        dma.register_common_buffer_at(foreign, foreign_adapter, 0x4000, 512, 0x20_0000)
            .unwrap();
        assert_eq!(dma.common_buffer_claim_at(owner(), 0x4000, 512, 0x20_0000),
            Some((adapter, first.common_buffer_id)));
        assert_eq!(dma.common_buffer_claim_at(owner(), 0x4000, 512, 0x30_0000), None);
        assert_eq!(dma.common_buffer_claim_at(owner(), 0x4000, 256, 0x20_0000), None);
        assert_eq!(dma.common_buffer_claim_at(foreign, 0x4000, 512, 0x20_0000)
            .map(|claim| claim.0), Some(foreign_adapter));

        let known = |dma: &DmaManager, id| dma.common_buffer_claim_known(owner(), adapter, id, 0x4000, 512);
        assert!(known(&dma, first.common_buffer_id), "the library has not freed it yet");
        assert!(!known(&dma, first.common_buffer_id + 100));
        dma.free_common_buffer_for_adapter_id(
            owner(), adapter, first.common_buffer_id, 0x4000, 512,
        ).unwrap();
        assert_eq!(dma.common_buffer_claim_at(owner(), 0x4000, 512, 0x20_0000), None);
        assert!(known(&dma, first.common_buffer_id), "the free has happened");
        let second = dma.register_common_buffer_at(owner(), adapter, 0x4000, 512, 0x20_0000)
            .unwrap();
        assert_ne!(first.common_buffer_id, second.common_buffer_id);
        assert_eq!(dma.common_buffer_claim_at(owner(), 0x4000, 512, 0x20_0000),
            Some((adapter, second.common_buffer_id)));
    }

    #[test]
    fn common_buffer_subrange_lookup_checks_backing_and_bounds() {
        let mut dma = DmaManager::new();
        let adapter = dma.register_adapter(owner(), true, 4096, true);
        let claim = dma.register_common_buffer_at(owner(), adapter, 0x4000, 512, 0x20_0000)
            .unwrap();
        let expected = Some((adapter, claim.common_buffer_id));
        assert_eq!(dma.common_buffer_claim_covering(owner(), 0x4000, 512, 0x20_0000), expected);
        assert_eq!(dma.common_buffer_claim_covering(owner(), 0x4080, 128, 0x20_0080), expected);
        assert_eq!(dma.common_buffer_claim_covering(owner(), 0x41ff, 1, 0x20_01ff), expected);
        assert_eq!(dma.common_buffer_claim_covering(owner(), 0x4080, 128, 0x20_0000), None);
        assert_eq!(dma.common_buffer_claim_covering(owner(), 0x41ff, 2, 0x20_01ff), None);
        assert_eq!(dma.common_buffer_claim_covering(owner(), 0x4000, 0, 0x20_0000), None);
        assert_eq!(dma.common_buffer_claim_covering(owner(), u64::MAX, 2, 0x20_0000), None);
        assert_eq!(dma.common_buffer_claim_covering(
            DmaOwner::new(1, 101, 10), 0x4080, 128, 0x20_0080,
        ), None);
    }

    #[test]
    fn logical_conflict_query_spans_adapters_and_live_claim_kinds() {
        let mut dma = DmaManager::new();
        let common_adapter = dma.register_adapter(owner(), true, 4096, true);
        let candidate_adapter = dma.register_adapter(owner(), true, 4096, true);
        let common = dma.register_common_buffer_at(
            owner(), common_adapter, 0x2000, 0x100, 0x20_0000,
        ).unwrap();
        let mapping = dma.register_mapping_at(
            owner(), common_adapter, 0x3000, 0x30_0000, 0x80,
        ).unwrap();
        // The selected adapter is not the adapter that owns either claim. The root query
        // must still skip both occupied ranges before a native writer touches grant bytes.
        assert_eq!(dma.conflicting_logical_end(owner(), candidate_adapter, 0x2080, 0x100),
            Ok(Some(0x2100)));
        assert_eq!(dma.conflicting_logical_end(owner(), candidate_adapter, 0x2ff0, 0x20),
            Ok(Some(0x3080)));
        // One candidate can overlap more than one disjoint claim. Skip all of them in one
        // query instead of spending another root round trip at the next occupied slice.
        assert_eq!(dma.conflicting_logical_end(owner(), candidate_adapter, 0x2080, 0x1100),
            Ok(Some(0x3080)));
        assert_eq!(dma.conflicting_logical_end(owner(), candidate_adapter, 0x2100, 0x100),
            Ok(None));

        dma.free_common_buffer_for_adapter_id(
            owner(), common_adapter, common.common_buffer_id, 0x2000, 0x100,
        ).unwrap();
        dma.free_mapping_for_owner(owner(), mapping.mapping_id).unwrap();
        assert_eq!(dma.conflicting_logical_end(owner(), candidate_adapter, 0x2080, 0x100),
            Ok(None));
        assert_eq!(dma.conflicting_logical_end(owner(), candidate_adapter, 0x2ff0, 0x20),
            Ok(None));
    }

    #[test]
    fn logical_conflict_query_includes_coherent_reservations_and_is_owner_scoped() {
        let mut dma = DmaManager::new();
        let adapter = dma.register_adapter(owner(), true, 4096, true);
        let foreign = DmaOwner::new(2, 200, 20);
        let foreign_adapter = dma.register_adapter(foreign, true, 4096, true);
        let window = CoherentWindowIdentity::new(7, 11);
        dma.register_coherent_window(owner(), window, 0x4000, 0x1000, 0x40_0000)
            .unwrap();
        let reservation = dma.register_coherent_reservation_at(
            owner(), window, 0x4100, 0x200, 0x40_0100,
        ).unwrap();
        dma.register_common_buffer_at(foreign, foreign_adapter, 0x5000, 0x100, 0x50_0000)
            .unwrap();
        assert_eq!(dma.conflicting_logical_end(owner(), adapter, 0x4200, 0x100),
            Ok(Some(0x4300)));
        assert_eq!(dma.conflicting_logical_end(owner(), adapter, 0x5000, 0x100),
            Ok(None));
        assert_eq!(dma.conflicting_logical_end(foreign, foreign_adapter, 0x5000, 0x100),
            Ok(Some(0x5100)));
        assert_eq!(dma.conflicting_logical_end(foreign, adapter, 0x4200, 0x100),
            Err(DmaError::WrongOwner));

        dma.release_coherent_reservation(owner(), window, reservation.reservation_id)
            .unwrap();
        assert_eq!(dma.conflicting_logical_end(owner(), adapter, 0x4200, 0x100),
            Ok(None));
        assert_eq!(dma.conflicting_logical_end(owner(), adapter, 0, 1),
            Err(DmaError::OutOfRange));
        assert_eq!(dma.conflicting_logical_end(owner(), adapter, 0x4000, 0),
            Err(DmaError::OutOfRange));
        assert_eq!(dma.conflicting_logical_end(owner(), adapter, u64::MAX, 2),
            Err(DmaError::OutOfRange));
    }

    fn adapter_request() -> DmaAdapterRequest {
        DmaAdapterRequest {
            scatter_gather: true,
            maximum_length: 4096,
            dma64: true,
        }
    }

    fn nt5_device_description() -> [u8; NT5_DEVICE_DESCRIPTION_SIZE] {
        let mut bytes = [0u8; NT5_DEVICE_DESCRIPTION_SIZE];
        bytes[0..4].copy_from_slice(&2u32.to_le_bytes());
        bytes[4] = 1;
        bytes[5] = 1;
        bytes[8] = 1;
        bytes[11] = 1;
        bytes[12..16].copy_from_slice(&7u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&3u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&5u32.to_le_bytes());
        bytes[24..28].copy_from_slice(&2u32.to_le_bytes());
        bytes[28..32].copy_from_slice(&1u32.to_le_bytes());
        bytes[32..36].copy_from_slice(&0x20_000u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&0xcf8u32.to_le_bytes());
        bytes
    }

    #[test]
    fn nt5_device_description_decodes_without_driver_pointers() {
        let description = Nt5DeviceDescription::parse(&nt5_device_description()).unwrap();

        assert_eq!(
            description,
            Nt5DeviceDescription {
                version: 2,
                master: true,
                scatter_gather: true,
                demand_mode: false,
                auto_initialize: false,
                dma32: true,
                ignore_count: false,
                dma64: true,
                bus_number: 7,
                dma_channel: 3,
                interface_type: 5,
                dma_width: 2,
                dma_speed: 1,
                maximum_length: 0x20_000,
                dma_port: 0xcf8,
            }
        );
        assert_eq!(
            description.adapter_request(),
            DmaAdapterRequest {
                scatter_gather: true,
                maximum_length: 0x20_000,
                dma64: true,
            }
        );
    }

    #[test]
    fn nt5_device_description_rejects_truncated_new_or_reserved_forms() {
        let bytes = nt5_device_description();
        assert_eq!(
            Nt5DeviceDescription::parse(&bytes[..NT5_DEVICE_DESCRIPTION_SIZE - 1]),
            Err(DeviceDescriptionError::BufferTooSmall)
        );

        let mut unsupported = bytes;
        unsupported[0..4].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(
            Nt5DeviceDescription::parse(&unsupported),
            Err(DeviceDescriptionError::UnsupportedVersion)
        );

        let mut reserved = bytes;
        reserved[10] = 1;
        assert_eq!(
            Nt5DeviceDescription::parse(&reserved),
            Err(DeviceDescriptionError::ReservedBitSet)
        );

        let mut width = bytes;
        width[24..28].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(
            Nt5DeviceDescription::parse(&width),
            Err(DeviceDescriptionError::InvalidDmaWidth)
        );

        let mut speed = bytes;
        speed[28..32].copy_from_slice(&5u32.to_le_bytes());
        assert_eq!(
            Nt5DeviceDescription::parse(&speed),
            Err(DeviceDescriptionError::InvalidDmaSpeed)
        );
    }

    #[test]
    fn nt5_device_description_service_codec_is_lossless_and_canonical() {
        let description = Nt5DeviceDescription::parse(&nt5_device_description()).unwrap();
        let words = description.service_words();

        assert_eq!(
            Nt5DeviceDescription::from_service_words(words),
            Ok(description)
        );

        let mut noncanonical = words;
        noncanonical[2] |= 1 << 63;
        assert_eq!(
            Nt5DeviceDescription::from_service_words(noncanonical),
            Err(DeviceDescriptionError::InvalidTransport)
        );
    }

    #[test]
    fn adapter_request_is_exact_and_idempotent() {
        let mut d = DmaManager::new();
        let first = d.request_adapter(owner(), adapter_request()).unwrap();
        let replay = d.request_adapter(owner(), adapter_request()).unwrap();

        assert!(first.created);
        assert_eq!(first.num_map_registers, 2);
        assert_eq!(
            replay,
            DmaAdapterGrant {
                created: false,
                ..first
            }
        );
        assert_eq!(d.num_map_registers(first.adapter_id), Some(2));
    }

    #[test]
    fn live_adapter_request_rejects_property_changes_without_mutation() {
        let mut d = DmaManager::new();
        let first = d.request_adapter(owner(), adapter_request()).unwrap();

        assert_eq!(
            d.request_adapter(
                owner(),
                DmaAdapterRequest {
                    maximum_length: 8192,
                    ..adapter_request()
                }
            ),
            Err(DmaError::AdapterConflict)
        );
        assert_eq!(
            d.request_adapter(owner(), adapter_request())
                .unwrap()
                .adapter_id,
            first.adapter_id
        );
    }

    #[test]
    fn data64_and_common32_adapters_share_owner_but_keep_distinct_lifetimes() {
        let mut d = DmaManager::new();
        let data_request = adapter_request();
        let common_request = DmaAdapterRequest {
            dma64: false,
            ..data_request
        };
        let data = d.request_adapter(owner(), data_request).unwrap();
        let common = d.request_adapter(owner(), common_request).unwrap();

        assert!(data.created && common.created);
        assert_ne!(data.adapter_id, common.adapter_id);
        assert_eq!(
            d.request_adapter(owner(), data_request).unwrap().adapter_id,
            data.adapter_id
        );
        assert_eq!(
            d.request_adapter(owner(), common_request)
                .unwrap()
                .adapter_id,
            common.adapter_id
        );
        assert_eq!(
            d.register_common_buffer_at(owner(), common.adapter_id, 0x1_0000_0000, 4096, 0x1000),
            Err(DmaError::OutOfRange)
        );

        d.put_adapter_for_owner(owner(), data.adapter_id).unwrap();
        assert_eq!(
            d.register_common_buffer_at(owner(), data.adapter_id, 0x1000, 4096, 0x1000),
            Err(DmaError::Inactive)
        );
        assert!(d
            .register_common_buffer_at(owner(), common.adapter_id, 0x1000, 4096, 0x1000)
            .is_ok());
        assert_eq!(d.revoke_owner(owner()), (1, 0));
        let replacement = d.request_adapter(owner(), common_request).unwrap();
        assert!(replacement.created);
        assert_ne!(replacement.adapter_id, common.adapter_id);
    }

    #[test]
    fn retired_adapter_request_allocates_a_fresh_identity() {
        let mut d = DmaManager::new();
        let first = d.request_adapter(owner(), adapter_request()).unwrap();
        d.put_adapter(first.adapter_id);
        let replacement = d.request_adapter(owner(), adapter_request()).unwrap();

        assert!(replacement.created);
        assert_ne!(replacement.adapter_id, first.adapter_id);
        assert_eq!(
            d.alloc_common_buffer(owner(), first.adapter_id, 16, 0x1000),
            Err(DmaError::Inactive)
        );
    }

    #[test]
    fn owner_checked_put_rejects_foreign_and_stale_adapter_ids() {
        let mut d = DmaManager::new();
        let adapter = d.request_adapter(owner(), adapter_request()).unwrap();

        assert_eq!(
            d.put_adapter_for_owner(DmaOwner::new(2, 200, 20), adapter.adapter_id),
            Err(DmaError::WrongOwner)
        );
        assert_eq!(
            d.put_adapter_for_owner(owner(), adapter.adapter_id),
            Ok(())
        );
        assert_eq!(
            d.put_adapter_for_owner(owner(), adapter.adapter_id),
            Err(DmaError::StaleId)
        );
    }

    #[test]
    fn transfer_limit_requires_exact_live_adapter_owner() {
        let mut dma = DmaManager::new();
        let owner = owner();
        let adapter = dma.register_adapter(owner, true, 8192, true);
        assert_eq!(dma.maximum_transfer_length_for_owner(owner, adapter), Ok(8192));
        assert_eq!(dma.maximum_transfer_length_for_owner(
            DmaOwner::new(2, 200, 20), adapter), Err(DmaError::WrongOwner));
        dma.put_adapter_for_owner(owner, adapter).unwrap();
        assert_eq!(dma.maximum_transfer_length_for_owner(owner, adapter), Err(DmaError::Inactive));
        assert_eq!(dma.maximum_transfer_length_for_owner(owner, adapter + 1), Err(DmaError::StaleId));
    }

    #[test]
    fn owner_checked_put_refuses_live_dma_ranges_without_touching_sibling() {
        let mut dma = DmaManager::new();
        let wide = dma.register_adapter(owner(), true, 4096, true);
        let narrow = dma.register_adapter(owner(), true, 4096, false);
        dma.register_common_buffer_at(owner(), wide, 0x1000, 4096, 0x20_000)
            .unwrap();
        dma.register_common_buffer_at(owner(), narrow, 0x3000, 4096, 0x30_000)
            .unwrap();
        dma.register_mapping_at(owner(), wide, 0x5000, 0x40_000, 4096)
            .unwrap();
        dma.register_mapping_at(owner(), narrow, 0x7000, 0x50_000, 4096)
            .unwrap();

        assert_eq!(dma.put_adapter_for_owner(owner(), narrow), Err(DmaError::AdapterBusy));
        assert_eq!(dma.decode_owner_logical(owner(), 0x3000, 1), Ok(0x30_000));
        assert_eq!(dma.decode_owner_logical(owner(), 0x7000, 1), Ok(0x50_000));
        assert_eq!(dma.decode_owner_logical(owner(), 0x1000, 1), Ok(0x20_000));
        assert_eq!(dma.decode_owner_logical(owner(), 0x5000, 1), Ok(0x40_000));

        dma.free_common_buffer(owner(), 0x3000, 4096).unwrap();
        let map = dma.mappings.iter().find(|map| map.logical_base == 0x7000).unwrap().id;
        dma.free_mapping_for_owner(owner(), map).unwrap();
        assert_eq!(dma.put_adapter_for_owner(owner(), narrow), Ok(()));
        assert_eq!(dma.decode_owner_logical(owner(), 0x1000, 1), Ok(0x20_000));
    }

    #[test]
    fn common_buffer_free_requires_its_exact_adapter_before_put() {
        let mut dma = DmaManager::new();
        let wide = dma.register_adapter(owner(), true, 4096, true);
        let narrow = dma.register_adapter(owner(), true, 4096, false);
        dma.register_common_buffer_at(owner(), narrow, 0x1000, 4096, 0x20_000)
            .unwrap();

        assert_eq!(
            dma.free_common_buffer_for_adapter(owner(), wide, 0x1000, 4096),
            Err(DmaError::WrongOwner)
        );
        assert_eq!(dma.put_adapter_for_owner(owner(), narrow), Err(DmaError::AdapterBusy));
        assert_eq!(
            dma.free_common_buffer_for_adapter(owner(), narrow, 0x1000, 4096),
            Ok(())
        );
        assert_eq!(dma.put_adapter_for_owner(owner(), narrow), Ok(()));
    }

    #[test]
    fn transfer_mapping_replay_cannot_change_its_adapter() {
        let mut dma = DmaManager::new();
        let wide = dma.register_adapter(owner(), true, 4096, true);
        let narrow = dma.register_adapter(owner(), true, 4096, false);
        let first = dma
            .ensure_mapping_at(owner(), wide, 0x9000, 0x50_000, 512)
            .unwrap();
        assert_eq!(
            dma.ensure_mapping_at(owner(), wide, 0x9000, 0x50_000, 512),
            Ok(first)
        );
        assert_eq!(
            dma.ensure_mapping_at(owner(), narrow, 0x9000, 0x50_000, 512),
            Err(DmaError::LogicalViolation)
        );
    }

    #[test]
    fn transfer_mapping_free_requires_exact_adapter_before_put() {
        let mut dma = DmaManager::new();
        let wide = dma.register_adapter(owner(), true, 4096, true);
        let narrow = dma.register_adapter(owner(), true, 4096, false);
        dma.ensure_mapping_at(owner(), narrow, 0x9000, 0x50_000, 512)
            .unwrap();

        assert_eq!(
            dma.free_mapping_for_adapter(owner(), wide, 0x9000, 512),
            Err(DmaError::WrongOwner)
        );
        assert_eq!(dma.put_adapter_for_owner(owner(), narrow), Err(DmaError::AdapterBusy));
        assert_eq!(
            dma.free_mapping_for_adapter(owner(), narrow, 0x9000, 512),
            Ok(())
        );
        assert_eq!(dma.put_adapter_for_owner(owner(), narrow), Ok(()));
    }

    #[test]
    fn adapter_request_rejects_incomplete_owner_and_zero_length() {
        let mut d = DmaManager::new();
        assert_eq!(
            d.request_adapter(
                DmaOwner::new(0, 100, 10),
                DmaAdapterRequest {
                    maximum_length: 0,
                    ..adapter_request()
                }
            ),
            Err(DmaError::OutOfRange)
        );
        assert_eq!(d.num_map_registers(1), None);
    }

    #[test]
    fn adapter_and_common_buffer() {
        let mut d = DmaManager::new();
        let a = d.register_adapter(owner(), true, 4096, true);
        assert_eq!(d.num_map_registers(a), Some(2));
        let g = d.alloc_common_buffer(owner(), a, 4096, 0x1_0000).unwrap();
        assert_eq!(g.logical_base, 0x8000_0000);
        // The sim device decodes the logical address to the backing buffer.
        assert_eq!(d.decode_logical(g.logical_base, 4096), Ok(0x1_0000));
        assert_eq!(d.decode_logical(g.logical_base + 100, 4), Ok(0x1_0064));
    }

    #[test]
    fn broker_registered_common_buffer_uses_supplied_logical_address() {
        let mut d = DmaManager::new();
        let a = d.register_adapter(owner(), true, 4096, true);
        let g = d
            .register_common_buffer_at(owner(), a, 0x1000, 4096, 0x2_0000)
            .unwrap();

        assert_eq!(g.logical_base, 0x1000);
        assert_eq!(d.decode_logical(0x1000, 16), Ok(0x2_0000));
        assert_eq!(d.decode_logical(0x1080, 4), Ok(0x2_0080));
    }

    #[test]
    fn common_buffer_may_exceed_the_adapter_maximum_transfer_length() {
        let mut d = DmaManager::new();
        let adapter = d.register_adapter(owner(), true, 1514, true);
        let grant = d
            .register_common_buffer_at(owner(), adapter, 0x1000, 4096, 0x2_0000)
            .unwrap();

        assert_eq!(grant.logical_base, 0x1000);
        assert_eq!(d.decode_owner_logical(owner(), 0x1fff, 1), Ok(0x2_0fff));
    }

    #[test]
    fn broker_registered_common_buffer_rejects_logical_overlap() {
        let mut d = DmaManager::new();
        let a = d.register_adapter(owner(), true, 4096, true);
        d.register_common_buffer_at(owner(), a, 0x1000, 4096, 0x2_0000)
            .unwrap();

        assert_eq!(
            d.register_common_buffer_at(owner(), a, 0x1800, 1024, 0x3_0000),
            Err(DmaError::LogicalViolation)
        );
        assert_eq!(
            d.register_common_buffer_at(owner(), a, 0, 1024, 0x3_0000),
            Err(DmaError::OutOfRange)
        );
    }

    #[test]
    fn broker_common_buffer_replay_is_idempotent() {
        let mut d = DmaManager::new();
        let a = d.register_adapter(owner(), true, 4096, true);
        let first = d
            .ensure_common_buffer_at(owner(), a, 0x1000, 4096, 0x2_0000)
            .unwrap();
        let replay = d
            .ensure_common_buffer_at(owner(), a, 0x1000, 4096, 0x2_0000)
            .unwrap();

        assert_eq!(first, replay);
        assert_eq!(
            d.ensure_common_buffer_at(owner(), a, 0x1000, 4096, 0x3_0000),
            Err(DmaError::LogicalViolation)
        );
    }

    #[test]
    fn common_buffer_alias_requires_exact_live_reservation_and_covered_range() {
        let mut dma = DmaManager::new();
        let adapter = dma.register_adapter(owner(), true, 4096, true);
        let other_adapter = dma.register_adapter(owner(), true, 4096, false);
        let reservation = dma
            .register_common_buffer_at(owner(), adapter, 0x4000, 512, 0x20_000)
            .unwrap();
        let other_owner = DmaOwner::new(1, 101, 10);

        assert_eq!(
            dma.begin_common_buffer_alias(other_owner, adapter, reservation.common_buffer_id, 0x20_020, 32),
            Err(DmaError::WrongOwner)
        );
        assert_eq!(
            dma.begin_common_buffer_alias(owner(), other_adapter, reservation.common_buffer_id, 0x20_020, 32),
            Err(DmaError::WrongOwner)
        );
        assert_eq!(
            dma.begin_common_buffer_alias(owner(), adapter, reservation.common_buffer_id, 0x20_000, 0),
            Err(DmaError::OutOfRange)
        );
        assert_eq!(
            dma.begin_common_buffer_alias(owner(), adapter, reservation.common_buffer_id, 0x1_ffff, 1),
            Err(DmaError::OutOfRange)
        );
        assert_eq!(
            dma.begin_common_buffer_alias(owner(), adapter, reservation.common_buffer_id, 0x20_1ff, 2),
            Err(DmaError::OutOfRange)
        );

        let alias = dma
            .begin_common_buffer_alias(owner(), adapter, reservation.common_buffer_id, 0x20_020, 32)
            .unwrap();
        assert_eq!(alias.logical_base, 0x4020);
        assert_eq!(alias.backing_va, 0x20_020);
        assert_eq!(alias.length, 32);
        assert_eq!(dma.decode_owner_logical(owner(), alias.logical_base, 32), Ok(0x20_020));
        assert_eq!(
            dma.free_common_buffer_for_adapter(owner(), adapter, 0x4000, 512),
            Err(DmaError::AdapterBusy)
        );
        assert_eq!(dma.end_common_buffer_alias(other_owner, alias), Err(DmaError::WrongOwner));
        assert_eq!(dma.end_common_buffer_alias(owner(), alias), Ok(()));
        let next_alias = dma
            .begin_common_buffer_alias(owner(), adapter, reservation.common_buffer_id, 0x20_020, 32)
            .unwrap();
        assert_eq!(dma.end_common_buffer_alias(owner(), alias), Err(DmaError::StaleId));
        assert_eq!(
            dma.free_common_buffer_for_adapter(owner(), adapter, 0x4000, 512),
            Err(DmaError::AdapterBusy)
        );
        assert_eq!(dma.end_common_buffer_alias(owner(), next_alias), Ok(()));
        assert_eq!(dma.free_common_buffer_for_adapter(owner(), adapter, 0x4000, 512), Ok(()));
    }

    #[test]
    fn common_buffer_alias_does_not_follow_reused_logical_address() {
        let mut dma = DmaManager::new();
        let adapter = dma.register_adapter(owner(), true, 4096, true);
        let original = dma
            .register_common_buffer_at(owner(), adapter, 0x8000, 128, 0x30_000)
            .unwrap();
        dma.free_common_buffer_for_adapter(owner(), adapter, 0x8000, 128).unwrap();
        let replacement = dma
            .register_common_buffer_at(owner(), adapter, 0x8000, 128, 0x30_000)
            .unwrap();
        assert_ne!(original.common_buffer_id, replacement.common_buffer_id);
        assert_eq!(
            dma.begin_common_buffer_alias(owner(), adapter, original.common_buffer_id, 0x30_000, 32),
            Err(DmaError::StaleId)
        );
        let alias = dma
            .begin_common_buffer_alias(owner(), adapter, replacement.common_buffer_id, 0x30_000, 32)
            .unwrap();
        assert_eq!(dma.end_common_buffer_alias(owner(), alias), Ok(()));
    }

    #[test]
    fn common_buffer_aliases_keep_reservation_live_until_each_exact_release() {
        let mut dma = DmaManager::new();
        let adapter = dma.register_adapter(owner(), true, 4096, true);
        let reservation = dma
            .register_common_buffer_at(owner(), adapter, 0xa000, 256, 0x40_000)
            .unwrap();
        let first = dma
            .begin_common_buffer_alias(owner(), adapter, reservation.common_buffer_id, 0x40_000, 64)
            .unwrap();
        let second = dma
            .begin_common_buffer_alias(owner(), adapter, reservation.common_buffer_id, 0x40_040, 64)
            .unwrap();
        assert_eq!(dma.end_common_buffer_alias(owner(), first), Ok(()));
        assert_eq!(dma.free_common_buffer(owner(), 0xa000, 256), Err(DmaError::AdapterBusy));
        let mut altered = second;
        altered.length = 32;
        assert_eq!(dma.end_common_buffer_alias(owner(), altered), Err(DmaError::OutOfRange));
        assert_eq!(dma.end_common_buffer_alias(owner(), second), Ok(()));
        assert_eq!(dma.free_common_buffer(owner(), 0xa000, 256), Ok(()));
    }

    #[test]
    fn owner_revocation_invalidates_outstanding_common_aliases() {
        let mut dma = DmaManager::new();
        let adapter = dma.register_adapter(owner(), true, 4096, true);
        let reservation = dma
            .register_common_buffer_at(owner(), adapter, 0xb000, 256, 0x50_000)
            .unwrap();
        let alias = dma
            .begin_common_buffer_alias(owner(), adapter, reservation.common_buffer_id, 0x50_000, 64)
            .unwrap();
        assert_eq!(dma.revoke_owner(owner()), (1, 0));
        assert_eq!(dma.end_common_buffer_alias(owner(), alias), Err(DmaError::StaleId));
        assert_eq!(dma.decode_owner_logical(owner(), alias.logical_base, 1), Err(DmaError::LogicalViolation));
    }

    #[test]
    fn logical_addresses_are_scoped_to_dma_owner() {
        let mut d = DmaManager::new();
        let owner_a = owner();
        let owner_b = DmaOwner::new(1, 100, 11);
        let adapter_a = d.register_adapter(owner_a, true, 4096, true);
        let adapter_b = d.register_adapter(owner_b, true, 4096, true);

        d.register_common_buffer_at(owner_a, adapter_a, 0x1000, 4096, 0x2_0000)
            .unwrap();
        d.register_common_buffer_at(owner_b, adapter_b, 0x1000, 4096, 0x3_0000)
            .unwrap();

        assert_eq!(d.decode_owner_logical(owner_a, 0x1080, 4), Ok(0x2_0080));
        assert_eq!(d.decode_owner_logical(owner_b, 0x1080, 4), Ok(0x3_0080));
        assert_eq!(
            d.free_common_buffer(owner_b, 0x1000, 2048),
            Err(DmaError::OutOfRange)
        );
        d.free_common_buffer(owner_b, 0x1000, 4096).unwrap();
        assert_eq!(d.decode_owner_logical(owner_a, 0x1000, 4), Ok(0x2_0000));
    }

    #[test]
    fn owner_decode_reports_range_kind() {
        let mut d = DmaManager::new();
        let adapter = d.register_adapter(owner(), true, 4096, true);
        d.register_common_buffer_at(owner(), adapter, 0x1000, 4096, 0x2_0000)
            .unwrap();
        d.register_mapping_at(owner(), adapter, 0x3000, 512, 1024)
            .unwrap();

        assert_eq!(
            d.decode_owner_logical_with_kind(owner(), 0x1100, 16),
            Ok((0x2_0100, DmaLogicalRangeKind::CommonBuffer))
        );
        assert_eq!(
            d.decode_owner_logical_with_kind(owner(), 0x3200, 16),
            Ok((1024, DmaLogicalRangeKind::TransferMapping))
        );
        assert_eq!(
            d.decode_owner_logical_with_kind(DmaOwner::new(1, 100, 12), 0x3200, 16),
            Err(DmaError::LogicalViolation)
        );
    }

    #[test]
    fn common_buffer_free_validates_and_double_free_fails() {
        let mut d = DmaManager::new();
        let a = d.register_adapter(owner(), true, 4096, true);
        let g = d.alloc_common_buffer(owner(), a, 4096, 0x1_0000).unwrap();
        // Wrong length rejected.
        assert_eq!(
            d.free_common_buffer(owner(), g.logical_base, 2048),
            Err(DmaError::OutOfRange)
        );
        d.free_common_buffer(owner(), g.logical_base, 4096).unwrap();
        // Double free + stale logical decode fail.
        assert_eq!(
            d.free_common_buffer(owner(), g.logical_base, 4096),
            Err(DmaError::StaleId)
        );
        assert_eq!(
            d.decode_logical(g.logical_base, 4),
            Err(DmaError::LogicalViolation)
        );
    }

    #[test]
    fn adapter_ownership_and_address_limits() {
        let mut d = DmaManager::new();
        let a = d.register_adapter(owner(), true, 4096, false);
        let other = DmaOwner::new(2, 200, 20);
        assert_eq!(
            d.alloc_common_buffer(other, a, 4096, 0),
            Err(DmaError::WrongOwner)
        );
        assert!(d.alloc_common_buffer(owner(), a, 8192, 0).is_ok());
        // A 32-bit device still cannot address a common buffer crossing 4 GiB.
        assert_eq!(
            d.register_common_buffer_at(owner(), a, 0xffff_f000, 8192, 0),
            Err(DmaError::OutOfRange)
        );
        // MaximumLength continues to bound an individual transfer mapping.
        assert_eq!(
            d.register_mapping_at(owner(), a, 0x4000, 0, 8192),
            Err(DmaError::OutOfRange)
        );
    }

    #[test]
    fn stale_generation_cannot_access_or_revoke_live_dma() {
        let mut d = DmaManager::new();
        let live = owner();
        let stale = DmaOwner::new(
            live.driver_host_id,
            live.driver_host_cookie - 1,
            live.devnode_id,
        );
        let adapter = d.register_adapter(live, true, 4096, true);
        let buffer = d
            .alloc_common_buffer(live, adapter, 4096, 0x1_0000)
            .unwrap();

        assert_eq!(
            d.alloc_common_buffer(stale, adapter, 4096, 0x2_0000),
            Err(DmaError::WrongOwner)
        );
        assert_eq!(d.revoke_owner(stale), (0, 0));
        assert_eq!(
            d.decode_owner_logical(live, buffer.logical_base, 16),
            Ok(0x1_0000)
        );
    }

    #[test]
    fn map_transfer_clips_and_frees() {
        let mut d = DmaManager::new();
        let a = d.register_adapter(owner(), true, 256, true);
        let m = d.map_transfer(owner(), a, 0x5_0000, 1024).unwrap();
        assert_eq!(m.mapped_length, 256); // clipped to adapter max
        assert_eq!(d.decode_logical(m.logical_base, 256), Ok(0x5_0000));
        d.free_mapping(m.mapping_id).unwrap();
        assert_eq!(d.free_mapping(m.mapping_id), Err(DmaError::StaleId));
    }

    #[test]
    fn broker_registered_transfer_mapping_uses_supplied_logical_address() {
        let mut d = DmaManager::new();
        let a = d.register_adapter(owner(), true, 4096, true);
        let m = d
            .register_mapping_at(owner(), a, 0x2000, 1536, 1024)
            .unwrap();

        assert_eq!(m.logical_base, 0x2000);
        assert_eq!(m.mapped_length, 1024);
        assert_eq!(d.decode_owner_logical(owner(), 0x2000, 16), Ok(1536));
        assert_eq!(d.decode_owner_logical(owner(), 0x2200, 32), Ok(2048));
    }

    #[test]
    fn registered_transfer_mapping_rejects_overlap_and_bad_owner() {
        let mut d = DmaManager::new();
        let owner_a = owner();
        let owner_b = DmaOwner::new(2, 200, 20);
        let adapter_a = d.register_adapter(owner_a, true, 4096, true);
        let adapter_b = d.register_adapter(owner_b, true, 4096, true);
        d.register_common_buffer_at(owner_a, adapter_a, 0x1000, 4096, 0x2_0000)
            .unwrap();
        d.register_mapping_at(owner_b, adapter_b, 0x1000, 512, 512)
            .unwrap();

        assert_eq!(
            d.register_mapping_at(owner_a, adapter_a, 0x1800, 0x3_0000, 512),
            Err(DmaError::LogicalViolation)
        );
        assert_eq!(
            d.register_mapping_at(owner_b, adapter_a, 0x3000, 0x4_0000, 512),
            Err(DmaError::WrongOwner)
        );
        assert_eq!(d.decode_owner_logical(owner_b, 0x1000, 16), Ok(512));
    }

    #[test]
    fn broker_transfer_mapping_replay_is_idempotent() {
        let mut d = DmaManager::new();
        let a = d.register_adapter(owner(), true, 4096, true);
        let first = d
            .ensure_mapping_at(owner(), a, 0x3000, 0x6_0000, 512)
            .unwrap();
        let replay = d
            .ensure_mapping_at(owner(), a, 0x3000, 0x6_0000, 512)
            .unwrap();

        assert_eq!(first, replay);
        assert_eq!(
            d.ensure_mapping_at(owner(), a, 0x3000, 0x6_1000, 512),
            Err(DmaError::LogicalViolation)
        );
    }

    #[test]
    fn broker_mapping_receipt_cannot_resurrect_released_or_foreign_mapping() {
        let mut d = DmaManager::new();
        let owner_a = owner();
        let owner_b = DmaOwner::new(2, 200, 20);
        let adapter = d.register_adapter(owner_a, true, 4096, true);
        let mapping = d.register_mapping_at(owner_a, adapter, 0x3000, 0x6_0000, 512).unwrap();
        assert!(d.mapping_matches(owner_a, mapping.mapping_id, 0x3000, 0x6_0000, 512));
        assert!(!d.mapping_matches(owner_b, mapping.mapping_id, 0x3000, 0x6_0000, 512));
        assert!(!d.mapping_matches(owner_a, mapping.mapping_id + 1, 0x3000, 0x6_0000, 512));
        assert!(!d.mapping_matches(owner_a, mapping.mapping_id, 0x3000, 0x6_0000, 511));
        d.free_mapping_for_owner(owner_a, mapping.mapping_id).unwrap();
        assert!(!d.mapping_matches(owner_a, mapping.mapping_id, 0x3000, 0x6_0000, 512));
    }

    #[test]
    fn free_mapping_for_owner_validates_owner() {
        let mut d = DmaManager::new();
        let owner_a = owner();
        let owner_b = DmaOwner::new(2, 200, 20);
        let adapter = d.register_adapter(owner_a, true, 4096, true);
        let m = d
            .register_mapping_at(owner_a, adapter, 0x3000, 0x6_0000, 512)
            .unwrap();

        assert_eq!(
            d.free_mapping_for_owner(owner_b, m.mapping_id),
            Err(DmaError::WrongOwner)
        );
        assert_eq!(
            d.decode_owner_logical(owner_a, m.logical_base, 16),
            Ok(0x6_0000)
        );
        d.free_mapping_for_owner(owner_a, m.mapping_id).unwrap();
        assert_eq!(
            d.decode_owner_logical(owner_a, m.logical_base, 16),
            Err(DmaError::LogicalViolation)
        );
    }

    #[test]
    fn revoke_owner_cleans_up() {
        let mut d = DmaManager::new();
        let a = d.register_adapter(owner(), true, 4096, true);
        let g = d.alloc_common_buffer(owner(), a, 4096, 0x1_0000).unwrap();
        let (b, _m) = d.revoke_owner(owner());
        assert_eq!(b, 1);
        assert_eq!(
            d.decode_logical(g.logical_base, 4),
            Err(DmaError::LogicalViolation)
        );
    }

    #[test]
    fn observes_descriptor_ring_with_owner_decoded_buffers() {
        let mut d = DmaManager::new();
        let adapter = d.register_adapter(owner(), true, 8192, true);
        d.register_common_buffer_at(owner(), adapter, 0x4000, 64, 0x20_0000)
            .unwrap();
        d.register_common_buffer_at(owner(), adapter, 0x8000, 4096, 0x30_0000)
            .unwrap();

        let mut ring = [0u8; 64];
        ring[0..8].copy_from_slice(&0x8000u64.to_le_bytes());
        ring[8..10].copy_from_slice(&128u16.to_le_bytes());
        ring[12] = 1;
        ring[16..24].copy_from_slice(&0x8800u64.to_le_bytes());

        let observation = d
            .observe_fixed_descriptor_ring(
                owner(),
                0x4000,
                0x20_0000,
                &ring,
                FixedDescriptorLayout {
                    stride: 16,
                    address_offset: 0,
                    length_offset: Some(8),
                    status_offset: Some(12),
                    completion_status_mask: 1,
                    min_buffer_probe_len: 1,
                },
            )
            .unwrap();

        assert_eq!(observation.descriptor_count, 4);
        assert_eq!(observation.descriptors_with_device_address, 2);
        assert_eq!(observation.descriptors_with_decodable_buffer, 2);
        assert_eq!(observation.descriptors_with_common_buffer, 2);
        assert_eq!(observation.descriptors_with_transfer_mapping, 0);
        assert_eq!(observation.descriptors_with_length, 1);
        assert_eq!(observation.completed_descriptors, 1);
        assert_eq!(observation.completed_common_buffer_descriptors, 1);
        assert_eq!(observation.completed_transfer_mapping_descriptors, 0);
        assert_eq!(observation.malformed_descriptors, 0);
    }

    #[test]
    fn descriptor_observation_classifies_transfer_mappings() {
        let mut d = DmaManager::new();
        let adapter = d.register_adapter(owner(), true, 8192, true);
        d.register_common_buffer_at(owner(), adapter, 0x4000, 64, 0x20_0000)
            .unwrap();
        d.register_mapping_at(owner(), adapter, 0x9000, 0x50_0000, 512)
            .unwrap();

        let mut ring = [0u8; 32];
        ring[0..8].copy_from_slice(&0x9000u64.to_le_bytes());
        ring[8..10].copy_from_slice(&128u16.to_le_bytes());
        ring[12] = 1;
        ring[16..24].copy_from_slice(&0x9080u64.to_le_bytes());
        ring[24..26].copy_from_slice(&64u16.to_le_bytes());

        let observation = d
            .observe_fixed_descriptor_ring(
                owner(),
                0x4000,
                0x20_0000,
                &ring,
                FixedDescriptorLayout {
                    stride: 16,
                    address_offset: 0,
                    length_offset: Some(8),
                    status_offset: Some(12),
                    completion_status_mask: 1,
                    min_buffer_probe_len: 1,
                },
            )
            .unwrap();

        assert_eq!(observation.descriptor_count, 2);
        assert_eq!(observation.descriptors_with_device_address, 2);
        assert_eq!(observation.descriptors_with_decodable_buffer, 2);
        assert_eq!(observation.descriptors_with_common_buffer, 0);
        assert_eq!(observation.descriptors_with_transfer_mapping, 2);
        assert_eq!(observation.descriptors_with_length, 2);
        assert_eq!(observation.completed_descriptors, 1);
        assert_eq!(observation.completed_common_buffer_descriptors, 0);
        assert_eq!(observation.completed_transfer_mapping_descriptors, 1);
        assert_eq!(observation.malformed_descriptors, 0);
    }

    #[test]
    fn descriptor_observation_rejects_unowned_buffers() {
        let mut d = DmaManager::new();
        let adapter = d.register_adapter(owner(), true, 4096, true);
        d.register_common_buffer_at(owner(), adapter, 0x4000, 16, 0x20_0000)
            .unwrap();

        let mut ring = [0u8; 16];
        ring[0..8].copy_from_slice(&0x9000u64.to_le_bytes());

        let observation = d
            .observe_fixed_descriptor_ring(
                owner(),
                0x4000,
                0x20_0000,
                &ring,
                FixedDescriptorLayout {
                    stride: 16,
                    address_offset: 0,
                    length_offset: Some(8),
                    status_offset: Some(12),
                    completion_status_mask: 1,
                    min_buffer_probe_len: 1,
                },
            )
            .unwrap();

        assert_eq!(observation.descriptors_with_device_address, 1);
        assert_eq!(observation.descriptors_with_decodable_buffer, 0);
        assert_eq!(observation.malformed_descriptors, 1);
    }

    #[test]
    fn completes_receive_descriptor_after_owner_decode() {
        let mut d = DmaManager::new();
        let adapter = d.register_adapter(owner(), true, 8192, true);
        d.register_common_buffer_at(owner(), adapter, 0x4000, 16, 0x20_0000)
            .unwrap();
        d.register_common_buffer_at(owner(), adapter, 0x8000, 2048, 0x30_0000)
            .unwrap();

        let layout = FixedDescriptorLayout {
            stride: 16,
            address_offset: 0,
            length_offset: Some(8),
            status_offset: Some(12),
            completion_status_mask: 1,
            min_buffer_probe_len: 1,
        };
        let mut ring = [0u8; 16];
        ring[0..8].copy_from_slice(&0x8000u64.to_le_bytes());

        let completion = d
            .complete_fixed_descriptor_at(
                owner(),
                0x4000,
                0x20_0000,
                &mut ring,
                layout,
                0,
                Some(64),
                3,
            )
            .unwrap();

        assert_eq!(completion.descriptor_index, 0);
        assert_eq!(completion.descriptor_backing_va, 0x20_0000);
        assert_eq!(completion.buffer_logical, 0x8000);
        assert_eq!(completion.buffer_backing_va, 0x30_0000);
        assert_eq!(completion.transfer_length, 64);
        assert_eq!(completion.range_kind, DmaLogicalRangeKind::CommonBuffer);
        assert_eq!(read_le_u16(&ring[8..]), 64);
        assert_eq!(ring[12], 3);

        let observation = d
            .observe_fixed_descriptor_ring(owner(), 0x4000, 0x20_0000, &ring, layout)
            .unwrap();
        assert_eq!(observation.completed_descriptors, 1);
        assert_eq!(observation.completed_common_buffer_descriptors, 1);
    }

    #[test]
    fn completes_transfer_mapping_descriptor_after_owner_decode() {
        let mut d = DmaManager::new();
        let adapter = d.register_adapter(owner(), true, 8192, true);
        d.register_common_buffer_at(owner(), adapter, 0x4000, 16, 0x20_0000)
            .unwrap();
        d.register_mapping_at(owner(), adapter, 0x9000, 0x50_0000, 512)
            .unwrap();

        let layout = FixedDescriptorLayout {
            stride: 16,
            address_offset: 0,
            length_offset: Some(8),
            status_offset: Some(12),
            completion_status_mask: 1,
            min_buffer_probe_len: 1,
        };
        let mut ring = [0u8; 16];
        ring[0..8].copy_from_slice(&0x9000u64.to_le_bytes());
        ring[8..10].copy_from_slice(&128u16.to_le_bytes());

        let completion = d
            .complete_fixed_descriptor_at(owner(), 0x4000, 0x20_0000, &mut ring, layout, 0, None, 1)
            .unwrap();

        assert_eq!(completion.range_kind, DmaLogicalRangeKind::TransferMapping);
        assert_eq!(completion.transfer_length, 128);
        assert_eq!(ring[12], 1);

        let observation = d
            .observe_fixed_descriptor_ring(owner(), 0x4000, 0x20_0000, &ring, layout)
            .unwrap();
        assert_eq!(observation.completed_descriptors, 1);
        assert_eq!(observation.completed_transfer_mapping_descriptors, 1);
    }

    #[test]
    fn descriptor_completion_rejects_unowned_buffer() {
        let mut d = DmaManager::new();
        let adapter = d.register_adapter(owner(), true, 4096, true);
        d.register_common_buffer_at(owner(), adapter, 0x4000, 16, 0x20_0000)
            .unwrap();

        let mut ring = [0u8; 16];
        ring[0..8].copy_from_slice(&0x9000u64.to_le_bytes());

        assert_eq!(
            d.complete_fixed_descriptor_at(
                owner(),
                0x4000,
                0x20_0000,
                &mut ring,
                FixedDescriptorLayout {
                    stride: 16,
                    address_offset: 0,
                    length_offset: Some(8),
                    status_offset: Some(12),
                    completion_status_mask: 1,
                    min_buffer_probe_len: 1,
                },
                0,
                Some(60),
                3,
            ),
            Err(DmaError::LogicalViolation)
        );
        assert_eq!(ring[8], 0);
        assert_eq!(ring[12], 0);
    }
}
