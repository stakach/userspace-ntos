//! The x64 arguments of DxgkDdiOpenAllocation and DxgkDdiCloseAllocation (d3dkmddi.h): how a
//! miniport is told that one of its devices uses allocations of the adapter (#1447).

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

/// A buffer of private data: its address and length, both zero for none. `None` for a length
/// without an address.
fn private_data(address: u64, length: u32) -> Option<(u64, u64)> {
    match (address, length) {
        (_, 0) => Some((0, 0)),
        (0, _) => None,
        _ => Some((address, length as u64)),
    }
}

/// DXGKARG_OPENALLOCATION.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DxgOpenAllocationRequest {
    pub count: u32,
    /// The array of [`DxgOpenAllocationInfo`].
    pub infos: u64,
    /// The private data of the resource that the allocations belong to.
    pub private: (u64, u64),
}

impl DxgOpenAllocationRequest {
    pub const BYTES: usize = 0x38;
    pub const INFOS: u64 = 0x8;
    pub const PRIVATE: u64 = 0x10;

    pub fn parse(bytes: &[u8; Self::BYTES]) -> Option<Self> {
        let (count, infos) = (u32_at(bytes, 0), u64_at(bytes, 0x8));
        if count == 0 || infos == 0 { return None; }
        let private = private_data(u64_at(bytes, 0x10), u32_at(bytes, 0x18))?;
        Some(Self { count, infos, private })
    }
}

/// DXGK_OPENALLOCATIONINFO, one allocation of the request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DxgOpenAllocationInfo {
    pub private: (u64, u64),
}

impl DxgOpenAllocationInfo {
    pub const BYTES: usize = 0x20;
    pub const PRIVATE: u64 = 0x8;
    /// Where the miniport puts its handle of the allocation for this device.
    pub const DEVICE_HANDLE: u64 = 0x18;

    pub fn parse(bytes: &[u8; Self::BYTES]) -> Option<Self> {
        Some(Self { private: private_data(u64_at(bytes, 0x8), u32_at(bytes, 0x10))? })
    }
}

/// DXGKARG_CLOSEALLOCATION.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DxgCloseAllocationRequest {
    pub count: u32,
    /// The array of the handles that DxgkDdiOpenAllocation returned.
    pub handles: u64,
}

impl DxgCloseAllocationRequest {
    pub const BYTES: usize = 0x10;
    pub const HANDLES: u64 = 0x8;

    pub fn parse(bytes: &[u8; Self::BYTES]) -> Option<Self> {
        let (count, handles) = (u32_at(bytes, 0), u64_at(bytes, 0x8));
        (count != 0 && handles != 0).then_some(Self { count, handles })
    }
}

/// The part of a marshal window that a call has not used.
pub struct DxgMarshalRoom {
    next: u64,
    capacity: u64,
}

impl DxgMarshalRoom {
    pub const fn new(capacity: u64) -> Self { Self { next: 0, capacity } }

    /// The offset of the next `bytes`, aligned for a pointer. `None` when they do not fit.
    pub fn place(&mut self, bytes: u64) -> Option<u64> {
        let offset = self.next;
        let end = offset.checked_add(bytes).filter(|end| *end <= self.capacity)?;
        self.next = end.checked_add(7)? & !7;
        Some(offset)
    }

    pub const fn used(&self) -> u64 {
        if self.next < self.capacity { self.next } else { self.capacity }
    }
}
