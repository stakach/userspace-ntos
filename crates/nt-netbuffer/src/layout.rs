//! The AMD64 structures of `ndis/nbl.h` and `ndis/nblapi.h`, and the MDL they chain.

use core::mem::{offset_of, size_of};
use core::ptr;

#[repr(C)]
pub struct Mdl {
    pub next: *mut Mdl,
    pub size: i16,
    pub flags: i16,
    pub process: *mut u8,
    pub mapped_system_va: *mut u8,
    pub start_va: *mut u8,
    pub byte_count: u32,
    pub byte_offset: u32,
}

#[repr(C, align(16))]
pub struct NetBuffer {
    pub next: *mut NetBuffer,
    pub current_mdl: *mut Mdl,
    pub current_mdl_offset: u32,
    /// A union with a `SIZE_T`, so the upper half stays zero.
    pub data_length: u64,
    pub mdl_chain: *mut Mdl,
    pub data_offset: u32,
    /// The union the fields above belong to ends on an 8-byte boundary.
    _union_end: u32,
    pub checksum_bias: u16,
    pub reserved: u16,
    pub ndis_pool_handle: *mut u8,
    pub ndis_reserved: [*mut u8; 2],
    pub protocol_reserved: [*mut u8; 6],
    pub miniport_reserved: [*mut u8; 4],
    pub data_physical_address: u64,
    pub shared_memory_info: *mut u8,
}

#[repr(C, align(16))]
pub struct NetBufferListContext {
    pub next: *mut NetBufferListContext,
    pub size: u16,
    pub offset: u16,
}

pub const INFO_SLOTS: usize = 29;
pub const INFO_PROTOCOL_ID: usize = 7;
pub const INFO_CORRELATION_ID: usize = 13;
pub const INFO_ORIGINAL_INTERFACE: usize = 16;

#[repr(C, align(16))]
pub struct NetBufferList {
    pub next: *mut NetBufferList,
    pub first_net_buffer: *mut NetBuffer,
    pub context: *mut NetBufferListContext,
    pub parent: *mut NetBufferList,
    pub ndis_pool_handle: *mut u8,
    _align: u64,
    pub ndis_reserved: [*mut u8; 2],
    pub protocol_reserved: [*mut u8; 4],
    pub miniport_reserved: [*mut u8; 2],
    pub scratch: *mut u8,
    pub source_handle: *mut u8,
    pub nbl_flags: u32,
    pub child_ref_count: i32,
    pub flags: u32,
    pub status: i32,
    pub info: [*mut u8; INFO_SLOTS],
}

/// `NET_BUFFER_LIST_POOL_PARAMETERS`; revision 1 ends before `flags`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ListPoolParameters {
    pub header_type: u8,
    pub header_revision: u8,
    pub header_size: u16,
    pub protocol_id: u8,
    pub allocate_net_buffer: u8,
    pub context_size: u16,
    pub pool_tag: u32,
    pub data_size: u32,
}

impl Mdl {
    pub const EMPTY: Self = Self {
        next: ptr::null_mut(),
        size: 0,
        flags: 0,
        process: ptr::null_mut(),
        mapped_system_va: ptr::null_mut(),
        start_va: ptr::null_mut(),
        byte_count: 0,
        byte_offset: 0,
    };
}

const _: () = {
    assert!(size_of::<Mdl>() == 48);
    assert!(offset_of!(Mdl, byte_count) == 40);
    assert!(size_of::<NetBuffer>() == 176);
    assert!(offset_of!(NetBuffer, data_length) == 24);
    assert!(offset_of!(NetBuffer, mdl_chain) == 32);
    assert!(offset_of!(NetBuffer, data_offset) == 40);
    assert!(offset_of!(NetBuffer, checksum_bias) == 48);
    assert!(offset_of!(NetBuffer, ndis_pool_handle) == 56);
    assert!(offset_of!(NetBuffer, ndis_reserved) == 64);
    assert!(offset_of!(NetBuffer, protocol_reserved) == 80);
    assert!(offset_of!(NetBuffer, miniport_reserved) == 128);
    assert!(offset_of!(NetBuffer, shared_memory_info) == 168);
    assert!(size_of::<NetBufferListContext>() == 16);
    assert!(size_of::<NetBufferList>() == 384);
    assert!(offset_of!(NetBufferList, ndis_pool_handle) == 32);
    assert!(offset_of!(NetBufferList, ndis_reserved) == 48);
    assert!(offset_of!(NetBufferList, source_handle) == 120);
    assert!(offset_of!(NetBufferList, child_ref_count) == 132);
    assert!(offset_of!(NetBufferList, info) == 144);
    assert!(size_of::<ListPoolParameters>() == 16);
};
