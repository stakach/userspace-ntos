//! The two TEBs of a WOW64 thread.

use core::mem::{offset_of, size_of};

use nt_ntdll_layout::{ClientId, Teb};

use crate::{low_address, AboveFourGigabytes, Plain, UnicodeString32};

/// The 32-bit TEB follows the two pages of the 64-bit one.
pub const TEB32_OFFSET: u32 = 0x2000;
/// Bytes of both TEBs.
pub const TEB_PAIR_BYTES: u64 = TEB32_OFFSET as u64 + size_of::<Teb32>() as u64;

/// `WOW64_TLS_CPURESERVED`: the 64-bit TLS slot that holds the CPU area's address.
const TLS_CPU_AREA: usize = 1;
/// `WOW64_TLS_MAX_NUMBER`: the 64-bit TLS slots from 0 that belong to the WOW64 DLLs.
pub const RESERVED_TLS_SLOTS: u32 = 19;

const STATIC_BUFFER_UNITS: usize = 261;
/// The end of the exception handler list.
const EXCEPTION_CHAIN_END: u32 = u32::MAX;
/// `NtTib.Version` of an NT thread.
const TIB_VERSION: u32 = 30 << 8;

/// The 32-bit `TEB`. Fields that process and thread creation do not write are padding.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Teb32 {
    pub exception_list: u32,
    pub stack_base: u32,
    pub stack_limit: u32,
    _sub_system_tib: u32,
    pub version: u32,
    _arbitrary_user_pointer: u32,
    pub self_address: u32,
    _environment_pointer: u32,
    /// `ClientId`: process, thread.
    pub client_id: [u32; 2],
    _rsvd_28: [u32; 2],
    pub process_environment_block: u32,
    pub last_error_value: u32,
    _rsvd_38: [u32; 2],
    pub win32_thread_info: u32,
    _rsvd_44: [u8; 0x6B4 - 0x44],
    pub real_client_id: [u32; 2],
    _rsvd_6bc: [u8; 0x6CC - 0x6BC],
    /// See [`crate::ClientInfo32`].
    pub win32_client_info: [u32; 62],
    _rsvd_7c4: [u8; 0xBF8 - 0x7C4],
    pub static_unicode_string: UnicodeString32,
    pub static_unicode_buffer: [u16; STATIC_BUFFER_UNITS],
    _rsvd_e0a: u16,
    pub deallocation_stack: u32,
    pub tls_slots: [u32; 64],
    _rsvd_f10: [u8; 0xF70 - 0xF10],
    /// `GdiBatchCount`: in a WOW64 thread the address of the 64-bit TEB.
    pub gdi_batch_count: u32,
    _rsvd_f74: u8,
    /// Set by a thread that ends itself: the kernel is to free its 32-bit stack.
    pub free_stack_on_termination: u8,
    _rsvd_f76: [u8; 0xFDC - 0xF76],
    pub wow_teb_offset: i32,
    _rsvd_fe0: [u8; 0x1000 - 0xFE0],
}

const _: () = assert!(offset_of!(Teb32, self_address) == 0x18);
const _: () = assert!(offset_of!(Teb32, client_id) == 0x20);
const _: () = assert!(offset_of!(Teb32, process_environment_block) == 0x30);
const _: () = assert!(offset_of!(Teb32, last_error_value) == 0x34);
const _: () = assert!(offset_of!(Teb32, win32_thread_info) == 0x40);
const _: () = assert!(offset_of!(Teb32, real_client_id) == 0x6B4);
const _: () = assert!(offset_of!(Teb32, win32_client_info) == 0x6CC);
const _: () = assert!(size_of::<[u32; 62]>() == size_of::<crate::ClientInfo32>());
const _: () = assert!(offset_of!(Teb32, static_unicode_string) == 0xBF8);
const _: () = assert!(offset_of!(Teb32, static_unicode_buffer) == 0xC00);
const _: () = assert!(offset_of!(Teb32, deallocation_stack) == 0xE0C);
const _: () = assert!(offset_of!(Teb32, tls_slots) == 0xE10);
const _: () = assert!(offset_of!(Teb32, gdi_batch_count) == 0xF70);
const _: () = assert!(offset_of!(Teb32, free_stack_on_termination) == 0xF75);
const _: () = assert!(offset_of!(Teb32, wow_teb_offset) == 0xFDC);
const _: () = assert!(size_of::<Teb32>() == 0x1000);
const _: () = assert!(size_of::<Teb>() <= TEB32_OFFSET as usize);

// SAFETY: `repr(C)` and integers only; each gap between named fields is an explicit array.
unsafe impl Plain for Teb32 {}

/// The 32-bit stack of a thread, as in `INITIAL_TEB`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Stack32 {
    pub base: u32,
    pub limit: u32,
    /// The start of the reservation.
    pub allocation: u32,
}

impl Teb32 {
    /// The 32-bit TEB of a thread whose 64-bit TEB is at `teb64`.
    pub fn new(
        teb64: u64,
        client: &ClientId,
        peb32: u32,
        stack: Stack32,
    ) -> Result<Self, AboveFourGigabytes> {
        low_address(teb64 + TEB_PAIR_BYTES - 1)?;
        let teb64 = low_address(teb64)?;
        let address = teb64 + TEB32_OFFSET;
        // Process and thread ids are small handles.
        let client_id = [client.unique_process as u32, client.unique_thread as u32];
        Ok(Self {
            exception_list: EXCEPTION_CHAIN_END,
            stack_base: stack.base,
            stack_limit: stack.limit,
            deallocation_stack: stack.allocation,
            version: TIB_VERSION,
            self_address: address,
            client_id,
            real_client_id: client_id,
            process_environment_block: peb32,
            static_unicode_string: UnicodeString32 {
                length: 0,
                maximum_length: (STATIC_BUFFER_UNITS * 2) as u16,
                buffer: address + offset_of!(Self, static_unicode_buffer) as u32,
            },
            gdi_batch_count: teb64,
            wow_teb_offset: -(TEB32_OFFSET as i32),
            ..Self::zeroed()
        })
    }
}

impl Stack32 {
    /// The fields of the 32-bit TEB that say where the stack is, with their offsets.
    pub fn teb_fields(self) -> [(usize, u32); 3] {
        [
            (offset_of!(Teb32, stack_base), self.base),
            (offset_of!(Teb32, stack_limit), self.limit),
            (offset_of!(Teb32, deallocation_stack), self.allocation),
        ]
    }
}

/// Offset in the 64-bit TEB of the slot with the CPU area's address.
pub const CPU_AREA_SLOT: usize = offset_of!(Teb, tls_slots) + TLS_CPU_AREA * size_of::<u64>();

/// The two fields that lead from the 64-bit TEB at `address` to the 32-bit one behind it: each
/// with its offset, `NtTib.ExceptionList` and `WowTebOffset`.
pub fn teb64_links(address: u64) -> ((usize, u64), (usize, i32)) {
    (
        (
            offset_of!(Teb, nt_tib.exception_list),
            address + u64::from(TEB32_OFFSET),
        ),
        (offset_of!(Teb, wow_teb_offset), TEB32_OFFSET as i32),
    )
}
