//! The page with the 32-bit PEB, `WOW64INFO` and the process heap list.

use core::mem::{offset_of, size_of};

use nt_ntdll_layout::Peb;

use crate::{
    low_address, AboveFourGigabytes, Plain, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386,
};

pub const PEB32_PAGE_BYTES: usize = 0x1000;

/// The 32-bit `PEB`. Fields that process creation does not write are padding.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Peb32 {
    /// `InheritedAddressSpace` / `ReadImageFileExecOptions` / `BeingDebugged` / `BitField`.
    pub flags_bytes: [u8; 4],
    pub mutant: u32,
    pub image_base_address: u32,
    pub ldr: u32,
    pub process_parameters: u32,
    _sub_system_data: u32,
    pub process_heap: u32,
    _rsvd_1c: [u8; 0x2C - 0x1C],
    pub kernel_callback_table: u32,
    _rsvd_30: [u8; 0x58 - 0x30],
    pub ansi_code_page_data: u32,
    pub oem_code_page_data: u32,
    pub unicode_case_table_data: u32,
    pub number_of_processors: u32,
    pub nt_global_flag: u32,
    _rsvd_6c: u32,
    /// `CriticalSectionTimeout`: low half, high half.
    pub critical_section_timeout: [u32; 2],
    pub heap_segment_reserve: u32,
    pub heap_segment_commit: u32,
    pub heap_decommit_total_free_threshold: u32,
    pub heap_decommit_free_block_threshold: u32,
    pub number_of_heaps: u32,
    pub maximum_number_of_heaps: u32,
    pub process_heaps: u32,
    pub gdi_shared_handle_table: u32,
    _rsvd_98: [u32; 2],
    pub loader_lock: u32,
    pub os_major_version: u32,
    pub os_minor_version: u32,
    pub os_build_number: u16,
    pub os_csd_version: u16,
    pub os_platform_id: u32,
    pub image_subsystem: u32,
    pub image_subsystem_major_version: u32,
    pub image_subsystem_minor_version: u32,
    pub active_process_affinity_mask: u32,
    _rsvd_c4: [u8; 0x1D4 - 0xC4],
    pub session_id: u32,
    _rsvd_1d8: [u8; 0x208 - 0x1D8],
    pub minimum_stack_commit: u32,
    _rsvd_20c: [u8; 0x480 - 0x20C],
}

/// `PEB32.BeingDebugged`.
pub const PEB32_BEING_DEBUGGED_OFFSET: usize = offset_of!(Peb32, flags_bytes) + 2;

const _: () = assert!(offset_of!(Peb32, process_heap) == 0x18);
const _: () = assert!(offset_of!(Peb32, kernel_callback_table) == 0x2C);
const _: () = assert!(offset_of!(Peb32, ansi_code_page_data) == 0x58);
const _: () = assert!(offset_of!(Peb32, nt_global_flag) == 0x68);
const _: () = assert!(offset_of!(Peb32, critical_section_timeout) == 0x70);
const _: () = assert!(offset_of!(Peb32, number_of_heaps) == 0x88);
const _: () = assert!(offset_of!(Peb32, gdi_shared_handle_table) == 0x94);
const _: () = assert!(offset_of!(Peb32, loader_lock) == 0xA0);
const _: () = assert!(offset_of!(Peb32, os_platform_id) == 0xB0);
const _: () = assert!(offset_of!(Peb32, active_process_affinity_mask) == 0xC0);
const _: () = assert!(offset_of!(Peb32, session_id) == 0x1D4);
const _: () = assert!(offset_of!(Peb32, minimum_stack_commit) == 0x208);
const _: () = assert!(size_of::<Peb32>() == 0x480);

// SAFETY: `repr(C)` and integers only; each gap between named fields is an explicit array.
unsafe impl Plain for Peb32 {}

/// Offset of `ProcessParameters`.
pub const PROCESS_PARAMETERS: usize = offset_of!(Peb32, process_parameters);

/// `WOW64INFO`, which `wow64.dll` expects directly behind the 32-bit PEB.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Wow64Info {
    pub native_system_page_size: u32,
    pub cpu_flags: u32,
    pub wow64_execute_flags: u32,
    _unknown: u32,
    pub section_handle: u64,
    pub cross_process_work_list: u64,
    pub native_machine_type: u16,
    pub emulated_machine_type: u16,
    _tail: u32,
}

const _: () = assert!(offset_of!(Wow64Info, section_handle) == 0x10);
const _: () = assert!(offset_of!(Wow64Info, native_machine_type) == 0x20);
const _: () = assert!(size_of::<Wow64Info>() == 0x28);

// SAFETY: `repr(C)` and integers only; the tail is explicit.
unsafe impl Plain for Wow64Info {}

/// Where `WOW64INFO` follows the 32-bit PEB.
pub const INFO_OFFSET: usize = size_of::<Peb32>();
const HEAPS_OFFSET: usize = INFO_OFFSET + size_of::<Wow64Info>();
const MAXIMUM_HEAPS: usize = (PEB32_PAGE_BYTES - HEAPS_OFFSET) / size_of::<u32>();

/// Fill the page at `address` from the process's complete 64-bit PEB.
///
/// The code-page tables and the image are shared by both halves, so the 64-bit PEB must already
/// point at copies below 4 GB. Process parameters are linked when they exist.
pub fn fill_page(
    page: &mut [u8; PEB32_PAGE_BYTES],
    address: u32,
    native: &Peb,
) -> Result<(), AboveFourGigabytes> {
    let size = |value: u64| u32::try_from(value).unwrap_or(u32::MAX);
    let timeout = native.critical_section_timeout as u64;
    let peb = Peb32 {
        flags_bytes: native.flags_bytes,
        // A handle, or -1 for no mutant.
        mutant: native.mutant as u32,
        image_base_address: low_address(native.image_base_address)?,
        ansi_code_page_data: low_address(native.ansi_code_page_data)?,
        oem_code_page_data: low_address(native.oem_code_page_data)?,
        unicode_case_table_data: low_address(native.unicode_case_table_data)?,
        number_of_processors: native.number_of_processors,
        nt_global_flag: native.nt_global_flag,
        critical_section_timeout: [timeout as u32, (timeout >> 32) as u32],
        heap_segment_reserve: size(native.heap_segment_reserve),
        heap_segment_commit: size(native.heap_segment_commit),
        heap_decommit_total_free_threshold: size(native.heap_decommit_total_free_threshold),
        heap_decommit_free_block_threshold: size(native.heap_decommit_free_block_threshold),
        maximum_number_of_heaps: MAXIMUM_HEAPS as u32,
        process_heaps: address + HEAPS_OFFSET as u32,
        os_major_version: native.os_major_version,
        os_minor_version: native.os_minor_version,
        os_build_number: native.os_build_number,
        os_csd_version: native.os_csd_version,
        os_platform_id: native.os_platform_id,
        image_subsystem: native.image_subsystem,
        image_subsystem_major_version: native.image_subsystem_major_version,
        image_subsystem_minor_version: native.image_subsystem_minor_version,
        active_process_affinity_mask: native.active_process_affinity_mask as u32,
        session_id: native.session_id,
        ..Peb32::zeroed()
    };
    let info = Wow64Info {
        native_system_page_size: PEB32_PAGE_BYTES as u32,
        native_machine_type: IMAGE_FILE_MACHINE_AMD64,
        emulated_machine_type: IMAGE_FILE_MACHINE_I386,
        ..Wow64Info::zeroed()
    };
    page.fill(0);
    page[..INFO_OFFSET].copy_from_slice(peb.as_bytes());
    page[INFO_OFFSET..HEAPS_OFFSET].copy_from_slice(info.as_bytes());
    Ok(())
}
