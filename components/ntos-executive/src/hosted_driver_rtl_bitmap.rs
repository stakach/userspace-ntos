//! `RTL_BITMAP` for hosted drivers, over `nt_kernel_exec::rtl_bitmap`.

use super::*;

/// `VOID RtlInitializeBitMap(PRTL_BITMAP, PULONG, ULONG)`.
extern "win64" fn initialize_bitmap(bm: u64, buffer: u64, size: u32) {
    if bm != 0 {
        unsafe { rtl_bitmap::initialize(bm as *mut u8, buffer, size) };
    }
}

/// `VOID RtlClearAllBits(PRTL_BITMAP)`.
extern "win64" fn clear_all_bits(bm: u64) {
    if bm != 0 {
        unsafe { rtl_bitmap::clear_all(bm as *mut u8) };
    }
}

/// `VOID RtlSetAllBits(PRTL_BITMAP)`.
extern "win64" fn set_all_bits(bm: u64) {
    if bm != 0 {
        unsafe { rtl_bitmap::set_all(bm as *mut u8) };
    }
}

/// `ULONG RtlFindClearBits(PRTL_BITMAP, ULONG, ULONG)`.
extern "win64" fn find_clear_bits(bm: u64, count: u32, hint: u32) -> u32 {
    if bm == 0 {
        return rtl_bitmap::BITMAP_NONE;
    }
    unsafe { rtl_bitmap::find_clear_bits(bm as *const u8, count, hint) }
}

/// `ULONG RtlFindClearBitsAndSet(PRTL_BITMAP, ULONG, ULONG)`.
extern "win64" fn find_clear_bits_and_set(bm: u64, count: u32, hint: u32) -> u32 {
    if bm == 0 {
        return rtl_bitmap::BITMAP_NONE;
    }
    unsafe { rtl_bitmap::find_clear_bits_and_set(bm as *mut u8, count, hint) }
}

/// `ULONG RtlNumberOfSetBits(PRTL_BITMAP)`.
extern "win64" fn number_of_set_bits(bm: u64) -> u32 {
    if bm == 0 {
        return 0;
    }
    unsafe { rtl_bitmap::number_of_set_bits(bm as *const u8) }
}

/// `BOOLEAN RtlTestBit(PRTL_BITMAP, ULONG)`.
extern "win64" fn test_bit(bm: u64, i: u32) -> u8 {
    if bm != 0 && unsafe { rtl_bitmap::test_bit(bm as *const u8, i) } {
        1
    } else {
        0
    }
}

/// `VOID RtlSetBit(PRTL_BITMAP, ULONG)`.
extern "win64" fn set_bit(bm: u64, i: u32) {
    if bm != 0 {
        unsafe { rtl_bitmap::set_bit(bm as *mut u8, i) };
    }
}

/// `VOID RtlClearBit(PRTL_BITMAP, ULONG)`.
extern "win64" fn clear_bit(bm: u64, i: u32) {
    if bm != 0 {
        unsafe { rtl_bitmap::clear_bit(bm as *mut u8, i) };
    }
}

/// `VOID RtlSetBits(PRTL_BITMAP, ULONG, ULONG)`.
extern "win64" fn set_bits(bm: u64, start: u32, count: u32) {
    if bm != 0 {
        unsafe { rtl_bitmap::set_bits(bm as *mut u8, start, count) };
    }
}

/// `VOID RtlClearBits(PRTL_BITMAP, ULONG, ULONG)`.
extern "win64" fn clear_bits(bm: u64, start: u32, count: u32) {
    if bm != 0 {
        unsafe { rtl_bitmap::clear_bits(bm as *mut u8, start, count) };
    }
}

/// `BOOLEAN RtlAreBitsClear(PRTL_BITMAP, ULONG, ULONG)`.
extern "win64" fn are_bits_clear(bm: u64, start: u32, count: u32) -> u8 {
    if bm != 0 && unsafe { rtl_bitmap::are_bits_clear(bm as *const u8, start, count) } {
        1
    } else {
        0
    }
}

/// `BOOLEAN RtlAreBitsSet(PRTL_BITMAP, ULONG, ULONG)`.
extern "win64" fn are_bits_set(bm: u64, start: u32, count: u32) -> u8 {
    u8::from(bm != 0 && unsafe { rtl_bitmap::are_bits_set(bm as *const u8, start, count) })
}

/// `ULONG RtlFindNextForwardRunClear(PRTL_BITMAP, ULONG FromIndex, PULONG StartingRunIndex)`.
extern "win64" fn find_next_forward_run_clear(bm: u64, from: u32, start: *mut u32) -> u32 {
    unsafe { rtl_bitmap::find_next_forward_run_clear(bm as *const u8, from, start) }
}

/// `ULONG RtlFindFirstRunClear(PRTL_BITMAP, PULONG StartingIndex)`.
extern "win64" fn find_first_run_clear(bm: u64, start: *mut u32) -> u32 {
    unsafe { rtl_bitmap::find_first_run_clear(bm as *const u8, start) }
}

/// `ULONG RtlFindLongestRunClear(PRTL_BITMAP, PULONG StartingIndex)`.
extern "win64" fn find_longest_run_clear(bm: u64, start: *mut u32) -> u32 {
    unsafe { rtl_bitmap::find_longest_run_clear(bm as *const u8, start) }
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("RtlInitializeBitMap", initialize_bitmap as *const () as usize as u64);
    reg.bind("RtlClearAllBits", clear_all_bits as *const () as usize as u64);
    reg.bind("RtlSetAllBits", set_all_bits as *const () as usize as u64);
    reg.bind("RtlFindClearBits", find_clear_bits as *const () as usize as u64);
    reg.bind("RtlFindClearBitsAndSet", find_clear_bits_and_set as *const () as usize as u64);
    reg.bind("RtlNumberOfSetBits", number_of_set_bits as *const () as usize as u64);
    reg.bind("RtlTestBit", test_bit as *const () as usize as u64);
    reg.bind("RtlSetBit", set_bit as *const () as usize as u64);
    reg.bind("RtlClearBit", clear_bit as *const () as usize as u64);
    reg.bind("RtlSetBits", set_bits as *const () as usize as u64);
    reg.bind("RtlClearBits", clear_bits as *const () as usize as u64);
    reg.bind("RtlAreBitsClear", are_bits_clear as *const () as usize as u64);
    reg.bind("RtlAreBitsSet", are_bits_set as *const () as usize as u64);
    reg.bind("RtlFindNextForwardRunClear", find_next_forward_run_clear as *const () as usize as u64);
    reg.bind("RtlFindFirstRunClear", find_first_run_clear as *const () as usize as u64);
    reg.bind("RtlFindLongestRunClear", find_longest_run_clear as *const () as usize as u64);
}
