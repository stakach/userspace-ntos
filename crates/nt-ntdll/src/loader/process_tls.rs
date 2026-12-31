//! Process TLS index policy published by `LdrpInitializeProcess`.
//!
//! NT5 (`base/ntdll/ldrinit.c`), ReactOS (`dll/ntdll/ldr/ldrinit.c`) and Wine
//! (`dlls/ntdll/loader.c`) all initialize `PEB.TlsBitmap` and `PEB.TlsExpansionBitmap` in the
//! user-mode loader, before any DLL can call `TlsAlloc`. ReactOS and Wine reserve index 0. Wine also
//! reserves the slot its ntdll CRT keeps `errno` in. This ntdll keeps per-thread CRT state in the
//! same kind of reserved slots, so `TlsAlloc` can never hand them to an application.

/// `TLS_MINIMUM_AVAILABLE`: inline `TEB.TlsSlots` entries.
pub const TLS_MINIMUM_AVAILABLE: u32 = 64;
/// `TLS_EXPANSION_SLOTS`: entries behind `TEB.TlsExpansionSlots`.
pub const TLS_EXPANSION_SLOTS: u32 = 1024;

/// x64 `PEB.TlsBitmap`.
pub const PEB_TLS_BITMAP_OFFSET: usize = 0x78;
/// x64 `PEB.TlsBitmapBits[2]`.
pub const PEB_TLS_BITMAP_BITS_OFFSET: usize = 0x80;
/// x64 `PEB.TlsExpansionBitmap`.
pub const PEB_TLS_EXPANSION_BITMAP_OFFSET: usize = 0x238;
/// x64 `PEB.TlsExpansionBitmapBits[32]`.
pub const PEB_TLS_EXPANSION_BITMAP_BITS_OFFSET: usize = 0x240;

/// The CRT `errno` slot (Wine's `NTDLL_TLS_ERRNO`); `errno` is its low 32 bits.
pub const CRT_ERRNO_TLS_INDEX: u32 = 16;
/// The legacy `wcstok` resume pointer.
pub const CRT_WCSTOK_TLS_INDEX: u32 = 17;
/// Indices `TlsAlloc` must never return: index 0 and ntdll's CRT slots.
pub const RESERVED_TLS_INDICES: [u32; 3] = [0, CRT_ERRNO_TLS_INDEX, CRT_WCSTOK_TLS_INDEX];

/// An x64 `RTL_BITMAP` header.
#[repr(C)]
#[derive(Debug, Default)]
pub struct RtlBitmapHeader {
    pub size_of_bitmap: u32,
    _padding: u32,
    pub buffer: u64,
}

impl RtlBitmapHeader {
    /// An empty header for a process-lifetime static.
    pub const EMPTY: Self = Self {
        size_of_bitmap: 0,
        _padding: 0,
        buffer: 0,
    };
}

/// Initialize both PEB TLS bitmaps over their inline PEB bits, reserve [`RESERVED_TLS_INDICES`]
/// and, in a WOW64 process, the slots of its DLLs, and publish the headers in the PEB.
///
/// # Safety
/// `peb` is the writable PEB of the process being initialized and no thread has allocated a TLS
/// index yet. Both headers are writable and outlive the process.
pub unsafe fn publish_process_tls_bitmaps(
    peb: *mut u8,
    tls: *mut RtlBitmapHeader,
    expansion: *mut RtlBitmapHeader,
    wow64: bool,
) {
    // SAFETY: caller contract; the offsets are the x64 PEB layout.
    unsafe {
        let tls_bits = peb.add(PEB_TLS_BITMAP_BITS_OFFSET);
        let expansion_bits = peb.add(PEB_TLS_EXPANSION_BITMAP_BITS_OFFSET);
        crate::rtl::bitmap::initialize(tls.cast(), tls_bits as u64, TLS_MINIMUM_AVAILABLE);
        crate::rtl::bitmap::clear_all(tls.cast());
        crate::rtl::bitmap::initialize(
            expansion.cast(),
            expansion_bits as u64,
            TLS_EXPANSION_SLOTS,
        );
        crate::rtl::bitmap::clear_all(expansion.cast());
        for index in RESERVED_TLS_INDICES {
            crate::rtl::bitmap::set_bit(tls.cast(), index);
        }
        if wow64 {
            for index in 0..nt_wow64::teb::RESERVED_TLS_SLOTS {
                crate::rtl::bitmap::set_bit(tls.cast(), index);
            }
        }
        peb.add(PEB_TLS_BITMAP_OFFSET)
            .cast::<u64>()
            .write_unaligned(tls as u64);
        peb.add(PEB_TLS_EXPANSION_BITMAP_OFFSET)
            .cast::<u64>()
            .write_unaligned(expansion as u64);
    }
}

/// The address of `TEB.TlsSlots[index]` for a ntdll-reserved per-thread slot.
pub const fn crt_tls_slot(teb: u64, index: u32) -> u64 {
    teb + nt_ntdll_layout::TEB_TLS_SLOTS_OFFSET + index as u64 * 8
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::rtl::bitmap::{find_clear_bits_and_set, BITMAP_NONE};
    use core::ptr::null_mut;
    use std::boxed::Box;
    use std::vec::Vec;

    struct Process {
        peb: Vec<u8>,
        // Boxed so the header addresses published in the PEB stay valid after a move.
        tls: Box<RtlBitmapHeader>,
        expansion: Box<RtlBitmapHeader>,
    }

    fn start_process() -> Process {
        start_process_as(false)
    }

    fn start_process_as(wow64: bool) -> Process {
        let mut process = Process {
            // Dirty PEB bits must not leak into the initialized bitmaps.
            peb: std::vec![0xa5; 0x2c0],
            tls: Box::default(),
            expansion: Box::default(),
        };
        unsafe {
            publish_process_tls_bitmaps(
                process.peb.as_mut_ptr(),
                &mut *process.tls,
                &mut *process.expansion,
                wow64,
            )
        };
        process
    }

    #[test]
    fn a_wow64_process_keeps_the_slots_of_its_dlls() {
        assert_eq!(tls_alloc(&mut start_process_as(true)), Some(19));
    }

    /// `kernel32!TlsAlloc`: the inline bitmap first, then the expansion bitmap.
    fn tls_alloc(process: &mut Process) -> Option<u32> {
        let tls = unsafe {
            (process.peb.as_ptr().add(PEB_TLS_BITMAP_OFFSET) as *const u64).read_unaligned()
        };
        let index = unsafe { find_clear_bits_and_set(tls as *mut u8, 1, 0) };
        if index != BITMAP_NONE {
            return Some(index);
        }
        let expansion = unsafe {
            (process.peb.as_ptr().add(PEB_TLS_EXPANSION_BITMAP_OFFSET) as *const u64)
                .read_unaligned()
        };
        let index = unsafe { find_clear_bits_and_set(expansion as *mut u8, 1, 0) };
        (index != BITMAP_NONE).then(|| TLS_MINIMUM_AVAILABLE + index)
    }

    #[test]
    fn tls_alloc_never_returns_an_ntdll_reserved_index() {
        let mut process = start_process();
        assert_eq!(process.tls.size_of_bitmap, TLS_MINIMUM_AVAILABLE);
        assert_eq!(process.expansion.size_of_bitmap, TLS_EXPANSION_SLOTS);
        let mut obtained = Vec::new();
        while let Some(index) = tls_alloc(&mut process) {
            assert!(
                !RESERVED_TLS_INDICES.contains(&index),
                "TlsAlloc returned {index}"
            );
            obtained.push(index);
        }
        assert_eq!(
            obtained.len() as u32,
            TLS_MINIMUM_AVAILABLE + TLS_EXPANSION_SLOTS - RESERVED_TLS_INDICES.len() as u32
        );
    }

    #[test]
    fn crt_state_survives_application_tls_set_value_on_every_obtainable_index() {
        let mut process = start_process();
        let mut slots = [0u64; TLS_MINIMUM_AVAILABLE as usize];
        let teb = slots.as_mut_ptr() as u64 - nt_ntdll_layout::TEB_TLS_SLOTS_OFFSET;
        let errno = crt_tls_slot(teb, CRT_ERRNO_TLS_INDEX) as *mut i32;
        let wcstok = crt_tls_slot(teb, CRT_WCSTOK_TLS_INDEX) as *mut u64;
        unsafe {
            errno.write(34);
            wcstok.write(0x1234_5678);
        }
        while let Some(index) = tls_alloc(&mut process) {
            if index < TLS_MINIMUM_AVAILABLE {
                // TlsSetValue
                slots[index as usize] = 0xdead_beef_dead_beef;
            }
        }
        assert_eq!(unsafe { errno.read() }, 34);
        assert_eq!(unsafe { wcstok.read() }, 0x1234_5678);
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    unsafe fn wcstok(slots: &mut [u64; 64], str: *mut u16, delim: &[u16]) -> *mut u16 {
        let teb = slots.as_mut_ptr() as u64 - nt_ntdll_layout::TEB_TLS_SLOTS_OFFSET;
        unsafe { crate::crt_secure_string::wcstok(str, delim.as_ptr(), teb) }
    }

    // Wine msvcrt test_strtok, verified against native Windows: after a call that finds no
    // token, the saved position stays at the string's end.
    #[test]
    fn legacy_wcstok_keeps_native_end_state_per_thread() {
        let mut first = [0u64; 64];
        let mut second = [0u64; 64];
        let mut text = wide("test a=b");
        let mut other = wide("x,y");
        let base = text.as_mut_ptr();
        let other_base = other.as_mut_ptr();
        unsafe {
            assert_eq!(wcstok(&mut first, base, &wide(" ")), base);
            // Another thread's tokenizer does not disturb the first thread's position.
            assert_eq!(wcstok(&mut second, other_base, &wide(",")), other_base);
            assert_eq!(wcstok(&mut first, null_mut(), &wide("ab=")), null_mut());
            assert_eq!(wcstok(&mut first, null_mut(), &wide("=")), null_mut());
            assert_eq!(
                wcstok(&mut second, null_mut(), &wide(",")),
                other_base.add(2)
            );
            // A fresh thread has no saved position.
            assert_eq!(wcstok(&mut [0u64; 64], null_mut(), &wide(",")), null_mut());
        }
    }
}
