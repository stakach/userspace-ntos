//! The 32-bit half of a WOW64 process.
//!
//! A 32-bit program runs in a 64-bit process that also has 32-bit copies of the structures its
//! 32-bit ntdll reads by offset. This crate owns their layouts and how they follow from the
//! 64-bit ones. It writes to buffers; mapping them into the process is the caller's work.
//!
//! The offsets are those of Wine's `winternl.h`/`winnt.h` compiled for i386 and of the ReactOS
//! NDK, and are asserted at compile time.

#![no_std]

extern crate alloc;

pub mod client_info;
pub mod context;
pub mod cpu_area;
pub mod parameters;
pub mod peb;
pub mod selector;
pub mod teb;

pub use client_info::ClientInfo32;
pub use context::I386Context;
pub use cpu_area::CpuArea;
pub use parameters::Parameters32;
pub use peb::Peb32;
pub use teb::Teb32;

/// `IMAGE_FILE_MACHINE_I386`.
pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014C;
/// `IMAGE_FILE_MACHINE_AMD64`.
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;

/// A value that must be below 4 GB in a WOW64 process is not.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AboveFourGigabytes(pub u64);

/// The 32-bit form of an address the 32-bit program follows.
pub fn low_address(address: u64) -> Result<u32, AboveFourGigabytes> {
    u32::try_from(address).map_err(|_| AboveFourGigabytes(address))
}

/// `UNICODE_STRING` of a 32-bit program.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UnicodeString32 {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: u32,
}

/// A structure that is the same in memory as in a register dump: no padding, any bytes valid.
///
/// # Safety
/// The type is `repr(C)`, consists of integers only and has no padding.
pub unsafe trait Plain: Copy {
    fn zeroed() -> Self {
        // SAFETY: all-zero integers are valid.
        unsafe { core::mem::zeroed() }
    }

    fn as_bytes(&self) -> &[u8] {
        // SAFETY: every byte of a `Plain` value is initialized.
        unsafe {
            core::slice::from_raw_parts(
                core::ptr::from_ref(self).cast::<u8>(),
                core::mem::size_of::<Self>(),
            )
        }
    }

    /// Read the structure from the start of `bytes`, which need not be aligned.
    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        (bytes.len() >= core::mem::size_of::<Self>())
            // SAFETY: the length was checked and any bytes are a valid value.
            .then(|| unsafe { bytes.as_ptr().cast::<Self>().read_unaligned() })
    }
}
