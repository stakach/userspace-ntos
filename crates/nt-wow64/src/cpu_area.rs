//! The CPU area: where a WOW64 thread's 32-bit registers are while it runs 64-bit code.

use core::mem::{offset_of, size_of};

use crate::{I386Context, Plain, IMAGE_FILE_MACHINE_I386};

/// `WOW64_CPURESERVED_FLAG_RESET_STATE`: the saved registers were changed, so the return to
/// 32-bit code must load all of them.
pub const RESET_STATE: u16 = 1;

/// The 64-bit stack of a WOW64 thread: fully committed, no guard page.
pub const NATIVE_STACK_BYTES: u64 = 0x4_0000;

/// `WOW64_CPURESERVED` with the i386 context that follows it, at the top of the 64-bit stack.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpuArea {
    pub flags: u16,
    pub machine: u16,
    pub context: I386Context,
    pub context_ex: u64,
}

const _: () = assert!(offset_of!(CpuArea, context) == 4);
const _: () = assert!(offset_of!(CpuArea, context_ex) == 0x2D0);
const _: () = assert!(size_of::<CpuArea>() == 0x2D8);

// SAFETY: `repr(C)`, integers only, and the assertions above leave no room for padding.
unsafe impl Plain for CpuArea {}

impl CpuArea {
    pub const fn new(context: I386Context) -> Self {
        Self {
            flags: 0,
            machine: IMAGE_FILE_MACHINE_I386,
            context,
            context_ex: 0,
        }
    }

    /// Where the area goes on a stack that ends at `stack_base`. This is also the thread's
    /// `StackBase`: the 64-bit code runs below the area.
    pub const fn address(stack_base: u64) -> Option<u64> {
        match stack_base.checked_sub(size_of::<Self>() as u64) {
            Some(address) => Some(address & !15),
            None => None,
        }
    }
}
