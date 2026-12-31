//! The CPU area: where a WOW64 thread's 32-bit registers are while it runs 64-bit code.

use core::mem::{offset_of, size_of};

use crate::{I386Context, Plain, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386};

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

    /// Name the first instruction of a thread whose creator left it out.
    pub fn enter_at(&mut self, thread_start: u32) {
        if self.context.eip == 0 {
            self.context.eip = thread_start;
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

const IMAGE_FILE_MACHINE_ARMNT: u16 = 0x01C4;
const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;
/// `sizeof(WOW64_CPURESERVED)`: the flags and the machine.
const HEADER_BYTES: u64 = 4;

/// `WOW64_CPU_AREA_INFO`: where the parts of a CPU area are, for any guest machine.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CpuAreaInfo {
    pub context: u64,
    /// The address of a pointer to the `CONTEXT_EX`.
    pub context_ex: u64,
    pub context_flags_location: u64,
    pub cpu_reserved: u64,
    /// The bit in `ContextFlags` that names the machine.
    pub context_flag: u32,
    pub machine: u16,
    _padding: u16,
}

const _: () = assert!(offset_of!(CpuAreaInfo, context_flag) == 0x20);
const _: () = assert!(offset_of!(CpuAreaInfo, machine) == 0x24);
const _: () = assert!(size_of::<CpuAreaInfo>() == 0x28);

impl CpuAreaInfo {
    /// The parts of the area at `area` that holds the registers of `machine`.
    pub fn locate(area: u64, machine: u16) -> Option<Self> {
        // Alignment and size of the machine's CONTEXT, offset of ContextFlags, its machine bit.
        let (align, size, flags, context_flag) = match machine {
            IMAGE_FILE_MACHINE_I386 => (4, 0x2CC, 0, 0x0001_0000),
            IMAGE_FILE_MACHINE_AMD64 => (16, 0x4D0, 0x30, 0x0010_0000),
            IMAGE_FILE_MACHINE_ARMNT => (8, 0x1A0, 0, 0x0020_0000),
            IMAGE_FILE_MACHINE_ARM64 => (16, 0x390, 0, 0x0040_0000),
            _ => return None,
        };
        let context = area
            .checked_add(HEADER_BYTES)?
            .checked_next_multiple_of(align)?;
        Some(Self {
            context,
            context_ex: context.checked_add(size)?.checked_next_multiple_of(8)?,
            context_flags_location: context + flags,
            cpu_reserved: area,
            context_flag,
            machine,
            _padding: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_located_parts_are_those_of_an_i386_area() {
        let area = 0x0013_FD20;
        let info = CpuAreaInfo::locate(area, IMAGE_FILE_MACHINE_I386).unwrap();
        assert_eq!(info.context - area, offset_of!(CpuArea, context) as u64);
        assert_eq!(
            info.context_ex - area,
            offset_of!(CpuArea, context_ex) as u64
        );
        assert_eq!(info.context_flags_location, info.context);
        assert_eq!(info.context_flag, crate::context::CONTEXT_I386);
    }

    #[test]
    fn a_thread_for_a_routine_starts_where_user_mode_says() {
        let mut area = CpuArea::new(I386Context::calling(0x40_1000, 0x1234, 0x15_0000));
        assert_eq!((area.context.eax, area.context.ebx), (0x40_1000, 0x1234));
        assert_eq!(area.context.esp, 0x14_FFF0);
        assert_eq!((area.context.eip, area.context.seg_cs), (0, 0x23));
        assert_ne!(area.context.eflags & 0x200, 0);
        area.enter_at(0x7C93_0000);
        assert_eq!(area.context.eip, 0x7C93_0000);
        area.enter_at(0x7C94_0000);
        assert_eq!(
            area.context.eip, 0x7C93_0000,
            "a creator's own address stays"
        );
    }

    #[test]
    fn an_unknown_machine_has_no_area() {
        assert_eq!(CpuAreaInfo::locate(0x1000, 0), None);
        assert_eq!(CpuAreaInfo::locate(u64::MAX, IMAGE_FILE_MACHINE_I386), None);
    }
}
