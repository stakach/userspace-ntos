//! The register state `RtlInitializeContext` gives a new AMD64 thread.

use core::ptr;

/// Fill in the documented start fields and leave every other byte alone.
///
/// # Safety
/// `context` names a writable 0x4d0-byte AMD64 CONTEXT.
pub unsafe fn initialize(
    context: *mut u8,
    start_parameter: u64,
    start_address: u64,
    stack_base: u64,
) {
    unsafe {
        ptr::write_unaligned(context.add(0x30).cast::<u32>(), super::extended_context::CONTEXT_AMD64 | 0xb);
        ptr::write_unaligned(context.add(0x34).cast::<u32>(), 0x1f80);
        ptr::write_unaligned(context.add(0x44).cast::<u32>(), 0x200);
        ptr::write_unaligned(context.add(0x78).cast::<u64>(), 0);
        ptr::write_unaligned(context.add(0x80).cast::<u64>(), start_parameter);
        ptr::write_unaligned(context.add(0x90).cast::<u64>(), 1);
        ptr::write_unaligned(context.add(0x98).cast::<u64>(), stack_base);
        ptr::write_unaligned(context.add(0xa0).cast::<u64>(), 0);
        ptr::write_unaligned(context.add(0xa8).cast::<u64>(), 4);
        ptr::write_unaligned(context.add(0xb0).cast::<u64>(), 5);
        for (offset, value) in [
            (0xb8, 8),
            (0xc0, 0xf0e0_d0c0_a090_8070),
            (0xc8, 10),
            (0xd0, 11),
            (0xd8, 12),
            (0xe0, 13),
            (0xe8, 14),
            (0xf0, 15),
        ] {
            ptr::write_unaligned(context.add(offset).cast::<u64>(), value);
        }
        ptr::write_unaligned(context.add(0xf8).cast::<u64>(), start_address);
        ptr::write_bytes(context.add(0x100), 0, 0x200);
        ptr::write_unaligned(context.add(0x100).cast::<u16>(), 0x027f);
        ptr::write_unaligned(context.add(0x118).cast::<u32>(), 0x1f80);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_context_sets_only_documented_amd64_start_fields() {
        let mut context = [0xccu8; 0x4d0];
        unsafe { initialize(context.as_mut_ptr(), 0x1234, 0x5678, 0x10000) };
        assert_eq!(
            u32::from_le_bytes(context[0x30..0x34].try_into().unwrap()),
            super::super::extended_context::CONTEXT_AMD64 | 0xb
        );
        assert_eq!(
            u64::from_le_bytes(context[0x80..0x88].try_into().unwrap()),
            0x1234
        );
        assert_eq!(
            u64::from_le_bytes(context[0x98..0xa0].try_into().unwrap()),
            0x10000
        );
        assert_eq!(
            u64::from_le_bytes(context[0xf8..0x100].try_into().unwrap()),
            0x5678
        );
        assert_eq!(
            u16::from_le_bytes(context[0x100..0x102].try_into().unwrap()),
            0x027f
        );
        assert_eq!(context[0], 0xcc);
        assert_eq!(context[0x300], 0xcc);
    }
}
