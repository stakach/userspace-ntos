//! Restoration-context publication between completed AMD64 unwind frames.

use super::exception::raw_context::RawContext;

/// Publish only a successfully completed non-target frame. The target frame's own virtual
/// unwind describes its caller and must not replace the context used to enter the target body.
pub fn publish_completed_frame(restoration: &mut RawContext, unwound: &RawContext) {
    restoration.clone_from(unwound);
}

/// `STATUS_LONGJUMP`. The first parameter of the exception record is the `jmp_buf`.
pub const STATUS_LONGJUMP: u32 = 0x8000_0026;
/// `STATUS_UNWIND_CONSOLIDATE`. The first parameter of the exception record is a routine that ends
/// the unwind, such as the body of a C++ `catch`. It returns the address to continue at.
pub const STATUS_UNWIND_CONSOLIDATE: u32 = 0x8000_0029;
/// `sizeof(_JUMP_BUFFER)`.
pub const JUMP_BUFFER_SIZE: usize = 0x100;

/// Continue at `setjmp` with the registers that it saved.
///
/// Unwinding alone cannot supply them: a function between may have changed a nonvolatile register
/// without a record of it, as `wow64cpu.dll` does with R12 to R15.
pub fn restore_from_jump_buffer(context: &mut RawContext, buffer: &[u8; JUMP_BUFFER_SIZE]) {
    const GPR_OFFSETS: [(usize, usize); 9] = [
        (3, 0x08),
        (4, 0x10),
        (5, 0x18),
        (6, 0x20),
        (7, 0x28),
        (12, 0x30),
        (13, 0x38),
        (14, 0x40),
        (15, 0x48),
    ];
    const X87_CONTROL_WORD: usize = 0x100;
    let word = |offset: usize| {
        u64::from_le_bytes(core::array::from_fn(|index| buffer[offset + index]))
    };
    for (register, offset) in GPR_OFFSETS {
        context.set_gpr(register, word(offset));
    }
    context.set_rip(word(0x50));
    context.set_mxcsr(word(0x58) as u32);
    context.as_bytes_mut()[X87_CONTROL_WORD..X87_CONTROL_WORD + 2]
        .copy_from_slice(&buffer[0x5c..0x5e]);
    for index in 0..10 {
        let offset = 0x60 + index * 16;
        context.set_xmm(6 + index, [word(offset), word(offset + 8)]);
    }
}

#[cfg(test)]
mod tests;
