//! The registers a thread will have when it returns from ntdll's native-call stub.
//!
//! The stub keeps part of its caller's registers in its frame and uses their places for the
//! message, so neither the frame nor the thread's registers alone describe the caller. These
//! are data only: the caller of this module owns the right to read and change the thread.

use super::LegacyContextRestore;
use crate::captured_u64;

const RIP: usize = 0;
const RSP: usize = 1;
const RBX: usize = 4;
const RBP: usize = 9;
const R8: usize = 10;
const R14: usize = 16;

/// From the stub's stack pointer to its return address.
const RETURN_ADDRESS: usize = 184;
const FRAME_BYTES: usize = RETURN_ADDRESS + 8;
/// The registers the stub pushed, lowest address first.
const PUSHED: usize = 144;
const PUSHED_REGISTERS: [usize; 5] = [15, 14, 17, 7, 8]; // r13, r12, r15, rsi, rdi
pub const PUSHED_BYTES: usize = PUSHED_REGISTERS.len() * 8;
/// The register arguments at the bottom of the stub's frame: rcx, rdx, r8, r9.
const ARGUMENT_REGISTERS: [usize; 4] = [5, 6, 10, 11];
/// Registers the stub leaves alone.
const UNTOUCHED: u64 = 1 << RBX | 1 << RBP | 1 << R14;

/// A thread that waits in the stub for the answer to its system call.
#[derive(Clone, Debug)]
pub struct NativeCallFrame {
    live: [u64; 20],
    bytes: [u8; FRAME_BYTES],
}

/// What a change of the caller's registers does to the waiting thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativeCallEdit {
    /// It still returns from the service, to where it called it. The status and the registers a
    /// service does not preserve stay the service's.
    Returns { pushed_va: u64, pushed: [u8; PUSHED_BYTES], install: LegacyContextRestore },
    /// It runs on somewhere else and never sees the answer.
    Leaves(LegacyContextRestore),
}

impl NativeCallFrame {
    /// `None` if the thread that waits with the registers `live` is not in the stub.
    pub fn capture<E>(
        live: &[u64; 20],
        read: impl FnOnce(u64, &mut [u8]) -> Result<(), E>,
    ) -> Result<Option<Self>, E> {
        // The stub passes the stack pointer it was entered with in r8, which stays until the
        // answer arrives.
        if live[RSP].checked_add(RETURN_ADDRESS as u64) != Some(live[R8]) {
            return Ok(None);
        }
        let mut bytes = [0; FRAME_BYTES];
        read(live[RSP], &mut bytes)?;
        Ok(Some(Self { live: *live, bytes }))
    }

    /// The registers as the caller of the stub sees them.
    pub fn application(&self) -> [u64; 20] {
        let word = |offset: usize| captured_u64(&self.bytes, offset as u64);
        let mut registers = self.live;
        registers[RIP] = word(RETURN_ADDRESS);
        registers[RSP] = self.live[RSP] + FRAME_BYTES as u64;
        for (slot, register) in PUSHED_REGISTERS.into_iter().enumerate() {
            registers[register] = word(PUSHED + slot * 8);
        }
        for (slot, register) in ARGUMENT_REGISTERS.into_iter().enumerate() {
            registers[register] = word(slot * 8);
        }
        registers
    }

    /// Take the thread out of the stub: `change` over the caller's registers, all selected.
    pub fn leave(&self, change: &LegacyContextRestore) -> LegacyContextRestore {
        let mut install = *change;
        for (index, value) in self.application().into_iter().enumerate() {
            if change.register_mask & (1 << index) == 0 {
                install.registers[index] = value;
            }
        }
        install.register_mask = (1 << 18) - 1;
        install
    }

    pub fn edit(&self, change: &LegacyContextRestore) -> NativeCallEdit {
        let caller = self.application();
        let mut install = self.leave(change);
        if install.registers[RIP] != caller[RIP] || install.registers[RSP] != caller[RSP] {
            return NativeCallEdit::Leaves(install);
        }
        let mut pushed = [0; PUSHED_BYTES];
        for (bytes, register) in pushed.chunks_exact_mut(8).zip(PUSHED_REGISTERS) {
            bytes.copy_from_slice(&install.registers[register].to_le_bytes());
        }
        install.register_mask = change.register_mask & UNTOUCHED;
        NativeCallEdit::Returns { pushed_va: self.live[RSP] + PUSHED as u64, pushed, install }
    }
}

#[cfg(test)]
mod tests;
