//! The privileged instructions root carries out for a stopped hosted driver lane.
//!
//! `cli` and `sti` fault in user mode, but `pushf` and `popf` do not: they quietly show and
//! ignore the interrupt flag. So `cli` also sets the trap flag, and the lane stops after each
//! instruction until `sti`. In between root carries `pushf` and `popf` out with the interrupt
//! flag the driver set. The trap flag is the record that a lane has its interrupts off.

use crate::x86_cr8::{
    decode_cr8_read, decode_cr8_write, project_cr8_read, project_cr8_write, Cr8Read, Cr8Write,
};

const IP: usize = 0;
const SP: usize = 1;
const FLAGS: usize = 2;

const FLAGS_ALWAYS: u64 = 1 << 1;
const FLAGS_TRAP: u64 = 1 << 8;
const FLAGS_INTERRUPT: u64 = 1 << 9;
const FLAGS_RESUME: u64 = 1 << 16;

/// Whether the lane's interrupts are off, so that it stops after each instruction.
pub fn interrupts_off(registers: &[u64; 20]) -> bool {
    registers[FLAGS] & FLAGS_TRAP != 0
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaneInstruction {
    ReadIrql(Cr8Read),
    WriteIrql(Cr8Write),
    /// `cli`. It masks interrupts on the executing processor only. A driver's interrupts run on
    /// a lane of their own, as on another processor, and never on the stack of the lane that
    /// executes this, so only the driver's own view of the flag changes.
    ClearInterruptFlag,
    /// `sti`.
    SetInterruptFlag,
    /// `wbinvd`. It changes no register and no memory contents: it only makes earlier writes
    /// visible to observers that do not take part in cache coherence. Driver memory is mapped
    /// write-back and its devices snoop.
    WriteBackCaches,
    /// `pushfq` and `popfq` of a lane whose interrupts are off.
    PushFlags,
    PopFlags,
}

/// What carrying an instruction out changes besides the registers it was given.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LaneEffect {
    /// The registers to install.
    pub register_mask: u64,
    /// The IRQL the lane has afterwards, when the instruction sets it.
    pub irql: Option<u8>,
    /// The word to store on the lane's stack: address and value.
    pub store: Option<(u64, u64)>,
}

impl LaneInstruction {
    /// An instruction that faulted because it is privileged.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        match bytes {
            [0xfa, ..] => Some(Self::ClearInterruptFlag),
            [0xfb, ..] => Some(Self::SetInterruptFlag),
            [0x0f, 0x09, ..] => Some(Self::WriteBackCaches),
            _ => decode_cr8_read(bytes)
                .map(Self::ReadIrql)
                .or_else(|| decode_cr8_write(bytes).map(Self::WriteIrql)),
        }
    }

    /// The next instruction of a lane whose interrupts are off, when it would not fault but
    /// would treat the interrupt flag wrongly. Any other instruction runs as it is.
    pub fn decode_stepped(bytes: &[u8]) -> Option<Self> {
        match bytes {
            [0x9c, ..] => Some(Self::PushFlags),
            [0x9d, ..] => Some(Self::PopFlags),
            _ => None,
        }
    }

    /// Carry the instruction out on the stopped lane's saved registers. `load` reads a word of
    /// the lane's stack. `None` leaves the registers as they were.
    pub fn project(
        self,
        registers: &mut [u64; 20],
        irql: u8,
        load: impl FnOnce(u64) -> Option<u64>,
    ) -> Option<LaneEffect> {
        let registers_only = |register_mask| LaneEffect { register_mask, ..Default::default() };
        let after = |len| registers[IP].checked_add(len);
        match self {
            Self::ReadIrql(read) => project_cr8_read(registers, read, irql).map(registers_only),
            Self::WriteIrql(write) => {
                let (irql, register_mask) = project_cr8_write(registers, write)?;
                Some(LaneEffect { register_mask, irql: Some(irql), store: None })
            }
            Self::ClearInterruptFlag => {
                registers[IP] = after(1)?;
                registers[FLAGS] |= FLAGS_TRAP;
                Some(registers_only(1 << IP | 1 << FLAGS))
            }
            Self::SetInterruptFlag => {
                registers[IP] = after(1)?;
                registers[FLAGS] &= !FLAGS_TRAP;
                Some(registers_only(1 << IP | 1 << FLAGS))
            }
            Self::WriteBackCaches => {
                registers[IP] = after(2)?;
                Some(registers_only(1 << IP))
            }
            Self::PushFlags => {
                let next = after(1)?;
                let top = registers[SP].checked_sub(8)?;
                let flags = registers[FLAGS] & !(FLAGS_TRAP | FLAGS_INTERRUPT | FLAGS_RESUME);
                registers[IP] = next;
                registers[SP] = top;
                Some(LaneEffect {
                    register_mask: 1 << IP | 1 << SP,
                    irql: None,
                    store: Some((top, flags | FLAGS_ALWAYS)),
                })
            }
            Self::PopFlags => {
                let next = after(1)?;
                let above = registers[SP].checked_add(8)?;
                let flags = load(registers[SP])?;
                registers[IP] = next;
                registers[SP] = above;
                registers[FLAGS] = if flags & FLAGS_INTERRUPT != 0 {
                    flags & !FLAGS_TRAP
                } else {
                    flags | FLAGS_TRAP
                };
                Some(registers_only(1 << IP | 1 << SP | 1 << FLAGS))
            }
        }
    }
}
