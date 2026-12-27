//! The privileged instructions root carries out for a stopped hosted driver lane.

use crate::x86_cr8::{
    decode_cr8_read, decode_cr8_write, project_cr8_read, project_cr8_write, Cr8Read, Cr8Write,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaneInstruction {
    ReadIrql(Cr8Read),
    WriteIrql(Cr8Write),
    /// `cli` and `sti`. They mask interrupts on the executing processor only. A driver's
    /// interrupts run on a lane of their own, as on another processor, and never on the stack of
    /// the lane that executes this, so there is nothing to mask or to unmask.
    InterruptFlag,
    /// `wbinvd`. It changes no register and no memory contents: it only makes earlier writes
    /// visible to observers that do not take part in cache coherence. Driver memory is mapped
    /// write-back and its devices snoop.
    WriteBackCaches,
}

impl LaneInstruction {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        match bytes {
            [0xfa | 0xfb, ..] => Some(Self::InterruptFlag),
            [0x0f, 0x09, ..] => Some(Self::WriteBackCaches),
            _ => decode_cr8_read(bytes)
                .map(Self::ReadIrql)
                .or_else(|| decode_cr8_write(bytes).map(Self::WriteIrql)),
        }
    }

    /// Carry the instruction out on the stopped lane's saved registers. Returns the registers to
    /// install and the IRQL the lane has afterwards when the instruction sets it. `None` leaves
    /// the registers as they were.
    pub fn project(self, registers: &mut [u64; 20], irql: u8) -> Option<(u64, Option<u8>)> {
        match self {
            Self::ReadIrql(read) => {
                project_cr8_read(registers, read, irql).map(|mask| (mask, None))
            }
            Self::WriteIrql(write) => {
                project_cr8_write(registers, write).map(|(irql, mask)| (mask, Some(irql)))
            }
            Self::InterruptFlag => advance(registers, 1),
            Self::WriteBackCaches => advance(registers, 2),
        }
    }
}

fn advance(registers: &mut [u64; 20], len: u64) -> Option<(u64, Option<u8>)> {
    registers[0] = registers[0].checked_add(len)?;
    Some((1, None))
}
