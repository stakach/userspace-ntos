//! The one bounded record a root fault prints.
//!
//! A root fault ends the executive; the record is the evidence. It names the fault from the
//! kernel's fault message, the root's registers at the fault, where the faulting address and
//! the stack pointer lie relative to the boot stack, and the return addresses of the
//! frame-pointer chain, innermost first. The addresses symbolize offline against the exact
//! image. The record is one line that fits [`MAX_RECORD_BYTES`].

use core::fmt;

use crate::frame_walk::{FrameWalk, WalkStop};
use crate::root_stack::RootStack;

/// Return addresses a record carries.
pub const MAX_FRAMES: usize = 64;
/// Bytes of the longest record, with [`MAX_FRAMES`] return addresses.
pub const MAX_RECORD_BYTES: usize = 2048;

/// The kernel fault message, by its label (`rust-micro/src/fault.rs`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootFault {
    /// Label 6: `[ip, address, instruction-fetch, error code]`.
    Vm {
        ip: u64,
        address: u64,
        instruction: bool,
        error: u64,
    },
    /// Label 3: `[ip, sp, flags, vector, error code]`.
    Exception {
        ip: u64,
        sp: u64,
        flags: u64,
        vector: u64,
        code: u64,
    },
    /// Any other label, with its first message words.
    Other { label: u64, words: [u64; 4] },
}

const LABEL_USER_EXCEPTION: u64 = 3;
const LABEL_VM_FAULT: u64 = 6;

impl RootFault {
    /// Decode a fault message from its info word and first five message registers.
    pub const fn decode(info: u64, mr: [u64; 5]) -> Self {
        match info >> 12 {
            LABEL_VM_FAULT => Self::Vm {
                ip: mr[0],
                address: mr[1],
                instruction: mr[2] != 0,
                error: mr[3],
            },
            LABEL_USER_EXCEPTION => Self::Exception {
                ip: mr[0],
                sp: mr[1],
                flags: mr[2],
                vector: mr[3],
                code: mr[4],
            },
            label => Self::Other {
                label,
                words: [mr[0], mr[1], mr[2], mr[3]],
            },
        }
    }
}

/// The root's saved registers at the fault, read from its TCB.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootRegisters {
    pub rip: u64,
    pub rsp: u64,
    pub rbp: u64,
}

/// One root fault, ready to print.
pub struct RootFaultRecord<'a> {
    pub fault: RootFault,
    /// `None` when the root's registers could not be read; then nothing was walked.
    pub registers: Option<RootRegisters>,
    pub stack: RootStack,
    pub walk: FrameWalk,
    /// The walk's return addresses; only the first `walk.len` are printed.
    pub returns: &'a [usize],
}

fn stop_name(stop: WalkStop) -> &'static str {
    match stop {
        WalkStop::LeftStack => "left-stack",
        WalkStop::ReturnOutsideText => "return-outside-text",
        WalkStop::NotAscending => "chain-end",
        WalkStop::Full => "full",
    }
}

impl fmt::Display for RootFaultRecord<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("[root-fault]")?;
        match self.fault {
            RootFault::Vm {
                ip,
                address,
                instruction,
                error,
            } => write!(
                out,
                " kind=vm ip={ip:#x} cr2={address:#x} err={error:#x} fetch={} cr2-site={}",
                u8::from(instruction),
                self.stack.classify(address).name(),
            )?,
            RootFault::Exception {
                ip,
                sp,
                flags,
                vector,
                code,
            } => write!(
                out,
                " kind=exception vector={vector} code={code:#x} ip={ip:#x} sp={sp:#x} \
                 flags={flags:#x}",
            )?,
            RootFault::Other {
                label,
                words: [a, b, c, d],
            } => write!(out, " kind=label-{label} words={a:#x},{b:#x},{c:#x},{d:#x}",)?,
        }
        let stack = self.stack.stack();
        write!(
            out,
            " stack={:#x}-{:#x} guard={:#x}",
            stack.start,
            stack.end,
            self.stack.guard().start
        )?;
        let Some(registers) = self.registers else {
            return out.write_str(" registers=unread frames=0\n");
        };
        write!(
            out,
            " rip={:#x} rsp={:#x} rsp-site={} rbp={:#x} frames={} stop={} ret=",
            registers.rip,
            registers.rsp,
            self.stack.classify(registers.rsp).name(),
            registers.rbp,
            self.walk.len,
            stop_name(self.walk.stop),
        )?;
        let count = self.walk.len.min(self.returns.len()).min(MAX_FRAMES);
        for (index, ret) in self.returns[..count].iter().enumerate() {
            if index != 0 {
                out.write_str(",")?;
            }
            write!(out, "{ret:#x}")?;
        }
        out.write_str("\n")
    }
}
