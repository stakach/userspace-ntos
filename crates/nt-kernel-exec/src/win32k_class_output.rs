//! Bounded output for the win32k class and atom name services.
//!
//! The provider returns a character count while writing a `UNICODE_STRING` stand-in and
//! its buffer. Both direct and parked completions use this same validation before copying
//! any bytes to the original caller.

use alloc::vec::Vec;
use nt_types::ProcessIdentity;

use crate::win32k_staged_output::{OutputRange, StageBytes, StagedOutputPlan};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassStringOutputPlan {
    pub owner: ProcessIdentity,
    pub staged_descriptor: u64,
    pub staged_buffer: u64,
    pub staged_maximum: u16,
    pub client_buffer: u64,
    pub client_maximum: u16,
}

impl StagedOutputPlan for ClassStringOutputPlan {
    fn output_ranges(&self, out: &mut Vec<OutputRange>) {
        out.push(OutputRange { va: self.staged_descriptor, len: 16 });
        out.push(OutputRange { va: self.staged_buffer, len: self.staged_maximum as usize });
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ClassStringOutput<'a> {
    /// The name and its terminating UTF-16 NUL.
    pub text: &'a [u8],
    /// The provider's descriptor with its original caller buffer and maximum restored.
    /// NtUserGetAtomName does not write this descriptor back to the caller.
    pub descriptor: [u8; 16],
}

impl<'a> ClassStringOutput<'a> {
    /// Diagnostic digest of the exact bytes approved for caller copyback, including UTF-16 NUL.
    pub fn fnv1a64(&self) -> u64 {
        self.text.iter().fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3)
        })
    }

    pub fn prepare(
        stage: &'a impl StageBytes,
        plan: ClassStringOutputPlan,
        current_owner: ProcessIdentity,
        chars_returned: u64,
    ) -> Option<Self> {
        let copy_len = bounded_text_length(plan, current_owner, chars_returned)?;
        let staged = stage.bytes(plan.staged_descriptor, 16)?;
        let length = u16::from_le_bytes([staged[0], staged[1]]);
        let maximum = u16::from_le_bytes([staged[2], staged[3]]);
        let buffer = u64::from_le_bytes(staged[8..16].try_into().ok()?);
        if length & 1 != 0
            || length > plan.staged_maximum
            || maximum != plan.staged_maximum
            || buffer != plan.staged_buffer
        {
            return None;
        }
        let text = stage.bytes(plan.staged_buffer, copy_len)?;
        if text[copy_len - 2..] != [0, 0] {
            return None;
        }
        let mut descriptor: [u8; 16] = staged.try_into().ok()?;
        descriptor[2..4].copy_from_slice(&plan.client_maximum.to_le_bytes());
        descriptor[8..16].copy_from_slice(&plan.client_buffer.to_le_bytes());
        Some(Self { text, descriptor })
    }
}

/// NtUserGetAtomName writes only the buffer; its UNICODE_STRING is an input descriptor.
pub struct AtomStringOutput<'a> {
    pub text: &'a [u8],
}

impl<'a> AtomStringOutput<'a> {
    pub fn prepare(
        stage: &'a impl StageBytes,
        plan: ClassStringOutputPlan,
        current_owner: ProcessIdentity,
        chars_returned: u64,
    ) -> Option<Self> {
        let copy_len = bounded_text_length(plan, current_owner, chars_returned)?;
        let text = stage.bytes(plan.staged_buffer, copy_len)?;
        (text[copy_len - 2..] == [0, 0]).then_some(Self { text })
    }
}

fn bounded_text_length(
    plan: ClassStringOutputPlan,
    current_owner: ProcessIdentity,
    chars_returned: u64,
) -> Option<usize> {
    if !plan.owner.is_valid() || current_owner != plan.owner {
        return None;
    }
    let copy_len = chars_returned.checked_mul(2)?.checked_add(2)?;
    (copy_len <= u64::from(plan.staged_maximum)
        && copy_len <= u64::from(plan.client_maximum))
        .then_some(copy_len as usize)
}
