//! The one ordering for reading user memory: every page is brought under its current owner
//! before a single byte is copied from it. A persistent alias may still name a frame the page
//! no longer has after re-backing or a COW promotion; only preparation retires it.

use super::{read_kernel_buffer, CopyPagePlan, STATUS_GUARD_PAGE_VIOLATION};
use crate::{VmResidencyPagePlan, PAGE_SIZE, STATUS_ACCESS_VIOLATION};
use alloc::{vec, vec::Vec};

/// Whether a read may change NT-visible state to admit a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrepareMode {
    /// A syscall's input capture before its first effect: it may consume a guard page (and
    /// raise its exception) and may name a routed page for the syscall tail to page in.
    Capture,
    /// A read after dispatch: it never consumes a guard page and never names a page-in.
    Inspect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyPageStep {
    MakeResident(VmResidencyPagePlan),
    ConsumeGuard(VmResidencyPagePlan),
    Refuse(u32),
}

impl PrepareMode {
    pub const fn step(self, plan: CopyPagePlan) -> CopyPageStep {
        match (self, plan) {
            (_, CopyPagePlan::Resident(plan)) => CopyPageStep::MakeResident(plan),
            (Self::Capture, CopyPagePlan::ConsumeGuard(plan)) => CopyPageStep::ConsumeGuard(plan),
            (Self::Inspect, CopyPagePlan::ConsumeGuard(_)) => {
                CopyPageStep::Refuse(STATUS_GUARD_PAGE_VIOLATION)
            }
        }
    }

    /// A routed page needs a provider READ that cannot complete inside this dispatch.
    pub const fn defers_routed_page_in(self) -> bool {
        matches!(self, Self::Capture)
    }
}

/// A process address space as seen by the copy path.
pub trait PreparedPageSource {
    /// Make the page containing `address` current: resident under its exact owner, with any
    /// alias to a superseded frame retired.
    fn prepare(&mut self, address: u64) -> Result<(), u32>;
    /// Copy page-contained bytes from the frame preparation established.
    fn copy(&mut self, address: u64, output: &mut [u8]) -> Result<(), u32>;
}

/// Read one page-contained chunk: prepare its page, then copy.
pub fn read_prepared_page(
    source: &mut impl PreparedPageSource,
    address: u64,
    output: &mut [u8],
) -> Result<(), u32> {
    if output.is_empty() {
        return Ok(());
    }
    if output.len() as u64 > PAGE_SIZE - address % PAGE_SIZE {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    source.prepare(address)?;
    source.copy(address, output)
}

/// Capture user bytes with every page prepared before it is copied. On any error the partial
/// output must be discarded, exactly as for `read_kernel_buffer`.
pub fn read_prepared(
    address: u64,
    output: &mut [u8],
    user_limit: u64,
    source: &mut impl PreparedPageSource,
) -> Result<(), u32> {
    read_kernel_buffer(address, output, user_limit, |address, bytes| {
        read_prepared_page(source, address, bytes)
    })
}

/// A caller's UNICODE_STRING header (x64: Length, MaximumLength, pad, Buffer), captured once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnicodeString16 {
    pub length: u16,
    pub maximum: u16,
    pub buffer: u64,
}

impl UnicodeString16 {
    pub fn from_header(header: [u8; 16]) -> Self {
        Self {
            length: u16::from_le_bytes([header[0], header[1]]),
            maximum: u16::from_le_bytes([header[2], header[3]]),
            buffer: u64::from_le_bytes(header[8..16].try_into().unwrap()),
        }
    }

    /// An even Length within MaximumLength and within `max_bytes`.
    pub const fn well_formed(&self, max_bytes: usize) -> bool {
        self.length & 1 == 0 && self.length <= self.maximum && self.length as usize <= max_bytes
    }
}

/// Capture a UNICODE_STRING: its header once, then `admit` judges that header, then its
/// buffer. Every page of both is prepared before it is copied, so a buffer page re-backed
/// after the header was read yields the frame the process now sees.
pub fn capture_unicode_string16(
    address: u64,
    user_limit: u64,
    source: &mut impl PreparedPageSource,
    admit: impl FnOnce(UnicodeString16) -> Result<(), u32>,
) -> Result<Vec<u16>, u32> {
    let mut header = [0u8; 16];
    read_prepared(address, &mut header, user_limit, source)?;
    let string = UnicodeString16::from_header(header);
    admit(string)?;
    let mut bytes = vec![0u8; string.length as usize];
    read_prepared(string.buffer, &mut bytes, user_limit, source)?;
    Ok(bytes.as_chunks::<2>().0.iter().map(|unit| u16::from_le_bytes(*unit)).collect())
}
