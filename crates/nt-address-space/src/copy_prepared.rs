//! The one ordering for reading user memory: every page is brought under its current owner
//! before a single byte is copied from it. A persistent alias may still name a frame the page
//! no longer has after re-backing or a COW promotion; only preparation retires it.

use super::{read_kernel_buffer, CopyPagePlan, STATUS_GUARD_PAGE_VIOLATION};
use crate::{VmResidencyPagePlan, PAGE_SIZE, STATUS_ACCESS_VIOLATION};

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
