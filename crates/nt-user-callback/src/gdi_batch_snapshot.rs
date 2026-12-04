//! Diagnostic comparison of the root's GDI batch copy with the provider's own TEB read.
//! Bytes remain local to the witness and never authorize a provider effect.

use crate::{walk_gdi_batch, ProviderPageIdentity, TextTraceCaller, GDI_BATCH_BUF_SIZE};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GdiBatchSnapshotComparison {
    Same,
    Different,
    Refused,
}

#[derive(Clone, Copy)]
pub struct GdiBatchSnapshot {
    owner: TextTraceCaller,
    dispatch: u64,
    hdc: u64,
    count: u32,
    offset: u32,
    bytes: [u8; GDI_BATCH_BUF_SIZE as usize],
}

fn valid_batch(count: u32, offset: u32, buffer: &[u8]) -> bool {
    if count == 0 || offset == 0 || offset > GDI_BATCH_BUF_SIZE || buffer.len() < offset as usize {
        return false;
    }
    let mut end = 0;
    let mut valid_records = true;
    let walked = walk_gdi_batch(buffer, offset, count, |record| {
        end = record.offset + record.size;
        if record.command == crate::GDI_BC_TEXT_OUT && record.text.is_none() {
            valid_records = false;
        }
    });
    valid_records && walked == count && end == offset
}

impl GdiBatchSnapshot {
    pub const fn dispatch_id(&self) -> u64 {
        self.dispatch
    }

    pub fn capture(
        owner: TextTraceCaller,
        dispatch: u64,
        hdc: u64,
        count: u32,
        offset: u32,
        buffer: &[u8],
    ) -> Option<Self> {
        if dispatch == 0
            || hdc == 0
            || owner.pi == 0
            || owner.pid == 0
            || owner.process_generation == 0
            || owner.tid == 0
            || owner.thread_generation == 0
            || owner.badge == 0
            || owner.tcb == 0
            || !valid_batch(count, offset, buffer)
        {
            return None;
        }
        let mut bytes = [0; GDI_BATCH_BUF_SIZE as usize];
        bytes[..offset as usize].copy_from_slice(&buffer[..offset as usize]);
        Some(Self {
            owner,
            dispatch,
            hdc,
            count,
            offset,
            bytes,
        })
    }

    /// A different physical dispatch or process lifetime is not a comparable image.
    /// The provider page identity has no thread generation, so the unique dispatch
    /// and authenticated caller fields must also match before byte comparison.
    pub fn compare_provider(
        &self,
        page: ProviderPageIdentity,
        hdc: u64,
        count: u32,
        offset: u32,
        buffer: &[u8],
    ) -> GdiBatchSnapshotComparison {
        if page.dispatch_id != self.dispatch
            || page.client_pi != self.owner.pi
            || u32::try_from(page.process_id).ok() != Some(self.owner.pid)
            || page.process_generation != self.owner.process_generation
            || page.thread_id != self.owner.tid
            || page.client_badge != self.owner.badge
            || page.provider_domain == 0
            || page.provider_generation == 0
            || !valid_batch(count, offset, buffer)
        {
            return GdiBatchSnapshotComparison::Refused;
        }
        if hdc == self.hdc
            && count == self.count
            && offset == self.offset
            && buffer[..offset as usize] == self.bytes[..self.offset as usize]
        {
            GdiBatchSnapshotComparison::Same
        } else {
            GdiBatchSnapshotComparison::Different
        }
    }
}
