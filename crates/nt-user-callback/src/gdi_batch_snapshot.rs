//! Diagnostic comparison of the root's GDI batch copy with the provider's own TEB read.
//! Bytes remain local to the witness and never authorize a provider effect.

use crate::{walk_gdi_batch, ProviderPageIdentity, TextTraceCaller, GDI_BATCH_BUF_SIZE,
    GDI_BC_TEXT_OUT};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GdiBatchSnapshotComparison {
    Same,
    Different,
    Refused,
}

/// Read-only diagnosis of the original batched text bytes after LiberNT's flush.
/// No result authorizes replay, provider completion, or a guest effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GdiBatchPostFlushComparison {
    Normalized,
    NorectUncleared,
    PdyLost,
    PayloadChanged,
    Refused,
}

#[derive(Clone, Copy)]
pub struct GdiBatchSnapshot {
    owner: TextTraceCaller,
    dispatch: u64,
    client_teb: Option<u64>,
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

    /// The validated preflush span. The live TEB Offset is zero after flush.
    pub const fn original_offset(&self) -> u32 {
        self.offset
    }

    /// Bind the source client's TEB identity to the existing bounded snapshot.
    /// The ordinary capture path remains available for preflush-only evidence.
    pub fn capture_with_teb(
        owner: TextTraceCaller,
        dispatch: u64,
        client_teb: u64,
        hdc: u64,
        count: u32,
        offset: u32,
        buffer: &[u8],
    ) -> Option<Self> {
        if client_teb == 0 {
            return None;
        }
        let mut snapshot = Self::capture(owner, dispatch, hdc, count, offset, buffer)?;
        snapshot.client_teb = Some(client_teb);
        Some(snapshot)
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
            client_teb: None,
            hdc,
            count,
            offset,
            bytes,
        })
    }

    fn same_provider_owner(&self, page: ProviderPageIdentity) -> bool {
        page.dispatch_id == self.dispatch
            && page.client_pi == self.owner.pi
            && u32::try_from(page.process_id).ok() == Some(self.owner.pid)
            && page.process_generation == self.owner.process_generation
            && page.thread_id == self.owner.tid
            && page.client_badge == self.owner.badge
            && page.provider_domain != 0
            && page.provider_generation != 0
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
        if !self.same_provider_owner(page) || !valid_batch(count, offset, buffer) {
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

    /// Compare the still-resident original records after the callout clears TEB
    /// metadata. Pinned LiberNT changes only GDIBS_NORECT at text Options+0x20;
    /// it reads GdiBCSelObj without changing its record. Use captured record
    /// bounds, never the now-zero live Offset, and inspect no bytes beyond them.
    pub fn compare_post_flush(
        &self,
        page: ProviderPageIdentity,
        client_teb: u64,
        hdc: u64,
        count: u32,
        offset: u32,
        buffer: &[u8],
    ) -> GdiBatchPostFlushComparison {
        if !self.same_provider_owner(page)
            || self.client_teb != Some(client_teb)
            || hdc != 0
            || count != 0
            || offset != 0
            || buffer.len() < self.offset as usize
        {
            return GdiBatchPostFlushComparison::Refused;
        }
        const GDIBS_NORECT: u32 = 0x8000_0000;
        const ETO_PDY: u32 = 0x2000;
        const OPTIONS_OFFSET: usize = 0x20;
        let mut text_seen = false;
        let mut norect_uncleared = false;
        let mut payload_changed = false;
        let mut pdy_lost = false;
        walk_gdi_batch(&self.bytes, self.offset, self.count, |record| {
            let start = record.offset as usize;
            let end = start + record.size as usize;
            let original = &self.bytes[start..end];
            let observed = &buffer[start..end];
            if record.command != GDI_BC_TEXT_OUT {
                payload_changed |= original != observed;
                return;
            }
            text_seen = true;
            payload_changed |= original[..OPTIONS_OFFSET] != observed[..OPTIONS_OFFSET]
                || original[OPTIONS_OFFSET + 4..] != observed[OPTIONS_OFFSET + 4..];
            let original_options = u32::from_le_bytes(
                original[OPTIONS_OFFSET..OPTIONS_OFFSET + 4].try_into().unwrap());
            let observed_options = u32::from_le_bytes(
                observed[OPTIONS_OFFSET..OPTIONS_OFFSET + 4].try_into().unwrap());
            let normalized = original_options & !GDIBS_NORECT;
            if observed_options == normalized {
                return;
            }
            if observed_options == original_options && original_options & GDIBS_NORECT != 0 {
                norect_uncleared = true;
            } else if original_options & ETO_PDY != 0 && observed_options == normalized & !ETO_PDY {
                pdy_lost = true;
            } else {
                payload_changed = true;
            }
        });
        if !text_seen {
            GdiBatchPostFlushComparison::Refused
        } else if payload_changed {
            GdiBatchPostFlushComparison::PayloadChanged
        } else if pdy_lost {
            GdiBatchPostFlushComparison::PdyLost
        } else if norect_uncleared {
            GdiBatchPostFlushComparison::NorectUncleared
        } else {
            GdiBatchPostFlushComparison::Normalized
        }
    }
}
