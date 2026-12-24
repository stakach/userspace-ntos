//! Pages whose contents move between a frame and a paging file.
//!
//! A page is written while the store still holds its frame. The driver gets a copy of the bytes, so
//! the page can be taken back or released at any time and the write then settles only its slot. Once
//! the write has succeeded the frame may be reused, and the page is read into another one when it is
//! next needed. That frame belongs to the read until it settles, even if the page is released.
//!
//! A service that has already taken effect cannot wait for a read before it writes to such a
//! page. Its bytes are kept here and applied to the frame before the read is finished.

use alloc::vec::Vec;

use super::{
    allocate_pagefile_id, PagefilePage, PagefileRecord, PagefileState, PagefileStore, WorkingSetOwnerId,
    NEXT_PAGEFILE_ID, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, WORKING_SET_PAGE_SIZE,
};
use crate::paging_file::{PagingFileGrowth, PagingFileSizes, PagingFiles, PagingSlot};

/// The page is being read; try again when that settles (`STATUS_RETRY`).
pub const STATUS_PAGE_BUSY: u32 = 0xC000_022D;

/// Where a stored page's contents are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageResidency {
    /// In a frame that can be mapped again.
    InMemory,
    /// Being read into a frame.
    Reading,
    /// Only in a paging file.
    InFile,
    /// Being released.
    Retiring,
}

/// Exclusive ownership of one page's paging-file transfer. An uncertain transfer is never
/// finished, so its frame and slot are never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageTransfer {
    store_id: u64,
    record_id: u64,
    page: PagefilePage,
    file: u64,
    slot: PagingSlot,
}

impl PageTransfer {
    pub const fn page(self) -> PagefilePage {
        self.page
    }

    pub const fn frame(self) -> u64 {
        self.page.backing
    }

    pub const fn file(self) -> u64 {
        self.file
    }

    pub const fn offset(self) -> u64 {
        self.slot.offset()
    }
}

/// Bytes written to a page while no frame held it.
pub(super) struct PagedWrite {
    record_id: u64,
    offset: usize,
    bytes: Vec<u8>,
    applied: bool,
}

impl PagefileStore {
    pub fn files(&self) -> &PagingFiles<u64> {
        &self.files
    }

    pub fn add_file(&mut self, file: u64, sizes: PagingFileSizes) -> Result<(), u32> {
        self.files.add(file, sizes)
    }

    pub fn commit_growth(&mut self, growth: PagingFileGrowth<u64>) -> Result<(), u32> {
        self.files.commit_growth(growth)
    }

    pub fn residency(&self, owner: WorkingSetOwnerId, page: u64) -> Option<PageResidency> {
        let record = &self.records[self.index_for(owner, page)?];
        Some(match record.state {
            PagefileState::Available | PagefileState::Writing(_) | PagefileState::Standby(_) => {
                PageResidency::InMemory
            }
            PagefileState::Reading(_) => PageResidency::Reading,
            PagefileState::Paged(_) => PageResidency::InFile,
            PagefileState::Retiring { .. } => PageResidency::Retiring,
        })
    }

    /// Pages whose only copy is their frame.
    pub fn modified_pages(&self) -> usize {
        self.records.iter().filter(|record| record.state == PagefileState::Available).count()
    }

    /// Whether a written page still holds its frame.
    pub fn has_standby(&self) -> bool {
        self.records.iter().any(|record| matches!(record.state, PagefileState::Standby(_)))
    }

    /// Start writing a copy of the oldest unwritten page. `None` when there is no such page or no slot.
    pub fn begin_write(&mut self) -> Result<Option<PageTransfer>, u32> {
        let Some(index) = self.oldest(|state| state == PagefileState::Available) else {
            return Ok(None);
        };
        let Some(slot) = self.files.allocate() else {
            return Ok(None);
        };
        self.begin_transfer(index, slot, PagefileState::Writing(slot)).map(Some)
    }

    /// Settle a write that is known to have succeeded or failed.
    pub fn finish_write(&mut self, transfer: PageTransfer, written: bool) -> Result<(), u32> {
        let state = PagefileState::Writing(transfer.slot);
        if self.finish_released(transfer, state)? {
            return Ok(());
        }
        let index = self.transfer_index(transfer, state)?;
        self.records[index].state = if written {
            PagefileState::Standby(transfer.slot)
        } else {
            self.files.release(transfer.slot)?;
            PagefileState::Available
        };
        Ok(())
    }

    /// Whether the page being read has been released, so that only the transfer owns its frame.
    pub fn is_released(&self, transfer: PageTransfer) -> bool {
        self.released.iter().any(|record| self.owns(record, transfer))
    }

    /// Release a page being read.
    pub(super) fn release_reading(&mut self, index: usize) -> Result<(), u32> {
        self.leave_to_transfer(index)?;
        let record = self.records.swap_remove(index);
        self.discard_paged_writes(record.id);
        Ok(())
    }

    /// Keep what the transfer of this record still owns after the record has gone.
    fn leave_to_transfer(&mut self, index: usize) -> Result<(), u32> {
        self.released.try_reserve(1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        self.released.push(self.records[index]);
        Ok(())
    }

    /// Free the slot of a transfer whose page has gone. Returns whether it has.
    fn finish_released(
        &mut self,
        transfer: PageTransfer,
        state: PagefileState,
    ) -> Result<bool, u32> {
        let mut released = self.released.iter();
        let Some(index) =
            released.position(|record| record.state == state && self.owns(record, transfer))
        else {
            return Ok(false);
        };
        self.files.release(transfer.slot)?;
        self.released.swap_remove(index);
        Ok(true)
    }

    /// Give up the frame of the oldest written page. `publish` must take the frame or have no
    /// effect, and must not reenter the store.
    pub fn reuse_standby_with(
        &mut self,
        publish: impl FnOnce(u64) -> Result<(), u32>,
    ) -> Result<bool, u32> {
        let standby = |state| matches!(state, PagefileState::Standby(_));
        let Some(index) = self.oldest(standby) else {
            return Ok(false);
        };
        let record = &mut self.records[index];
        let PagefileState::Standby(slot) = record.state else {
            unreachable!("selected by state");
        };
        publish(record.page.backing)?;
        record.page.backing = 0;
        record.state = PagefileState::Paged(slot);
        Ok(true)
    }

    /// Start reading a page into `frame`, which the store owns until the read is finished.
    pub fn begin_read(
        &mut self,
        owner: WorkingSetOwnerId,
        lifetime: crate::MemoryLifetime,
        page: u64,
        frame: u64,
    ) -> Result<PageTransfer, u32> {
        let index = self.index_for(owner, page).ok_or(STATUS_INVALID_PARAMETER)?;
        let record = self.records[index];
        let PagefileState::Paged(slot) = record.state else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        if frame == 0 || !lifetime.is_valid() || record.page.lifetime != lifetime {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // Records are used oldest first. A page someone is waiting for becomes the newest, or its
        // frame would be the first to go again.
        let id = allocate_pagefile_id(&NEXT_PAGEFILE_ID)?;
        for write in self.writes.iter_mut().filter(|write| write.record_id == record.id) {
            write.record_id = id;
        }
        self.records[index].id = id;
        self.records[index].page.backing = frame;
        self.begin_transfer(index, slot, PagefileState::Reading(slot))
    }

    /// Keep bytes for a page that is in a paging file or being read from one.
    pub fn write_paged(
        &mut self,
        owner: WorkingSetOwnerId,
        lifetime: crate::MemoryLifetime,
        address: u64,
        bytes: &[u8],
    ) -> Result<(), u32> {
        let offset = (address % WORKING_SET_PAGE_SIZE) as usize;
        let index = self
            .index_for(owner, address - offset as u64)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let record = self.records[index];
        if !matches!(record.state, PagefileState::Paged(_) | PagefileState::Reading(_))
            || record.page.lifetime != lifetime
            || bytes.len() > WORKING_SET_PAGE_SIZE as usize - offset
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut kept = Vec::new();
        kept.try_reserve_exact(bytes.len()).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        kept.extend_from_slice(bytes);
        self.writes.try_reserve(1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        self.writes.push(PagedWrite {
            record_id: record.id,
            offset,
            bytes: kept,
            applied: false,
        });
        Ok(())
    }

    /// Apply the kept bytes, oldest first, to the page just read into the transfer's frame.
    pub fn apply_paged_writes(
        &mut self,
        transfer: PageTransfer,
        page: &mut [u8],
    ) -> Result<(), u32> {
        self.transfer_index(transfer, PagefileState::Reading(transfer.slot))?;
        if page.len() != WORKING_SET_PAGE_SIZE as usize {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let writes = self.writes.iter_mut();
        for write in writes.filter(|write| write.record_id == transfer.record_id) {
            page[write.offset..write.offset + write.bytes.len()].copy_from_slice(&write.bytes);
            write.applied = true;
        }
        Ok(())
    }

    pub(super) fn discard_paged_writes(&mut self, record_id: u64) {
        self.writes.retain(|write| write.record_id != record_id);
    }

    /// Settle a read that is known to have succeeded or failed. A failure returns the frame, and so
    /// does a page that was released meanwhile.
    /// Success needs every kept byte to have been applied.
    pub fn finish_read(&mut self, transfer: PageTransfer, read: bool) -> Result<Option<u64>, u32> {
        let state = PagefileState::Reading(transfer.slot);
        if self.finish_released(transfer, state)? {
            return Ok(Some(transfer.frame()));
        }
        let index = self.transfer_index(transfer, state)?;
        let mut writes = self.writes.iter_mut().filter(|write| write.record_id == transfer.record_id);
        if !read {
            // The next read uses another frame.
            writes.for_each(|write| write.applied = false);
            let record = &mut self.records[index];
            record.state = PagefileState::Paged(transfer.slot);
            record.page.backing = 0;
            return Ok(Some(transfer.frame()));
        }
        let first = writes.next().map(|write| write.applied);
        if first == Some(false) || writes.any(|write| !write.applied) {
            return Err(STATUS_PAGE_BUSY);
        }
        self.records[index].state = if first.is_some() {
            // The frame is newer than the file.
            self.files.release(transfer.slot)?;
            PagefileState::Available
        } else {
            PagefileState::Standby(transfer.slot)
        };
        self.discard_paged_writes(transfer.record_id);
        Ok(None)
    }

    /// Let go of the file copy of a page that is leaving the store or about to retire its frame.
    pub(super) fn release_file_copy(&mut self, index: usize) -> Result<(), u32> {
        match self.records[index].state {
            PagefileState::Available | PagefileState::Retiring { .. } => Ok(()),
            PagefileState::Writing(_) => self.leave_to_transfer(index),
            PagefileState::Reading(_) => Err(STATUS_PAGE_BUSY),
            PagefileState::Standby(slot) | PagefileState::Paged(slot) => self.files.release(slot),
        }
    }

    fn oldest(&self, wanted: impl Fn(PagefileState) -> bool) -> Option<usize> {
        let records = self.records.iter().enumerate();
        records
            .filter(|(_, record)| wanted(record.state))
            .min_by_key(|(_, record)| record.id)
            .map(|(index, _)| index)
    }

    fn begin_transfer(
        &mut self,
        index: usize,
        slot: PagingSlot,
        state: PagefileState,
    ) -> Result<PageTransfer, u32> {
        let file = self.files.file(slot).ok_or(STATUS_INVALID_PARAMETER)?;
        let PagefileRecord { id: record_id, page, .. } = self.records[index];
        self.records[index].state = state;
        Ok(PageTransfer { store_id: self.identity, record_id, page, file, slot })
    }

    fn transfer_index(&self, transfer: PageTransfer, state: PagefileState) -> Result<usize, u32> {
        self.records
            .iter()
            .position(|record| record.state == state && self.owns(record, transfer))
            .ok_or(STATUS_INVALID_PARAMETER)
    }

    fn owns(&self, record: &PagefileRecord, transfer: PageTransfer) -> bool {
        self.identity != 0
            && transfer.store_id == self.identity
            && record.id == transfer.record_id
            && record.page.backing == transfer.frame()
    }
}

#[cfg(test)]
#[path = "paged_out_tests.rs"]
mod tests;
