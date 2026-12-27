//! Pages of a caller that drivers have locked with `MmProbeAndLockPages`.
//!
//! A lock belongs to the physical frame, not to the caller's page. The caller may free the memory
//! or exit while a driver still uses the frame. Whoever then gives the frame up offers its
//! capability here first ([`FrameLockLedger::adopt`]); the last unlock hands it back.
//!
//! The ledger also places each locked range at a system address of the driver. It performs no
//! native effect: every page is recorded before it is mapped, and removed after it is unmapped.

use alloc::vec::Vec;
use core::ops::Range;

use crate::MdlKey;

const PAGE_SIZE: u64 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageLockError {
    /// The MDL already has a lock.
    AlreadyLocked,
    /// The MDL has no lock, or the lock is not in the state that the step needs.
    NotLocked,
    InvalidRange,
    /// No memory, or no room in the driver's band.
    InsufficientResources,
    /// The frame has another owner already.
    AlreadyAdopted,
}

/// One page of a locked MDL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockedPage {
    pub physical: u64,
    /// The capability slot that maps the frame for the driver.
    pub alias: u64,
}

/// Where a driver sees a locked page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockedMapping {
    pub mdl: MdlKey,
    pub address: u64,
    pub alias: u64,
    pub writable: bool,
}

/// The bytes of a driver's buffer that lie in one locked page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockedPart {
    pub alias: u64,
    /// Where the bytes are in the page.
    pub within: Range<usize>,
    /// Where they are in the buffer.
    pub offset: usize,
}

#[derive(Debug)]
struct Frame {
    physical: u64,
    locks: u32,
    /// The frame's own capability, once its former owner gave it up.
    adopted: Option<u64>,
}

#[derive(Debug)]
struct Lock {
    mdl: MdlKey,
    base: u64,
    page_count: u64,
    writable: bool,
    pages: Vec<LockedPage>,
}

impl Lock {
    fn end(&self) -> u64 {
        self.base + self.page_count * PAGE_SIZE
    }

    fn mapping(&self, index: usize) -> LockedMapping {
        LockedMapping {
            mdl: self.mdl,
            address: self.base + index as u64 * PAGE_SIZE,
            alias: self.pages[index].alias,
            writable: self.writable,
        }
    }
}

#[derive(Debug, Default)]
pub struct FrameLockLedger {
    frames: Vec<Frame>,
    locks: Vec<Lock>,
}

impl FrameLockLedger {
    pub const fn new() -> Self {
        Self {
            frames: Vec::new(),
            locks: Vec::new(),
        }
    }

    fn lock(&self, mdl: MdlKey) -> Option<&Lock> {
        self.locks.iter().find(|lock| lock.mdl == mdl)
    }

    fn lock_mut(&mut self, mdl: MdlKey) -> Result<&mut Lock, PageLockError> {
        self.locks
            .iter_mut()
            .find(|lock| lock.mdl == mdl)
            .ok_or(PageLockError::NotLocked)
    }

    /// The lowest free range in `band` for this driver. A free page separates two ranges, so an
    /// access past the end of a buffer faults instead of reaching another caller's memory.
    fn place(&self, mdl: MdlKey, band: Range<u64>, page_count: u64) -> Option<u64> {
        let bytes = page_count.checked_mul(PAGE_SIZE)?;
        let mut base = band.start;
        loop {
            let end = base.checked_add(bytes).filter(|end| *end <= band.end)?;
            let blocking = self.locks.iter().find(|lock| {
                lock.mdl.domain_id == mdl.domain_id
                    && lock.mdl.domain_cookie == mdl.domain_cookie
                    && base < lock.end() + PAGE_SIZE
                    && lock.base < end + PAGE_SIZE
            });
            match blocking {
                None => return Some(base),
                Some(lock) => base = lock.end() + PAGE_SIZE,
            }
        }
    }

    /// Start a lock of `page_count` pages and choose where in `band` the driver sees them. After
    /// this, no step of the same lock allocates memory.
    pub fn begin(
        &mut self,
        mdl: MdlKey,
        band: Range<u64>,
        page_count: u64,
        writable: bool,
    ) -> Result<u64, PageLockError> {
        if page_count == 0 {
            return Err(PageLockError::InvalidRange);
        }
        if self.lock(mdl).is_some() {
            return Err(PageLockError::AlreadyLocked);
        }
        let base = self
            .place(mdl, band, page_count)
            .ok_or(PageLockError::InsufficientResources)?;
        let mut pages = Vec::new();
        let count =
            usize::try_from(page_count).map_err(|_| PageLockError::InsufficientResources)?;
        // Frames of a lock that is still being built are in `frames` or still to come.
        let unheld: u64 = self
            .locks
            .iter()
            .map(|l| l.page_count - l.pages.len() as u64)
            .sum();
        let frames = usize::try_from(unheld)
            .ok()
            .and_then(|unheld| unheld.checked_add(count))
            .ok_or(PageLockError::InsufficientResources)?;
        pages
            .try_reserve_exact(count)
            .and_then(|()| self.frames.try_reserve(frames))
            .and_then(|()| self.locks.try_reserve(1))
            .map_err(|_| PageLockError::InsufficientResources)?;
        self.locks.push(Lock {
            mdl,
            base,
            page_count,
            writable,
            pages,
        });
        Ok(base)
    }

    /// Record the next page of a lock before it is mapped, and return its address.
    pub fn hold(&mut self, mdl: MdlKey, page: LockedPage) -> Result<u64, PageLockError> {
        let lock = self.lock_mut(mdl)?;
        let index = lock.pages.len() as u64;
        if index == lock.page_count {
            return Err(PageLockError::NotLocked);
        }
        lock.pages.push(page);
        let address = lock.base + index * PAGE_SIZE;
        match self
            .frames
            .iter_mut()
            .find(|frame| frame.physical == page.physical)
        {
            Some(frame) => frame.locks += 1,
            None => self.frames.push(Frame {
                physical: page.physical,
                locks: 1,
                adopted: None,
            }),
        }
        Ok(address)
    }

    /// The system address of a locked MDL's first page.
    pub fn base(&self, mdl: MdlKey) -> Option<u64> {
        self.lock(mdl).map(|lock| lock.base)
    }

    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    pub fn is_locked(&self, physical: u64) -> bool {
        self.frames.iter().any(|frame| frame.physical == physical)
    }

    /// The frame's owner gives it up. `true` when a driver still uses it: the ledger keeps the
    /// capability, and the caller must not recycle it.
    pub fn adopt(&mut self, physical: u64, capability: u64) -> Result<bool, PageLockError> {
        let Some(frame) = self
            .frames
            .iter_mut()
            .find(|frame| frame.physical == physical)
        else {
            return Ok(false);
        };
        if frame.adopted.is_some() {
            return Err(PageLockError::AlreadyAdopted);
        }
        frame.adopted = Some(capability);
        Ok(true)
    }

    /// The capability of a locked frame that its owner gave up.
    pub fn adopted(&self, physical: u64) -> Option<u64> {
        self.frames
            .iter()
            .find(|frame| frame.physical == physical)?
            .adopted
    }

    /// Every place where a driver sees the frame. A revoke by the former owner removed them all.
    pub fn mappings(&self, physical: u64) -> impl Iterator<Item = LockedMapping> + '_ {
        self.locks.iter().flat_map(move |lock| {
            (0..lock.pages.len())
                .filter(move |&index| lock.pages[index].physical == physical)
                .map(move |index| lock.mapping(index))
        })
    }

    /// The locked page at a driver's address, and its frame.
    pub fn mapping_at(
        &self,
        domain_id: u64,
        domain_cookie: u64,
        address: u64,
    ) -> Option<(LockedMapping, u64)> {
        self.locks.iter().find_map(|lock| {
            if lock.mdl.domain_id != domain_id || lock.mdl.domain_cookie != domain_cookie {
                return None;
            }
            let index = (address.checked_sub(lock.base)? / PAGE_SIZE) as usize;
            let physical = lock.pages.get(index)?.physical;
            Some((lock.mapping(index), physical))
        })
    }

    /// The pages behind `length` bytes at a driver's address. `None` unless one lock holds all of
    /// them, and allows the access.
    pub fn parts(
        &self,
        domain_id: u64,
        domain_cookie: u64,
        address: u64,
        length: usize,
        write: bool,
    ) -> Option<impl Iterator<Item = LockedPart> + '_> {
        let end = address.checked_add(length as u64)?;
        let lock = self.locks.iter().find(|lock| {
            lock.mdl.domain_id == domain_id
                && lock.mdl.domain_cookie == domain_cookie
                && length != 0
                && address >= lock.base
                && end <= lock.base + lock.pages.len() as u64 * PAGE_SIZE
                && (lock.writable || !write)
        })?;
        let first = address - lock.base;
        let last = end - 1 - lock.base;
        Some((first / PAGE_SIZE..=last / PAGE_SIZE).map(move |page| {
            let start = page * PAGE_SIZE;
            let within = first.max(start) - start..last.min(start + PAGE_SIZE - 1) + 1 - start;
            LockedPart {
                alias: lock.pages[page as usize].alias,
                offset: (start + within.start - first) as usize,
                within: within.start as usize..within.end as usize,
            }
        }))
    }

    /// The page to unmap next when a lock is undone.
    pub fn last_page(&self, mdl: MdlKey) -> Option<LockedPage> {
        self.lock(mdl)?.pages.last().copied()
    }

    /// The last page is unmapped. Returns the frame's capability if its owner gave it up and this
    /// was the last lock: the caller now recycles it.
    pub fn drop_last(&mut self, mdl: MdlKey) -> Result<Option<u64>, PageLockError> {
        let page = self
            .lock_mut(mdl)?
            .pages
            .pop()
            .ok_or(PageLockError::NotLocked)?;
        let index = self
            .frames
            .iter()
            .position(|frame| frame.physical == page.physical)
            .ok_or(PageLockError::NotLocked)?;
        self.frames[index].locks -= 1;
        if self.frames[index].locks != 0 {
            return Ok(None);
        }
        Ok(self.frames.swap_remove(index).adopted)
    }

    /// Remove a lock that holds no page any more.
    pub fn end(&mut self, mdl: MdlKey) -> Result<(), PageLockError> {
        let index = self
            .locks
            .iter()
            .position(|lock| lock.mdl == mdl && lock.pages.is_empty())
            .ok_or(PageLockError::NotLocked)?;
        self.locks.swap_remove(index);
        Ok(())
    }

    /// A lock that a driver left behind.
    pub fn first_of_domain(&self, domain_id: u64, domain_cookie: u64) -> Option<MdlKey> {
        self.locks
            .iter()
            .map(|lock| lock.mdl)
            .find(|mdl| mdl.domain_id == domain_id && mdl.domain_cookie == domain_cookie)
    }
}

#[cfg(test)]
#[path = "page_lock_tests.rs"]
mod tests;
