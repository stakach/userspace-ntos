//! Where in the caller's memory a transfer's bytes are: one range (`NtReadFile`), or a list of
//! pages (`NtReadFileScatter`, `NtWriteFileGather`).

use alloc::{rc::Rc, vec::Vec};
use core::num::NonZeroU32;
use nt_status::NtStatus;

const PAGE: u64 = 0x1000;

/// Contiguous memory for some of a transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransferPiece {
    pub address: u64,
    pub length: u64,
}

/// The pages of a scattered transfer, in order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserSegments(Rc<Vec<u64>>);

impl UserSegments {
    /// How many elements of the caller's array a transfer of `length` bytes uses.
    pub const fn count(length: u32) -> usize {
        (length as u64).div_ceil(PAGE) as usize
    }

    /// Each element is the address of one page.
    pub fn new(pages: Vec<u64>) -> Result<Self, NtStatus> {
        if pages.iter().any(|page| page % PAGE != 0) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Ok(Self(Rc::new(pages)))
    }

    fn piece(&self, offset: u64, length: u64) -> Option<TransferPiece> {
        let page = self.0.get(usize::try_from(offset / PAGE).ok()?)?;
        let inside = offset % PAGE;
        Some(TransferPiece {
            address: page.checked_add(inside)?,
            length: length.min(PAGE - inside),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UserTransferBuffer {
    Range(u64),
    Segments(UserSegments),
}

impl UserTransferBuffer {
    /// The first contiguous memory at `offset`, for at most `length` bytes.
    pub fn piece(&self, offset: u64, length: u64) -> Option<TransferPiece> {
        match self {
            Self::Range(base) => {
                Some(TransferPiece { address: base.checked_add(offset)?, length })
            }
            Self::Segments(segments) => segments.piece(offset, length),
        }
    }

    /// Visit all of a transfer's memory in order, with each piece's offset in the transfer.
    pub fn each_piece(
        &self,
        length: u64,
        mut visit: impl FnMut(u64, TransferPiece) -> Result<(), u32>,
    ) -> Result<(), u32> {
        let mut offset = 0;
        loop {
            let piece = self
                .piece(offset, length - offset)
                .ok_or(NtStatus::ACCESS_VIOLATION.raw() as u32)?;
            visit(offset, piece)?;
            offset += piece.length;
            if offset >= length {
                return Ok(());
            }
        }
    }
}

/// Names the segments of a transfer that is delivered after its call returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserSegmentsId(NonZeroU32);

/// The segments of transfers that are still to be delivered.
#[derive(Default)]
pub struct UserSegmentsTable {
    last: u32,
    rows: Vec<(UserSegmentsId, UserSegments)>,
}

impl UserSegmentsTable {
    pub const fn new() -> Self {
        Self { last: 0, rows: Vec::new() }
    }

    /// Keep `segments` while the caller holds them or `named` says a request names them. Earlier
    /// ones that nobody holds or names any more are dropped here.
    pub fn retain(
        &mut self,
        segments: &UserSegments,
        named: impl Fn(UserSegmentsId) -> bool,
    ) -> Result<UserSegmentsId, NtStatus> {
        self.rows.retain(|(id, row)| Rc::strong_count(&row.0) > 1 || named(*id));
        self.rows
            .try_reserve(1)
            .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        let id = loop {
            self.last = self.last.wrapping_add(1);
            let id = NonZeroU32::new(self.last).map(UserSegmentsId);
            if let Some(id) = id.filter(|id| self.rows.iter().all(|(used, _)| used != id)) {
                break id;
            }
        };
        self.rows.push((id, segments.clone()));
        Ok(id)
    }

    pub fn piece(&self, id: UserSegmentsId, offset: u64, length: u64) -> Option<TransferPiece> {
        let (_, segments) = self.rows.iter().find(|(row, _)| *row == id)?;
        segments.piece(offset, length)
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}
