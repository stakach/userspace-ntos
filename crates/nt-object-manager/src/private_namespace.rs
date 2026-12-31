//! Private namespaces: directories without a name, found by their boundary.
//!
//! A boundary descriptor (`RtlCreateBoundaryDescriptor`) names the namespace and lists who may
//! use it: SIDs a caller's token must hold, and at most one integrity label. Two descriptors
//! mean the same namespace when they hold the same bytes.

use alloc::vec::Vec;

const HEADER_BYTES: usize = 16;
const ENTRY_BYTES: usize = 8;
const VERSION: u32 = 1;
const ENTRY_NAME: u32 = 1;
const ENTRY_SID: u32 = 2;
const ENTRY_INTEGRITY_LABEL: u32 = 3;
const SID_HEADER_BYTES: usize = 8;
const SID_MAX_SUB_AUTHORITIES: usize = 15;
/// `S-1-16-<level>`.
const MANDATORY_LABEL_AUTHORITY: [u8; 6] = [0, 0, 0, 0, 0, 16];

/// `CREATE_BOUNDARY_DESCRIPTOR_ADD_APPCONTAINER_SID`: the caller's package is part of the
/// boundary.
pub const ADD_APPCONTAINER_SID: u32 = 1;

/// The largest descriptor a caller may pass: the longest name and many SIDs fit.
pub const MAX_BOUNDARY_BYTES: usize = 0x1_1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundaryError {
    Invalid,
    NoMemory,
}

/// A checked copy of a caller's boundary descriptor.
#[derive(Debug, PartialEq, Eq)]
pub struct Boundary(Vec<u8>);

fn word(bytes: &[u8], offset: usize) -> Option<u32> {
    let field = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(field.try_into().ok()?))
}

/// The SID at the start of `data`, which may be followed by padding.
fn sid(data: &[u8]) -> Option<&[u8]> {
    let count = usize::from(*data.get(1)?);
    if data[0] != 1 || count > SID_MAX_SUB_AUTHORITIES {
        return None;
    }
    data.get(..SID_HEADER_BYTES + 4 * count)
}

fn integrity_level(data: &[u8]) -> Option<u32> {
    let label = sid(data)?;
    if label.len() != SID_HEADER_BYTES + 4 || label[2..8] != MANDATORY_LABEL_AUTHORITY {
        return None;
    }
    word(label, SID_HEADER_BYTES)
}

/// The `TotalSize` of the descriptor whose header is `header`.
pub fn boundary_bytes(header: &[u8; HEADER_BYTES]) -> Result<usize, BoundaryError> {
    let total = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
    if (HEADER_BYTES..=MAX_BOUNDARY_BYTES).contains(&total) {
        Ok(total)
    } else {
        Err(BoundaryError::Invalid)
    }
}

impl Boundary {
    /// Check a captured descriptor. It names the namespace once and has at most one label.
    pub fn from_captured(bytes: Vec<u8>) -> Result<Self, BoundaryError> {
        let field = |offset| word(&bytes, offset).ok_or(BoundaryError::Invalid);
        if field(0)? != VERSION
            || field(8)? as usize != bytes.len()
            || field(12)? & !ADD_APPCONTAINER_SID != 0
        {
            return Err(BoundaryError::Invalid);
        }
        let boundary = Self(bytes);
        let (mut names, mut labels, mut items, mut end) = (0, 0, 0u32, HEADER_BYTES);
        for entry in boundary.entries() {
            let (kind, data) = entry.ok_or(BoundaryError::Invalid)?;
            match kind {
                ENTRY_NAME if !data.is_empty() => names += 1,
                ENTRY_SID if sid(data).is_some() => {}
                ENTRY_INTEGRITY_LABEL if integrity_level(data).is_some() => labels += 1,
                _ => return Err(BoundaryError::Invalid),
            }
            items += 1;
            end += ENTRY_BYTES + data.len();
        }
        if names != 1
            || labels > 1
            || word(&boundary.0, 4) != Some(items)
            || end != boundary.0.len()
        {
            return Err(BoundaryError::Invalid);
        }
        Ok(boundary)
    }

    /// Every entry up to the end of the descriptor; `None` for one that does not fit.
    fn entries(&self) -> impl Iterator<Item = Option<(u32, &[u8])>> {
        let mut offset = HEADER_BYTES;
        core::iter::from_fn(move || {
            if offset >= self.0.len() {
                return None;
            }
            let entry = (|| {
                let kind = word(&self.0, offset)?;
                let size = word(&self.0, offset + 4)? as usize;
                if size < ENTRY_BYTES || size % 4 != 0 {
                    return None;
                }
                let end = offset.checked_add(size)?;
                let data = self.0.get(offset + ENTRY_BYTES..end)?;
                offset = end;
                Some((kind, data))
            })();
            if entry.is_none() {
                offset = self.0.len();
            }
            Some(entry)
        })
    }

    fn data_of(&self, wanted: u32) -> impl Iterator<Item = &[u8]> {
        self.entries().flatten().filter(move |&(kind, _)| kind == wanted).map(|(_, data)| data)
    }

    /// The SIDs a caller's token must hold.
    pub fn sids(&self) -> impl Iterator<Item = &[u8]> {
        self.data_of(ENTRY_SID).filter_map(sid)
    }

    /// The integrity level a caller's token must reach.
    pub fn integrity_level(&self) -> Option<u32> {
        self.data_of(ENTRY_INTEGRITY_LABEL).find_map(integrity_level)
    }

    pub fn adds_package(&self) -> bool {
        word(&self.0, 12).is_some_and(|flags| flags & ADD_APPCONTAINER_SID != 0)
    }

    /// Make the caller's package part of the boundary, as `ADD_APPCONTAINER_SID` asks.
    pub fn add_package(&mut self, package: &[u8]) -> Result<(), BoundaryError> {
        if sid(package).is_none_or(|sid| sid.len() != package.len()) {
            return Err(BoundaryError::Invalid);
        }
        let size = ENTRY_BYTES + package.len();
        self.0.try_reserve_exact(size).map_err(|_| BoundaryError::NoMemory)?;
        self.0.extend_from_slice(&ENTRY_SID.to_le_bytes());
        self.0.extend_from_slice(&(size as u32).to_le_bytes());
        self.0.extend_from_slice(package);
        let items = word(&self.0, 4).expect("a checked descriptor has a header") + 1;
        let total = self.0.len() as u32;
        self.0[4..8].copy_from_slice(&items.to_le_bytes());
        self.0[8..12].copy_from_slice(&total.to_le_bytes());
        Ok(())
    }
}

/// Which directory each boundary in use belongs to.
pub struct PrivateNamespaces {
    rows: Vec<(Boundary, u64)>,
}

impl PrivateNamespaces {
    pub const fn new() -> Self {
        Self { rows: Vec::new() }
    }

    pub fn find(&self, boundary: &Boundary) -> Option<u64> {
        self.rows.iter().find(|(used, _)| used == boundary).map(|&(_, directory)| directory)
    }

    pub fn try_reserve(&mut self) -> Result<(), BoundaryError> {
        self.rows.try_reserve(1).map_err(|_| BoundaryError::NoMemory)
    }

    /// Give `boundary` to `directory`. `false`: the boundary is in use.
    pub fn insert(&mut self, boundary: Boundary, directory: u64) -> bool {
        if self.find(&boundary).is_some() {
            return false;
        }
        self.rows.push((boundary, directory));
        true
    }

    /// Free the boundary of `directory`. `false`: it has none.
    pub fn remove(&mut self, directory: u64) -> bool {
        let Some(index) = self.rows.iter().position(|&(_, owner)| owner == directory) else {
            return false;
        };
        self.rows.swap_remove(index);
        true
    }
}

impl Default for PrivateNamespaces {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "private_namespace_tests.rs"]
mod tests;
