//! Reading the variable-length answers of `NtQueryInformationToken`.

use alloc::vec::Vec;

use super::caller_token::CallerToken;

const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
const STATUS_INTERNAL_ERROR: u32 = 0xc000_00e5;

/// `NtQueryInformationToken`.
pub trait TokenQuery: CallerToken {
    /// Fill `buffer` with `class`. Returns the status and the length the class needs.
    fn query(&mut self, token: u64, class: u32, buffer: &mut [u8]) -> (u32, u32);
}

pub(super) fn query_ulong(tokens: &mut impl TokenQuery, token: u64, class: u32) -> Result<u32, u32> {
    let mut value = [0; 4];
    match tokens.query(token, class, &mut value) {
        (status, _) if (status as i32) < 0 => Err(status),
        _ => Ok(u32::from_le_bytes(value)),
    }
}

/// One answer of a variable-length class. Its SID pointers point into itself.
pub(super) struct TokenInformation(Vec<u8>);

/// `sizeof(SID_AND_ATTRIBUTES)`, and the offset of `TOKEN_GROUPS.Groups`.
pub(super) const ENTRY_SIZE: usize = 16;
pub(super) const GROUPS_OFFSET: usize = 8;

impl TokenInformation {
    pub(super) fn query(tokens: &mut impl TokenQuery, token: u64, class: u32) -> Result<Self, u32> {
        let mut buffer = Vec::new();
        // Another thread may grow the token between sizing and reading.
        loop {
            match tokens.query(token, class, &mut buffer) {
                (STATUS_BUFFER_TOO_SMALL, needed) if needed as usize > buffer.len() => {
                    let more = needed as usize - buffer.len();
                    buffer
                        .try_reserve_exact(more)
                        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                    buffer.resize(needed as usize, 0);
                }
                (status, _) if (status as i32) < 0 => return Err(status),
                _ => return Ok(Self(buffer)),
            }
        }
    }

    pub(super) fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    pub(super) fn bytes(&self, offset: usize, length: usize) -> Result<&[u8], u32> {
        offset
            .checked_add(length)
            .and_then(|end| self.0.get(offset..end))
            .ok_or(STATUS_INTERNAL_ERROR)
    }

    pub(super) fn ulong(&self, offset: usize) -> Result<u32, u32> {
        let bytes = self.bytes(offset, 4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub(super) fn attributes(&self, entry: usize) -> Result<u32, u32> {
        self.ulong(entry + 8)
    }

    fn offset_at(&self, entry: usize) -> Result<Option<usize>, u32> {
        let mut pointer = [0; 8];
        pointer.copy_from_slice(self.bytes(entry, 8)?);
        match u64::from_le_bytes(pointer) {
            0 => Ok(None),
            pointer => pointer
                .checked_sub(self.0.as_ptr() as u64)
                .and_then(|offset| usize::try_from(offset).ok())
                .map(Some)
                .ok_or(STATUS_INTERNAL_ERROR),
        }
    }

    /// The SID the pointer at `entry` leads to.
    pub(super) fn sid_at(&self, entry: usize) -> Result<&[u8], u32> {
        let offset = self.offset_at(entry)?.ok_or(STATUS_INTERNAL_ERROR)?;
        let sub_authorities = self.bytes(offset, 8)?[1];
        self.bytes(offset, 8 + 4 * usize::from(sub_authorities))
    }

    /// The ACL the pointer at `entry` leads to, if there is one.
    pub(super) fn acl_at(&self, entry: usize) -> Result<Option<&[u8]>, u32> {
        let Some(offset) = self.offset_at(entry)? else {
            return Ok(None);
        };
        let header = self.bytes(offset, 8)?;
        let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
        self.bytes(offset, length).map(Some)
    }

    pub(super) fn group_count(&self) -> Result<usize, u32> {
        Ok(self.ulong(0)? as usize)
    }

    /// Whether a group with this SID has attributes the caller accepts.
    pub(super) fn has_group(&self, sid: &[u8], accept: impl Fn(u32) -> bool) -> Result<bool, u32> {
        for index in 0..self.group_count()? {
            let entry = GROUPS_OFFSET + index * ENTRY_SIZE;
            if accept(self.attributes(entry)?) && self.sid_at(entry)? == sid {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
