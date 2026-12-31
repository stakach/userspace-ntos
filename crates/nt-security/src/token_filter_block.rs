//! The inputs of `SeFilterToken` as one block of bytes, so that a driver's domain can hand them
//! over: its own ones are lists of pointers.
//!
//! `ULONG Flags, DisabledSids, Privileges, RestrictedSids`, then the entries in this order. A SID
//! takes 72 bytes, its attributes and room for the longest SID; a privilege is a
//! `LUID_AND_ATTRIBUTES`.

use alloc::vec::Vec;

use crate::token_filter::TokenFilterRequest;
use crate::create_token::STATUS_INSUFFICIENT_RESOURCES;
use crate::{Luid, Sid, STATUS_INVALID_PARAMETER};

pub const HEADER_LEN: usize = 16;
const SID_LEN: usize = 72;
const PRIVILEGE_LEN: usize = 12;
/// `SEP_MAX_GROUP_COUNT` and more privileges than exist.
const MOST_ENTRIES: u32 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counts {
    pub disabled: u32,
    pub privileges: u32,
    pub restricted: u32,
}

impl Counts {
    /// The length of the whole block.
    pub fn block_len(self) -> Result<usize, u32> {
        if [self.disabled, self.privileges, self.restricted].iter().any(|count| *count > MOST_ENTRIES)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(HEADER_LEN
            + (self.disabled + self.restricted) as usize * SID_LEN
            + self.privileges as usize * PRIVILEGE_LEN)
    }

    pub fn of_header(header: &[u8; HEADER_LEN]) -> Self {
        let [_, disabled, privileges, restricted] = words(header);
        Self { disabled, privileges, restricted }
    }
}

fn words(header: &[u8; HEADER_LEN]) -> [u32; 4] {
    core::array::from_fn(|index| word(header, index * 4))
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Fills a block of [`Counts::block_len`] bytes, entry by entry.
pub struct Writer<'a> {
    rest: &'a mut [u8],
}

impl<'a> Writer<'a> {
    pub fn new(block: &'a mut [u8], flags: u32, counts: Counts) -> Self {
        block.fill(0);
        let mut writer = Self { rest: block };
        for value in [flags, counts.disabled, counts.privileges, counts.restricted] {
            writer.next(4).copy_from_slice(&value.to_le_bytes());
        }
        writer
    }

    fn next(&mut self, len: usize) -> &'a mut [u8] {
        let (entry, rest) = core::mem::take(&mut self.rest).split_at_mut(len);
        self.rest = rest;
        entry
    }

    /// `sid` is a native SID of at most 68 bytes.
    pub fn sid(&mut self, sid: &[u8], attributes: u32) {
        let entry = self.next(SID_LEN);
        entry[..4].copy_from_slice(&attributes.to_le_bytes());
        entry[4..4 + sid.len()].copy_from_slice(sid);
    }

    pub fn privilege(&mut self, privilege: &[u8; PRIVILEGE_LEN]) {
        self.next(PRIVILEGE_LEN).copy_from_slice(privilege);
    }
}

/// The inputs, copied out of a block.
#[derive(Debug)]
pub struct CapturedTokenFilter {
    flags: u32,
    disabled: Vec<(Sid, u32)>,
    privileges: Vec<(Luid, u32)>,
    restricted: Vec<(Sid, u32)>,
}

impl CapturedTokenFilter {
    pub fn parse(block: &[u8]) -> Result<Self, u32> {
        let (header, mut rest) =
            block.split_first_chunk::<HEADER_LEN>().ok_or(STATUS_INVALID_PARAMETER)?;
        let counts = Counts::of_header(header);
        if block.len() != counts.block_len()? {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut entries = |count: u32, len: usize| {
            let (these, others) = rest.split_at(count as usize * len);
            rest = others;
            these.chunks_exact(len)
        };
        let sid = |entry: &[u8]| Ok((Sid::from_native_bytes(&entry[4..])?, word(entry, 0)));
        Ok(Self {
            flags: word(header, 0),
            disabled: collect(entries(counts.disabled, SID_LEN), sid)?,
            privileges: collect(entries(counts.privileges, PRIVILEGE_LEN), |entry| {
                Ok((Luid { low: word(entry, 0), high: word(entry, 4) as i32 }, word(entry, 8)))
            })?,
            restricted: collect(entries(counts.restricted, SID_LEN), sid)?,
        })
    }

    pub fn request(&self) -> TokenFilterRequest<'_> {
        TokenFilterRequest {
            flags: self.flags,
            sids_to_disable: &self.disabled,
            privileges_to_delete: &self.privileges,
            restricted_sids: &self.restricted,
        }
    }
}

fn collect<'a, T>(
    entries: impl ExactSizeIterator<Item = &'a [u8]>,
    decode: impl Fn(&'a [u8]) -> Result<T, u32>,
) -> Result<Vec<T>, u32> {
    let mut values = Vec::new();
    values.try_reserve_exact(entries.len()).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for entry in entries {
        values.push(decode(entry)?);
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn native(sid: &Sid) -> Vec<u8> {
        let mut bytes = alloc::vec![0; sid.native_len().unwrap()];
        sid.write_native(&mut bytes).unwrap();
        bytes
    }

    #[test]
    fn a_block_gives_back_what_was_written() {
        let counts = Counts { disabled: 1, privileges: 1, restricted: 2 };
        let mut block = alloc::vec![0xEE; counts.block_len().unwrap()];
        let mut writer = Writer::new(&mut block, 1, counts);
        writer.sid(&native(&Sid::everyone()), 7);
        writer.privilege(&[0x13, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0]);
        writer.sid(&native(&Sid::administrators()), 0);
        writer.sid(&native(&Sid::new(5, &[21; 15])), 0);
        let captured = CapturedTokenFilter::parse(&block).unwrap();
        let request = captured.request();
        assert_eq!(request.flags, 1);
        assert_eq!(request.sids_to_disable, [(Sid::everyone(), 7)]);
        assert_eq!(request.privileges_to_delete, [(Luid::new(0x13), 2)]);
        assert_eq!(
            request.restricted_sids,
            [(Sid::administrators(), 0), (Sid::new(5, &[21; 15]), 0)]
        );
    }

    #[test]
    fn a_block_that_lies_is_refused() {
        let counts = Counts { disabled: 1, privileges: 0, restricted: 0 };
        let mut block = alloc::vec![0; counts.block_len().unwrap()];
        Writer::new(&mut block, 0, counts).sid(&native(&Sid::everyone()), 0);
        assert!(CapturedTokenFilter::parse(&block).is_ok());
        let refused = |block: &[u8]| CapturedTokenFilter::parse(block).unwrap_err();
        assert_eq!(refused(&block[..block.len() - 1]), STATUS_INVALID_PARAMETER);
        assert_eq!(refused(&block[..8]), STATUS_INVALID_PARAMETER);
        block[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(refused(&block), STATUS_INVALID_PARAMETER);
        block[4..8].copy_from_slice(&1u32.to_le_bytes());
        block[HEADER_LEN + 5] = 200;
        assert_eq!(refused(&block), crate::STATUS_INVALID_SID);
    }
}
