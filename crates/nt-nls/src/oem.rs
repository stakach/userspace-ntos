//! Counted strings in the installed OEM code page, as kernel drivers convert them.
//!
//! Names on a disk stand at any address, so units are read and written unaligned.

use crate::validate_sbcs_code_page;

pub const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
pub const STATUS_INVALID_PARAMETER_2: u32 = 0xc000_00f0;
pub const STATUS_UNMAPPABLE_CHARACTER: u32 = 0xc000_0162;

/// A single-byte OEM page. The words behind it stay mapped and unchanged.
#[derive(Clone, Copy)]
pub struct OemSbcs<'a> {
    words: &'a [u16],
    byte_to_unicode: &'a [u16],
    unicode_to_byte: usize,
    default_byte: u8,
    default_unit: u16,
}

/// `Length` and `MaximumLength` of a converted string, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StringRoom {
    pub length: u16,
    pub maximum: u16,
}

/// Where a converted string goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination {
    Allocated,
    /// The caller's buffer, with this `MaximumLength`.
    Given(u16),
}

impl Destination {
    fn room(self, length: usize, terminator: usize) -> Result<StringRoom, u32> {
        let needed = length + terminator;
        let needed = u16::try_from(needed).map_err(|_| STATUS_INVALID_PARAMETER_2)?;
        let length = needed - terminator as u16;
        match self {
            Self::Allocated => Ok(StringRoom {
                length,
                maximum: needed,
            }),
            Self::Given(maximum) if needed <= maximum => Ok(StringRoom { length, maximum }),
            Self::Given(_) => Err(STATUS_BUFFER_OVERFLOW),
        }
    }

    /// Room for `oem_bytes` OEM characters as UTF-16, without a terminator.
    pub fn counted_unicode(self, oem_bytes: u16) -> Result<StringRoom, u32> {
        self.room(usize::from(oem_bytes) * 2, 0)
    }

    /// Room for `oem_bytes` OEM characters as UTF-16 and a null.
    pub fn unicode(self, oem_bytes: u16) -> Result<StringRoom, u32> {
        self.room(usize::from(oem_bytes) * 2, 2)
    }

    /// Room for `unicode_bytes` of UTF-16 as OEM characters, without a terminator.
    pub fn counted_oem(self, unicode_bytes: u16) -> Result<StringRoom, u32> {
        self.room(usize::from(unicode_bytes) / 2, 0)
    }

    /// Room for `unicode_bytes` of UTF-16 as OEM characters and a null.
    pub fn oem(self, unicode_bytes: u16) -> Result<StringRoom, u32> {
        self.room(usize::from(unicode_bytes) / 2, 1)
    }
}

impl<'a> OemSbcs<'a> {
    pub fn from_words(words: &'a [u16], code_page: u16) -> Option<Self> {
        let layout = validate_sbcs_code_page(words, code_page)?;
        Some(Self {
            words,
            byte_to_unicode: words.get(layout.multi_byte_index..layout.multi_byte_index + 256)?,
            unicode_to_byte: layout.wide_char_index * 2,
            default_byte: layout.default_char as u8,
            default_unit: layout.uni_default_char,
        })
    }

    fn unit(&self, byte: u8) -> u16 {
        self.byte_to_unicode[usize::from(byte)]
    }

    fn byte(&self, unit: u16) -> u8 {
        let at = self.unicode_to_byte + usize::from(unit);
        self.words[at / 2].to_le_bytes()[at % 2]
    }

    /// `RtlOemToUnicodeN`: the bytes written, never more than `capacity`.
    ///
    /// # Safety
    /// `source` has `count` readable bytes and `destination` has `capacity` writable bytes.
    pub unsafe fn to_unicode(
        &self,
        destination: *mut u16,
        capacity: u32,
        source: *const u8,
        count: u32,
    ) -> u32 {
        let units = count.min(capacity / 2);
        for index in 0..units as usize {
            // SAFETY: `index` is below `count` and twice it below `capacity`.
            let unit = self.unit(unsafe { source.add(index).read() });
            // SAFETY: as above.
            unsafe { destination.add(index).write_unaligned(unit) };
        }
        units * 2
    }

    /// Convert `count` units. Returns whether every character exists in this code page; one that
    /// does not is written as the default character.
    ///
    /// # Safety
    /// `source` has `count` readable units and `destination` has `count` writable bytes.
    pub unsafe fn from_unicode(
        &self,
        destination: *mut u8,
        source: *const u16,
        count: usize,
    ) -> bool {
        // SAFETY: the same contract.
        unsafe { self.from_unicode_with(destination, source, count, |unit| unit) }
    }

    /// As [`Self::from_unicode`], after `change` was applied to each unit.
    ///
    /// # Safety
    /// As there.
    pub unsafe fn from_unicode_with(
        &self,
        destination: *mut u8,
        source: *const u16,
        count: usize,
        change: impl Fn(u16) -> u16,
    ) -> bool {
        let mut mapped = true;
        for index in 0..count {
            // SAFETY: `index` is below `count`, the length of both buffers.
            let unit = change(unsafe { source.add(index).read_unaligned() });
            let byte = self.byte(unit);
            mapped &= byte != self.default_byte || unit == self.default_unit;
            // SAFETY: as above.
            unsafe { destination.add(index).write(byte) };
        }
        mapped
    }
}

#[cfg(test)]
#[path = "oem_tests.rs"]
mod tests;
