//! Paging files and their page slots (ReactOS `ntoskrnl/mm/pagefile.c`).

use alloc::vec::Vec;

use crate::commit::{PAGE_SIZE, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER};
use crate::STATUS_INVALID_PARAMETER_2;

pub const MAX_PAGING_FILES: usize = 16;
pub const STATUS_TOO_MANY_PAGING_FILES: u32 = 0xC000_0097;
const STATUS_INVALID_PARAMETER_3: u32 = 0xC000_00F1;

const MINIMUM_PAGES: u64 = 256;
/// 16 TiB less one page, the x64 limit.
const MAXIMUM_PAGES: u64 = u32::MAX as u64;
/// How far a full file grows at a time.
const GROWTH_PAGES: u32 = 256;
const WORD_BITS: u32 = u64::BITS;

/// A paging file's validated sizes, in pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PagingFileSizes {
    minimum: u32,
    maximum: u32,
}

impl PagingFileSizes {
    /// Validate `NtCreatePagingFile`'s byte sizes, the minimum first.
    pub fn new(minimum: i64, maximum: i64) -> Result<Self, u32> {
        let limits = (MINIMUM_PAGES * PAGE_SIZE) as i64..=(MAXIMUM_PAGES * PAGE_SIZE) as i64;
        if !limits.contains(&minimum) {
            return Err(STATUS_INVALID_PARAMETER_2);
        }
        if maximum < minimum || !limits.contains(&maximum) {
            return Err(STATUS_INVALID_PARAMETER_3);
        }
        let pages = |bytes: i64| (bytes as u64 / PAGE_SIZE) as u32;
        Ok(Self { minimum: pages(minimum), maximum: pages(maximum) })
    }
}

/// One allocated page of a paging file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PagingSlot {
    file: usize,
    page: u32,
}

impl PagingSlot {
    pub const fn offset(self) -> u64 {
        self.page as u64 * PAGE_SIZE
    }
}

/// A larger size for one file. The caller sets the file's end before committing it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PagingFileGrowth<F> {
    index: usize,
    file: F,
    from: u32,
    to: u32,
    maximum: u32,
}

impl<F: Copy> PagingFileGrowth<F> {
    pub const fn file(self) -> F {
        self.file
    }

    pub const fn end_of_file(self) -> u64 {
        self.to as u64 * PAGE_SIZE
    }
}

/// Page counts for `SystemPageFileInformation`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PagingFileUsage<F> {
    pub file: F,
    pub size: u32,
    pub maximum: u32,
    pub in_use: u32,
    pub peak: u32,
}

struct PagingFile<F> {
    usage: PagingFileUsage<F>,
    /// The size the file was created with.
    minimum: u32,
    /// One bit for each page up to the current size. A set bit is in use.
    slots: Vec<u64>,
}

impl<F> PagingFile<F> {
    fn free(&self) -> u32 {
        // Page 0 is the header and is never used.
        self.usage.size - 1 - self.usage.in_use
    }

    fn take_slot(&mut self) -> Option<u32> {
        if self.free() == 0 {
            return None;
        }
        let word = self.slots.iter().position(|word| *word != u64::MAX)?;
        let bit = self.slots[word].trailing_ones();
        self.slots[word] |= 1 << bit;
        self.usage.in_use += 1;
        self.usage.peak = self.usage.peak.max(self.usage.in_use);
        Some(word as u32 * WORD_BITS + bit)
    }
}

/// The system's paging files, in creation order. `F` names a retained file.
pub struct PagingFiles<F> {
    files: Vec<PagingFile<F>>,
}

impl<F: Copy + PartialEq> PagingFiles<F> {
    pub const fn new() -> Self {
        Self { files: Vec::new() }
    }

    pub fn is_full(&self) -> bool {
        self.files.len() >= MAX_PAGING_FILES
    }

    /// Add a file whose end is already at its minimum size.
    pub fn add(&mut self, file: F, sizes: PagingFileSizes) -> Result<(), u32> {
        if self.is_full() {
            return Err(STATUS_TOO_MANY_PAGING_FILES);
        }
        if self.files.iter().any(|existing| existing.usage.file == file) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.files.try_reserve(1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        let mut slots = Vec::new();
        extend_slots(&mut slots, sizes.minimum)?;
        slots[0] = 1;
        self.files.push(PagingFile {
            usage: PagingFileUsage {
                file,
                size: sizes.minimum,
                maximum: sizes.maximum,
                in_use: 0,
                peak: 0,
            },
            minimum: sizes.minimum,
            slots,
        });
        Ok(())
    }

    /// Take a free page from the first file that has one.
    pub fn allocate(&mut self) -> Option<PagingSlot> {
        let mut files = self.files.iter_mut().enumerate();
        files.find_map(|(file, entry)| Some(PagingSlot { file, page: entry.take_slot()? }))
    }

    /// Free a page that no transfer is using.
    pub fn release(&mut self, slot: PagingSlot) -> Result<(), u32> {
        let entry = self.files.get_mut(slot.file).ok_or(STATUS_INVALID_PARAMETER)?;
        let word = entry
            .slots
            .get_mut((slot.page / WORD_BITS) as usize)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let bit = 1u64 << (slot.page % WORD_BITS);
        if slot.page == 0 || slot.page >= entry.usage.size || *word & bit == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        *word &= !bit;
        entry.usage.in_use -= 1;
        Ok(())
    }

    pub fn file(&self, slot: PagingSlot) -> Option<F> {
        self.files.get(slot.file).map(|entry| entry.usage.file)
    }

    pub fn free_pages(&self) -> u64 {
        self.files.iter().map(|entry| u64::from(entry.free())).sum()
    }

    /// The next growth of the first file below its maximum.
    pub fn growth(&self) -> Option<PagingFileGrowth<F>> {
        self.files.iter().enumerate().find_map(|(index, entry)| {
            let PagingFileUsage { file, size, maximum, .. } = entry.usage;
            (size < maximum).then(|| PagingFileGrowth {
                index,
                file,
                from: size,
                to: size.saturating_add(GROWTH_PAGES).min(maximum),
                maximum,
            })
        })
    }

    /// The growth that gives an existing file larger sizes. A file never shrinks.
    pub fn extension(&self, file: F, sizes: PagingFileSizes) -> Result<PagingFileGrowth<F>, u32> {
        let index = self
            .files
            .iter()
            .position(|entry| entry.usage.file == file)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let entry = &self.files[index];
        if sizes.minimum < entry.minimum {
            return Err(STATUS_INVALID_PARAMETER_2);
        }
        if sizes.maximum < entry.usage.maximum {
            return Err(STATUS_INVALID_PARAMETER_3);
        }
        let size = entry.usage.size;
        Ok(PagingFileGrowth {
            index,
            file,
            from: size,
            to: size.max(sizes.minimum),
            maximum: sizes.maximum,
        })
    }

    /// Use the pages added by a growth whose new end of file has been set.
    pub fn commit_growth(&mut self, growth: PagingFileGrowth<F>) -> Result<(), u32> {
        let entry = self
            .files
            .get_mut(growth.index)
            .filter(|entry| entry.usage.file == growth.file && entry.usage.size == growth.from)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        extend_slots(&mut entry.slots, growth.to)?;
        entry.usage.size = growth.to;
        entry.usage.maximum = growth.maximum;
        Ok(())
    }

    pub fn usage(&self) -> impl Iterator<Item = PagingFileUsage<F>> + '_ {
        self.files.iter().map(|entry| entry.usage)
    }
}

impl<F: Copy + PartialEq> Default for PagingFiles<F> {
    fn default() -> Self {
        Self::new()
    }
}

/// Cover `pages` pages. Bits past the end stay clear: `free` counts only pages inside the file.
fn extend_slots(slots: &mut Vec<u64>, pages: u32) -> Result<(), u32> {
    let words = pages.div_ceil(WORD_BITS) as usize;
    slots
        .try_reserve(words.saturating_sub(slots.len()))
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    slots.resize(words, 0);
    Ok(())
}

#[cfg(test)]
#[path = "paging_file_tests.rs"]
mod tests;
