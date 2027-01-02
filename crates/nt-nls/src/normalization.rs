//! Reader for the Unicode normalization tables (`normnfc.nls` and its relatives).
//!
//! The layout is that of `struct norm_table` in Wine's ntdll: a header of words, then tables at
//! word offsets from the start of the file. Each table file describes one form.

/// A Hangul syllable is composed by arithmetic and has no entry in the tables.
pub mod hangul {
    pub const SYLLABLE: u32 = 0xac00;
    pub const LEADING: u32 = 0x1100;
    pub const VOWEL: u32 = 0x1161;
    /// One below the first trailing consonant: index 0 stands for a syllable without one.
    pub const TRAILING: u32 = 0x11a7;
    pub const LEADING_COUNT: u32 = 19;
    pub const VOWEL_COUNT: u32 = 21;
    pub const TRAILING_COUNT: u32 = 28;
    pub const SYLLABLE_COUNT: u32 = LEADING_COUNT * VOWEL_COUNT * TRAILING_COUNT;
}

/// What the form does with one code point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Allowed, with no more to say than its combining class.
    Plain,
    /// Has no character assigned in the table's version of Unicode.
    Unassigned,
    /// Never part of normalized text: it is replaced, removed or, without a mapping, refused.
    Replaced,
    /// Not text, or a Hangul character that arithmetic handles.
    InvalidOrHangul,
}

/// A table file, borrowed from its mapping.
#[derive(Clone, Copy)]
pub struct NormalizationTable<'a> {
    bytes: &'a [u8],
    length_factor: u16,
    decomposition_buckets: u32,
    composition_buckets: u32,
    offsets: [usize; 8],
}

// Word offsets of the header fields.
const FORM: usize = 0x14;
const LENGTH_FACTOR: usize = 0x15;
const DECOMPOSITION_BUCKETS: usize = 0x17;
const COMPOSITION_BUCKETS: usize = 0x18;
const OFFSETS: usize = 0x1a;
const HEADER_WORDS: usize = 0x22;
// Positions in `offsets`.
const CLASSES: usize = 0;
const PAGES: usize = 1;
const PROPERTIES: usize = 2;
const DECOMPOSITION_HASH: usize = 3;
const DECOMPOSITION_PAIRS: usize = 4;
const DECOMPOSITION_TEXT: usize = 5;
const COMPOSITION_HASH: usize = 6;
const COMPOSITION_TEXT: usize = 7;

const PAGE: u32 = 128;
const REPLACED: u8 = 0xbf;
const INVALID_OR_HANGUL: u8 = 0xff;
const UNASSIGNED: u8 = 0x7f;
/// The index of a combining class. All ones: the property is no class but one of the above.
const CLASS_INDEX: u8 = 0x3f;
/// A hash entry or a pair holds the length of a replacement above its position.
const POSITION_BITS: u32 = 13;

impl<'a> NormalizationTable<'a> {
    /// Read the header of the table for `form`. `None` if the file is not one.
    pub fn new(bytes: &'a [u8], form: u16) -> Option<Self> {
        let word = |index: usize| {
            let at = index * 2;
            Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
        };
        let words = bytes.len() / 2;
        let mut offsets = [0; 8];
        let mut previous = HEADER_WORDS;
        for (index, offset) in offsets.iter_mut().enumerate() {
            *offset = usize::from(word(OFFSETS + index)?);
            if *offset < previous || *offset > words {
                return None;
            }
            previous = *offset;
        }
        let decomposition_buckets = u32::from(word(DECOMPOSITION_BUCKETS)?);
        (word(FORM)? == form && decomposition_buckets != 0).then_some(Self {
            bytes,
            length_factor: word(LENGTH_FACTOR)?,
            decomposition_buckets,
            composition_buckets: u32::from(word(COMPOSITION_BUCKETS)?),
            offsets,
        })
    }

    /// The most UTF-16 units that one unit of text can become.
    pub fn length_factor(&self) -> usize {
        usize::from(self.length_factor)
    }

    /// Whether the form joins characters again after it took them apart.
    pub fn composes(&self) -> bool {
        self.composition_buckets != 0
    }

    /// A word of a table. Zero outside the file, which ends every list.
    fn word(&self, table: usize, index: usize) -> u16 {
        let at = (self.offsets[table] + index) * 2;
        self.bytes
            .get(at..at + 2)
            .map_or(0, |word| u16::from_le_bytes([word[0], word[1]]))
    }

    fn byte(&self, table: usize, index: usize) -> u8 {
        let at = self.offsets[table] * 2 + index;
        self.bytes.get(at).copied().unwrap_or(0)
    }

    fn properties(&self, character: u32) -> u8 {
        let page = self.byte(PAGES, (character / PAGE) as usize);
        if page == 0 || page >= 0xfb {
            // The whole page has one value, which the index itself holds.
            return page.rotate_left(5);
        }
        let index = (u32::from(page) - 1) * PAGE + character % PAGE;
        self.byte(PROPERTIES, index as usize)
    }

    pub fn kind(&self, character: u32) -> Kind {
        match self.properties(character) {
            REPLACED => Kind::Replaced,
            INVALID_OR_HANGUL => Kind::InvalidOrHangul,
            UNASSIGNED => Kind::Unassigned,
            _ => Kind::Plain,
        }
    }

    /// The canonical combining class. Zero for a character that starts a new sequence.
    pub fn combining_class(&self, character: u32) -> u8 {
        match self.properties(character) & CLASS_INDEX {
            CLASS_INDEX => 0,
            index => self.byte(CLASSES, usize::from(index)),
        }
    }

    /// Give the characters that replace `character` to `push`, or itself. False if it is no text.
    pub fn decompose(&self, character: u32, mut push: impl FnMut(u32)) -> bool {
        let properties = self.properties(character);
        if properties == INVALID_OR_HANGUL {
            return decompose_hangul(character, push);
        }
        let replacement = match properties {
            0 | UNASSIGNED => None,
            _ => self.replacement(character, properties),
        };
        match replacement {
            Some((start, length)) => {
                let units = (start..start + length).map(|at| self.word(DECOMPOSITION_TEXT, at));
                for decoded in char::decode_utf16(units) {
                    push(
                        decoded.map_or_else(|lone| u32::from(lone.unpaired_surrogate()), u32::from),
                    );
                }
            }
            None => push(character),
        }
        true
    }

    /// Position and length of the text that replaces a character. An ignored one has none.
    fn replacement(&self, character: u32, properties: u8) -> Option<(usize, usize)> {
        let bucket = (character % self.decomposition_buckets) as usize;
        let entry = self.word(DECOMPOSITION_HASH, bucket);
        let found = if entry >> POSITION_BITS != 0 {
            // The only replaced character of its bucket, which others can share.
            if properties != REPLACED {
                return None;
            }
            entry
        } else {
            // The bucket ends where the next one that is a list begins.
            let end = (bucket + 1..self.decomposition_buckets as usize)
                .map(|next| self.word(DECOMPOSITION_HASH, next))
                .find(|next| next >> POSITION_BITS == 0)
                .map_or(usize::MAX, usize::from);
            (usize::from(entry)..end)
                .map(|pair| {
                    (
                        self.word(DECOMPOSITION_PAIRS, pair * 2),
                        self.word(DECOMPOSITION_PAIRS, pair * 2 + 1),
                    )
                })
                .take_while(|(source, _)| end != usize::MAX || *source != 0)
                .find(|(source, _)| *source == character as u16)?
                .1
        };
        let start = usize::from(found & ((1 << POSITION_BITS) - 1));
        let mut length = usize::from(found >> POSITION_BITS);
        if length == 7 {
            // Seven or more: a zero ends it.
            while self.word(DECOMPOSITION_TEXT, start + length) != 0 {
                length += 1;
            }
        }
        if self.word(DECOMPOSITION_TEXT, start) == 0 {
            length = 0;
        }
        Some((start, length))
    }

    /// The single character that `first` and `second` form together.
    pub fn compose(&self, first: u32, second: u32) -> Option<u32> {
        if !self.composes() {
            return None;
        }
        compose_hangul(first, second).or_else(|| {
            let bucket =
                (first.wrapping_add(second.wrapping_mul(95)) % self.composition_buckets) as usize;
            let start = usize::from(self.word(COMPOSITION_HASH, bucket));
            let end = usize::from(self.word(COMPOSITION_HASH, bucket + 1));
            let units = (start..end).map(|at| self.word(COMPOSITION_TEXT, at));
            let mut characters = char::decode_utf16(units)
                .map_while(Result::ok)
                .map(u32::from);
            while let (Some(one), Some(two), Some(whole)) =
                (characters.next(), characters.next(), characters.next())
            {
                if (one, two) == (first, second) {
                    return Some(whole);
                }
            }
            None
        })
    }
}

fn decompose_hangul(character: u32, mut push: impl FnMut(u32)) -> bool {
    use hangul::*;
    let Some(index) = character
        .checked_sub(SYLLABLE)
        .filter(|index| *index < SYLLABLE_COUNT)
    else {
        // The letters, and what Unicode reserves after the syllables, stand for themselves.
        let text = (LEADING..LEADING + 0x100).contains(&character)
            || (SYLLABLE..SYLLABLE + 0x2c00).contains(&character);
        if text {
            push(character);
        }
        return text;
    };
    push(LEADING + index / (VOWEL_COUNT * TRAILING_COUNT));
    push(VOWEL + index / TRAILING_COUNT % VOWEL_COUNT);
    if !index.is_multiple_of(TRAILING_COUNT) {
        push(TRAILING + index % TRAILING_COUNT);
    }
    true
}

fn compose_hangul(first: u32, second: u32) -> Option<u32> {
    use hangul::*;
    let within = |character: u32, base: u32, count: u32| {
        character.checked_sub(base).filter(|index| *index < count)
    };
    if let (Some(leading), Some(vowel)) = (
        within(first, LEADING, LEADING_COUNT),
        within(second, VOWEL, VOWEL_COUNT),
    ) {
        return Some(SYLLABLE + (leading * VOWEL_COUNT + vowel) * TRAILING_COUNT);
    }
    let open = within(first, SYLLABLE, SYLLABLE_COUNT)?.is_multiple_of(TRAILING_COUNT);
    let trailing = within(second, TRAILING, TRAILING_COUNT).filter(|index| *index != 0)?;
    open.then_some(first + trailing)
}
