//! The locale table of a mapped `locale.nls`: which locales exist, and how their names, LCIDs and
//! parents relate. The layout is Wine's (`winternl.h` `NLS_LOCALE_HEADER`, `locale_private.h`).

/// Offset, in the file, of the offset of the locale table.
const FILE_LOCALES: usize = 0x10;

const LCID_COUNT: usize = 0x1e;
const LOCALE_COUNT: usize = 0x20;
const LOCALE_SIZE: usize = 0x22;
const LOCALES: usize = 0x24;
const NAME_COUNT: usize = 0x28;
const LCID_INDEX: usize = 0x2c;
const NAME_INDEX: usize = 0x30;
const STRINGS: usize = 0x40;
const INDEX_ENTRY_SIZE: usize = 8;

const DATA_NAME: usize = 0x00;
const DATA_LANGUAGE: usize = 0x08;
const DATA_NOT_NEUTRAL: usize = 0x18;
const DATA_ANSI_CODE_PAGE: usize = 0x6e;
const DATA_PARENT: usize = 0xb8;
const DATA_CONSOLE_FALLBACK: usize = 0x114;

/// The bits of an indexed LCID that are the LCID. The rest mark an alternate name.
const LCID_MASK: u32 = 0x000f_ffff;

/// A string of the table: UTF-16 units, without its terminator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocaleString<'a>(&'a [u8]);

impl<'a> LocaleString<'a> {
    pub fn units(self) -> impl Iterator<Item = u16> + Clone + 'a {
        self.0
            .as_chunks()
            .0
            .iter()
            .map(|unit| u16::from_le_bytes(*unit))
    }

    /// Length in UTF-16 units.
    pub fn len(self) -> usize {
        self.0.len() / 2
    }

    pub fn is_empty(self) -> bool {
        self.0.is_empty()
    }
}

/// One locale. Several LCIDs or names may lead to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Locale<'a> {
    table: LocaleTable<'a>,
    index: u16,
}

impl<'a> Locale<'a> {
    /// Its place in the table, which identifies it; see [`LocaleTable::at`].
    pub fn index(self) -> u16 {
        self.index
    }

    /// `LOCALE_SNAME`.
    pub fn name(self) -> Option<LocaleString<'a>> {
        self.table.string(self.ulong(DATA_NAME)?)
    }

    /// `LOCALE_ILANGUAGE`.
    pub fn language(self) -> Option<u16> {
        self.table.word(self.offset(DATA_LANGUAGE))
    }

    /// A language without a country.
    pub fn is_neutral(self) -> Option<bool> {
        Some(self.table.word(self.offset(DATA_NOT_NEUTRAL))? == 0)
    }

    /// `LOCALE_SPARENT`, resolved: `en` for `en-US`.
    pub fn parent(self) -> Option<Locale<'a>> {
        self.named(DATA_PARENT)
    }

    /// `LOCALE_SCONSOLEFALLBACKNAME`, resolved: the locale a console shows instead.
    pub fn console_fallback(self) -> Option<Locale<'a>> {
        self.named(DATA_CONSOLE_FALLBACK)
    }

    /// `LOCALE_IDEFAULTANSICODEPAGE`.
    pub fn ansi_code_page(self) -> Option<u16> {
        self.table.word(self.offset(DATA_ANSI_CODE_PAGE))
    }

    /// The locale whose name `field` points to.
    fn named(self, field: usize) -> Option<Locale<'a>> {
        let name = self.table.string(self.ulong(field)?)?;
        if name.is_empty() {
            return None;
        }
        Some(self.table.by_name(name.units())?.locale)
    }

    fn offset(self, field: usize) -> usize {
        self.table.locales + usize::from(self.index) * self.table.locale_size + field
    }

    fn ulong(self, field: usize) -> Option<u32> {
        self.table.ulong(self.offset(field))
    }
}

/// What an LCID or a name stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocaleEntry<'a> {
    pub locale: Locale<'a>,
    pub lcid: u32,
    pub name: LocaleString<'a>,
}

/// The locale table. Its fixed parts lie inside the mapping; each string is checked when read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocaleTable<'a> {
    table: &'a [u8],
    locales: usize,
    locale_size: usize,
    locale_count: u16,
    lcid_index: usize,
    lcid_count: usize,
    name_index: usize,
    name_count: usize,
    strings: usize,
}

impl<'a> LocaleTable<'a> {
    /// Find the table in a mapped `locale.nls`. `None` if the file is malformed.
    pub fn new(file: &'a [u8]) -> Option<Self> {
        let start = read_ulong(file, FILE_LOCALES)? as usize;
        let table = file.get(start..)?;
        let word = |at| read_word(table, at).map(usize::from);
        let offset = |at| read_ulong(table, at).map(|value| value as usize);
        let this = Self {
            table,
            locales: offset(LOCALES)?,
            locale_size: word(LOCALE_SIZE)?,
            locale_count: read_word(table, LOCALE_COUNT)?,
            lcid_index: offset(LCID_INDEX)?,
            lcid_count: word(LCID_COUNT)?,
            name_index: offset(NAME_INDEX)?,
            name_count: word(NAME_COUNT)?,
            strings: offset(STRINGS)?,
        };
        let fits = |start: usize, count: usize, size: usize| {
            start
                .checked_add(count * size)
                .is_some_and(|end| end <= table.len())
        };
        (this.locale_size >= DATA_CONSOLE_FALLBACK + 4
            && fits(
                this.locales,
                usize::from(this.locale_count),
                this.locale_size,
            )
            && fits(this.lcid_index, this.lcid_count, INDEX_ENTRY_SIZE)
            && fits(this.name_index, this.name_count, INDEX_ENTRY_SIZE)
            && this.strings <= table.len())
        .then_some(this)
    }

    /// The locale at an index [`Locale::index`] returned.
    pub fn at(self, index: u16) -> Option<Locale<'a>> {
        (index < self.locale_count).then_some(Locale { table: self, index })
    }

    pub fn by_lcid(self, lcid: u32) -> Option<LocaleEntry<'a>> {
        let entry = search(self.lcid_count, |position| {
            let id = self.ulong(self.lcid_index + position * INDEX_ENTRY_SIZE)?;
            Some(id.cmp(&lcid))
        })?;
        let at = self.lcid_index + entry * INDEX_ENTRY_SIZE;
        self.entry(lcid, self.word(at + 4)?, self.word(at + 6)?)
    }

    /// Find a name without regard to ASCII case, and with `_` standing for `-`.
    pub fn by_name(self, name: impl Iterator<Item = u16> + Clone) -> Option<LocaleEntry<'a>> {
        let wanted = name.map(fold);
        let entry = search(self.name_count, |position| {
            let string = self.word(self.name_index + position * INDEX_ENTRY_SIZE)?;
            let units = self.string(u32::from(string))?.units().map(fold);
            Some(units.cmp(wanted.clone()))
        })?;
        let at = self.name_index + entry * INDEX_ENTRY_SIZE;
        self.entry(self.ulong(at + 4)?, self.word(at + 2)?, self.word(at)?)
    }

    fn entry(self, lcid: u32, index: u16, name: u16) -> Option<LocaleEntry<'a>> {
        Some(LocaleEntry {
            locale: self.at(index)?,
            lcid: lcid & LCID_MASK,
            name: self.string(u32::from(name))?,
        })
    }

    /// The counted string `position` units into the string data.
    fn string(self, position: u32) -> Option<LocaleString<'a>> {
        let start = self.strings.checked_add(position as usize * 2)?;
        let length = usize::from(self.word(start)?) * 2;
        let units = self.table.get(start + 2..)?.get(..length)?;
        Some(LocaleString(units))
    }

    fn word(self, at: usize) -> Option<u16> {
        read_word(self.table, at)
    }

    fn ulong(self, at: usize) -> Option<u32> {
        read_ulong(self.table, at)
    }
}

/// Binary search over `count` ordered entries; `compare` orders an entry against the wanted key.
fn search(count: usize, compare: impl Fn(usize) -> Option<core::cmp::Ordering>) -> Option<usize> {
    let (mut low, mut high) = (0, count);
    while low < high {
        let middle = low + (high - low) / 2;
        match compare(middle)? {
            core::cmp::Ordering::Less => low = middle + 1,
            core::cmp::Ordering::Greater => high = middle,
            core::cmp::Ordering::Equal => return Some(middle),
        }
    }
    None
}

fn fold(unit: u16) -> u16 {
    match unit {
        0x61..=0x7a => unit - 0x20,
        0x5f => 0x2d,
        _ => unit,
    }
}

fn read_word(bytes: &[u8], at: usize) -> Option<u16> {
    let word = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([word[0], word[1]]))
}

fn read_ulong(bytes: &[u8], at: usize) -> Option<u32> {
    let ulong = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([ulong[0], ulong[1], ulong[2], ulong[3]]))
}
