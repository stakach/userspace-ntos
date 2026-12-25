//! Preferred UI language lists: a thread's, the process's, the user's and the system's.
//!
//! The rules are Wine's (`dlls/ntdll/locale.c`), whose expectations in
//! `dlls/kernel32/tests/locale.c` hold on Windows. The console filters are LiberNT's
//! (`dll/ntdll/rtl/mui.c`).

use nt_nls::locale::{Locale, LocaleTable};

pub const MUI_LANGUAGE_ID: u32 = 0x004;
pub const MUI_LANGUAGE_NAME: u32 = 0x008;
pub const MUI_MERGE_SYSTEM_FALLBACK: u32 = 0x010;
pub const MUI_MERGE_USER_FALLBACK: u32 = 0x020;
pub const MUI_THREAD_LANGUAGES: u32 = 0x040;
pub const MUI_MACHINE_LANGUAGE_SETTINGS: u32 = 0x400;
const MUI_UI_FALLBACK: u32 = MUI_MERGE_SYSTEM_FALLBACK | MUI_MERGE_USER_FALLBACK;
const MUI_RESET_FILTERS: u32 = 0x001;
const MUI_CONSOLE_FILTER: u32 = 0x100;
const MUI_COMPLEX_SCRIPT_FILTER: u32 = 0x200;
const FILTERS: u32 = MUI_RESET_FILTERS | MUI_CONSOLE_FILTER | MUI_COMPLEX_SCRIPT_FILTER;

const STATUS_UNSUCCESSFUL: u32 = 0xc000_0001;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;

/// The most languages one list from a caller or the registry may add.
const MAX_LANGUAGES: usize = 5;
/// Room for the lists of a merge with their parents.
const MAX_MERGED: usize = MAX_LANGUAGES * 16;

const LANG_ENGLISH: u16 = 9;
const PRIMARY_LANGUAGE_MASK: u16 = 0x3ff;

/// Languages in order of preference, each once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiLanguages {
    /// Places in the locale table; those from `count` on are 0.
    locales: [u16; MAX_MERGED],
    count: usize,
}

/// A list did not fit; the units it needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooSmall(pub u32);

/// How many languages and units a list has as a multi-string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub count: u32,
    pub units: u32,
}

impl UiLanguages {
    pub const EMPTY: Self = Self {
        locales: [0; MAX_MERGED],
        count: 0,
    };

    /// The languages of a multi-string of names, or of four-digit hexadecimal IDs. Unknown ones
    /// are skipped, but a list of nothing else is an error.
    pub fn parse(table: LocaleTable, by_id: bool, list: &[u16]) -> Result<Self, u32> {
        let mut languages = Self::EMPTY;
        let mut entries = list
            .split(|unit| *unit == 0)
            .take_while(|entry| !entry.is_empty())
            .peekable();
        if entries.peek().is_none() {
            return Ok(languages);
        }
        for entry in entries {
            let found = if by_id {
                parse_id(entry).and_then(|id| table.by_lcid(id))
            } else {
                table.by_name(entry.iter().copied())
            };
            if let Some(found) = found {
                languages.push(found.locale);
            }
            if languages.count == MAX_LANGUAGES {
                break;
            }
        }
        if languages.is_empty() {
            Err(STATUS_UNSUCCESSFUL)
        } else {
            Ok(languages)
        }
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The count to report for a list a caller set. Clearing a list reports none.
    pub fn count_set(&self) -> Option<u32> {
        (!self.is_empty()).then_some(self.count as u32)
    }

    /// Add the language with an LCID, if there is one.
    pub fn push_lcid(&mut self, table: LocaleTable, lcid: u32) {
        if let Some(entry) = table.by_lcid(lcid) {
            self.push(entry.locale);
        }
    }

    fn push(&mut self, locale: Locale) {
        let index = locale.index();
        if self.count < MAX_MERGED && !self.locales[..self.count].contains(&index) {
            self.locales[self.count] = index;
            self.count += 1;
        }
    }

    fn append(&mut self, table: LocaleTable, other: &Self) {
        for locale in other.iter(table) {
            self.push(locale);
        }
    }

    /// Each language is followed by its parents: `zh-TW`, `zh-Hant`, `zh`.
    fn append_with_parents(&mut self, table: LocaleTable, other: &Self) {
        for locale in other.iter(table) {
            let mut next = Some(locale);
            // A damaged table could make parents go round in a circle.
            for _ in 0..MAX_LANGUAGES {
                let Some(locale) = next else { break };
                self.push(locale);
                next = locale.parent();
            }
        }
    }

    fn iter<'a>(&'a self, table: LocaleTable<'a>) -> impl Iterator<Item = Locale<'a>> + 'a {
        self.locales[..self.count]
            .iter()
            .filter_map(move |index| table.at(*index))
    }

    /// Write the list as a multi-string. Without `output`, only measure it.
    pub fn write(
        &self,
        table: LocaleTable,
        by_id: bool,
        output: Option<&mut [u16]>,
    ) -> Result<Extent, TooSmall> {
        let units = |locale: Locale, emit: &mut dyn FnMut(u16)| {
            if by_id {
                let id = locale.language().unwrap_or(0);
                for shift in [12, 8, 4, 0] {
                    emit(u16::from(
                        b"0123456789ABCDEF"[usize::from(id >> shift & 0xf)],
                    ));
                }
            } else if let Some(name) = locale.name() {
                name.units().for_each(&mut *emit);
            }
            emit(0);
        };
        let mut needed = 1;
        for locale in self.iter(table) {
            units(locale, &mut |_| needed += 1);
        }
        // An empty multi-string still has two terminators.
        needed = needed.max(2);
        if let Some(output) = output {
            if output.len() < needed {
                return Err(TooSmall(needed as u32));
            }
            let mut at = 0;
            for locale in self.iter(table) {
                units(locale, &mut |unit| {
                    output[at] = unit;
                    at += 1;
                });
            }
            output[at..needed].fill(0);
        }
        Ok(Extent {
            count: self.count as u32,
            units: needed as u32,
        })
    }

    /// The languages a console can show, then what replaces the others. `ansi_code_page` stands
    /// for the console's.
    fn filtered(&self, table: LocaleTable, filter: u32, ansi_code_page: u16) -> Self {
        let legible = |locale: &Locale| {
            let Some(fallback) = locale.console_fallback() else {
                return true;
            };
            let language = locale.language().unwrap_or(0) & PRIMARY_LANGUAGE_MASK;
            language == fallback.language().unwrap_or(0) & PRIMARY_LANGUAGE_MASK
                && (filter != MUI_CONSOLE_FILTER
                    || language == LANG_ENGLISH
                    || locale.ansi_code_page() == Some(ansi_code_page))
        };
        let mut result = Self::EMPTY;
        for locale in self.iter(table).filter(legible) {
            result.push(locale);
        }
        for locale in self.iter(table).filter(|locale| !legible(locale)) {
            if let Some(fallback) = locale.console_fallback().filter(legible) {
                result.push(fallback);
            }
        }
        result
    }
}

fn parse_id(entry: &[u16]) -> Option<u32> {
    if entry.len() != 4 {
        return None;
    }
    entry.iter().try_fold(0, |id, unit| {
        let digit = char::from_u32(u32::from(*unit))?.to_digit(16)?;
        Some(id << 4 | digit)
    })
}

/// Whether a list is in IDs rather than names. `allowed` are the caller's other valid flags.
pub fn format_by_id(flags: u32, allowed: u32) -> Result<bool, u32> {
    const FORMATS: u32 = MUI_LANGUAGE_ID | MUI_LANGUAGE_NAME;
    if flags & !(FORMATS | allowed) != 0 || flags & FORMATS == FORMATS {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(flags & MUI_LANGUAGE_ID != 0)
}

/// What a thread has chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadLanguages {
    pub languages: UiLanguages,
    filter: u32,
}

impl ThreadLanguages {
    pub const NONE: Self = Self {
        languages: UiLanguages::EMPTY,
        filter: 0,
    };

    /// `RtlSetThreadPreferredUILanguages`: the thread's new choice, and the count to report if the
    /// caller gave a list with a language in it. A filter comes alone and keeps the languages.
    pub fn set(
        self,
        table: LocaleTable,
        flags: u32,
        list: Option<&[u16]>,
        wants_count: bool,
    ) -> Result<(Self, Option<u32>), u32> {
        let by_id = format_by_id(flags, FILTERS)?;
        let filter = flags & FILTERS;
        if filter == 0 {
            let languages = UiLanguages::parse(table, by_id, list.unwrap_or(&[]))?;
            return Ok((Self { languages, ..self }, languages.count_set()));
        }
        if !filter.is_power_of_two() || list.is_some() || wants_count {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let filter = if filter == MUI_RESET_FILTERS {
            0
        } else {
            filter
        };
        Ok((Self { filter, ..self }, None))
    }
}

/// The user's or the system's languages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstalledLanguages {
    /// Those chosen in the registry.
    pub chosen: UiLanguages,
    /// `chosen`, then the default UI language.
    pub all: UiLanguages,
}

/// Every list a thread's languages can come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sources {
    pub thread: ThreadLanguages,
    pub process: UiLanguages,
    pub user: InstalledLanguages,
    pub system: InstalledLanguages,
    /// The system's ANSI code page.
    pub ansi_code_page: u16,
}

/// Whether the flags of `RtlGetThreadPreferredUILanguages` ask for IDs.
pub fn thread_format_by_id(flags: u32) -> Result<bool, u32> {
    let by_id = format_by_id(flags, MUI_UI_FALLBACK | MUI_THREAD_LANGUAGES)?;
    if flags & MUI_THREAD_LANGUAGES != 0 && flags & MUI_UI_FALLBACK != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(by_id)
}

/// The languages `RtlGetThreadPreferredUILanguages` answers for `flags`.
pub fn thread_languages(table: LocaleTable, flags: u32, sources: &Sources) -> UiLanguages {
    let (thread, process) = (&sources.thread.languages, &sources.process);
    let mut merged = UiLanguages::EMPTY;
    match flags & (MUI_UI_FALLBACK | MUI_THREAD_LANGUAGES) {
        MUI_THREAD_LANGUAGES => merged = *thread,
        MUI_MERGE_SYSTEM_FALLBACK => {
            for list in [thread, process, &sources.system.chosen] {
                merged.append_with_parents(table, list);
            }
        }
        MUI_UI_FALLBACK => {
            for list in [thread, process, &sources.user.all, &sources.system.chosen] {
                merged.append_with_parents(table, list);
            }
        }
        _ => {
            for list in [thread, process, &sources.user.chosen] {
                merged.append(table, list);
            }
            merged.append_with_parents(table, &sources.system.all);
        }
    }
    match sources.thread.filter {
        0 => merged,
        filter => merged.filtered(table, filter, sources.ansi_code_page),
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::super::locale_name::tests::table;
    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn list(text: &str) -> UiLanguages {
        UiLanguages::parse(table(), false, &units(text)).unwrap()
    }

    fn text(languages: &UiLanguages, by_id: bool) -> String {
        let mut output = [0x5a5a; 200];
        let extent = languages.write(table(), by_id, Some(&mut output)).unwrap();
        assert_eq!(languages.write(table(), by_id, None), Ok(extent));
        String::from_utf16(&output[..extent.units as usize]).unwrap()
    }

    fn set(text: &str) -> Result<(ThreadLanguages, Option<u32>), u32> {
        ThreadLanguages::NONE.set(table(), MUI_LANGUAGE_NAME, Some(&units(text)), true)
    }

    #[test]
    fn unknown_and_repeated_languages_do_not_count() {
        let (thread, count) = set("fr-BE\0en-US\0fr-BE\0en-GB\0\0").unwrap();
        assert_eq!(count, Some(3));
        assert_eq!(text(&thread.languages, false), "fr-BE\0en-US\0en-GB\0\0");
        assert_eq!(text(&thread.languages, true), "080C\00409\00809\0\0");

        let (thread, count) = set("aa-BB\0cc-DD\0en-GB\0\0").unwrap();
        assert_eq!(
            (count, text(&thread.languages, false).as_str()),
            (Some(1), "en-GB\0\0")
        );
        assert_eq!(set("aa-BB\0cc-DD\0\0"), Err(STATUS_UNSUCCESSFUL));
    }

    #[test]
    fn a_list_holds_five_languages_and_an_empty_one_clears() {
        let (thread, count) = set("en-GB\0en-US\0fr-FR\0fr-BE\0de-DE\0de\0fr\0\0").unwrap();
        assert_eq!(count, Some(5));
        assert_eq!(
            text(&thread.languages, false),
            "en-GB\0en-US\0fr-FR\0fr-BE\0de-DE\0\0"
        );
        for empty in [None, Some(&[0u16, 0][..]), Some(&[][..])] {
            let (cleared, count) = thread.set(table(), 0, empty, true).unwrap();
            assert_eq!((cleared, count), (ThreadLanguages::NONE, None));
        }
        assert_eq!(text(&UiLanguages::EMPTY, false), "\0\0");
    }

    #[test]
    fn ids_are_four_hexadecimal_digits() {
        let ids = |text| UiLanguages::parse(table(), true, &units(text));
        assert_eq!(
            ids("040c\0407\0\x31\0en-US\00409\0\0"),
            Ok(list("fr-FR\0en-US\0\0"))
        );
        assert_eq!(
            ids("0400\0\0"),
            Err(STATUS_UNSUCCESSFUL),
            "a default is not a language"
        );
    }

    #[test]
    fn a_short_buffer_is_told_the_size_and_left_alone() {
        let languages = list("en-US\0\0");
        for (by_id, needed) in [(true, 6), (false, 7)] {
            let mut output = [0x5a5a; 7];
            let short = &mut output[..needed - 1];
            assert_eq!(
                languages.write(table(), by_id, Some(short)),
                Err(TooSmall(needed as u32))
            );
            assert_eq!(output, [0x5a5a; 7]);
        }
        assert_eq!(
            UiLanguages::EMPTY.write(table(), false, Some(&mut [0])),
            Err(TooSmall(2))
        );
    }

    fn sources() -> Sources {
        Sources {
            thread: set("fr-BE\0\0").unwrap().0,
            process: list("de-DE\0\0"),
            user: InstalledLanguages {
                chosen: list("en-GB\0\0"),
                all: list("en-GB\0fr-FR\0\0"),
            },
            system: InstalledLanguages {
                chosen: UiLanguages::EMPTY,
                all: list("en-US\0\0"),
            },
            ansi_code_page: 1252,
        }
    }

    #[test]
    fn merging_follows_the_fallback_flags() {
        for (flags, expected) in [
            (0, "fr-BE\0de-DE\0en-GB\0en-US\0en\0\0"),
            (0x20, "fr-BE\0de-DE\0en-GB\0en-US\0en\0\0"),
            (0x10, "fr-BE\0fr\0de-DE\0de\0\0"),
            (0x30, "fr-BE\0fr\0de-DE\0de\0en-GB\0en\0fr-FR\0\0"),
            (0x40, "fr-BE\0\0"),
        ] {
            let merged = thread_languages(table(), flags, &sources());
            assert_eq!(text(&merged, false), expected, "{flags:#x}");
        }
    }

    #[test]
    fn flags_outside_the_contract_are_refused() {
        assert_eq!(format_by_id(0, 0), Ok(false));
        assert_eq!(format_by_id(MUI_LANGUAGE_ID, 0), Ok(true));
        for flags in [0xc, 1, 5, 0x400, 0x10] {
            assert_eq!(format_by_id(flags, 0), Err(STATUS_INVALID_PARAMETER));
        }
        assert_eq!(thread_format_by_id(0x34), Ok(true));
        for flags in [0x50, 0x60, 0x100, 1] {
            assert_eq!(thread_format_by_id(flags), Err(STATUS_INVALID_PARAMETER));
        }
    }

    #[test]
    fn a_filter_comes_alone_and_keeps_the_languages() {
        let mut sources = sources();
        let set = |thread: ThreadLanguages, flags| thread.set(table(), flags, None, false);
        let filtered = set(sources.thread, 0x100).unwrap().0;
        assert_eq!(filtered.languages, sources.thread.languages);
        assert_eq!(set(filtered, 1), Ok((sources.thread, None)));
        assert_eq!(set(filtered, 0x300), Err(STATUS_INVALID_PARAMETER));
        let with_list = filtered.set(table(), 0x100, Some(&[0]), false);
        assert_eq!(with_list, Err(STATUS_INVALID_PARAMETER));
        let with_count = filtered.set(table(), 0x100, None, true);
        assert_eq!(with_count, Err(STATUS_INVALID_PARAMETER));

        // French and German use code page 1252; English is legible on every console.
        sources.thread = filtered;
        sources.ansi_code_page = 932;
        assert_eq!(
            text(&thread_languages(table(), 0, &sources), false),
            "en-GB\0en-US\0en\0\0"
        );
        sources.ansi_code_page = 1252;
        assert_eq!(
            text(&thread_languages(table(), 0, &sources), false),
            "fr-BE\0de-DE\0en-GB\0en-US\0en\0\0"
        );
    }
}
