//! `RtlLcidToLocaleName` and `RtlLocaleNameToLcid`. The order of the checks is the one ReactOS's
//! `apitests/ntdll/RtlLocale.c` records from Windows.

use nt_nls::locale::{LocaleEntry, LocaleString, LocaleTable};

/// `RTL_LOCALE_ALLOW_NEUTRAL_NAMES`: accept a language without a country.
pub const ALLOW_NEUTRAL_NAMES: u32 = 2;
const NAME_TO_LCID_FLAGS: u32 = 3;

const LOCALE_USER_DEFAULT: u32 = 0x0400;
const LOCALE_SYSTEM_DEFAULT: u32 = 0x0800;
const LOCALE_CUSTOM_DEFAULT: u32 = 0x0c00;
const LOCALE_CUSTOM_UI_DEFAULT: u32 = 0x1400;

const STATUS_UNSUCCESSFUL: u32 = 0xc000_0001;
const STATUS_INVALID_PARAMETER_1: u32 = 0xc000_00ef;
const STATUS_INVALID_PARAMETER_2: u32 = 0xc000_00f0;
const STATUS_INVALID_PARAMETER_3: u32 = 0xc000_00f1;

/// Where locales and the defaults come from.
pub trait Locales {
    fn table(&self) -> Result<LocaleTable<'static>, u32>;
    /// The LCID the system was started with.
    fn system_default(&self) -> Result<u32, u32>;
    /// The LCID of the calling thread's user.
    fn user_default(&self) -> Result<u32, u32>;
}

/// The name of `lcid`. `has_output` is whether the caller passed somewhere to put it.
pub fn lcid_to_locale_name(
    locales: &impl Locales,
    lcid: u32,
    has_output: bool,
    flags: u32,
) -> Result<LocaleString<'static>, u32> {
    if flags & !ALLOW_NEUTRAL_NAMES != 0 {
        return Err(STATUS_INVALID_PARAMETER_3);
    }
    if !has_output {
        return Err(STATUS_INVALID_PARAMETER_2);
    }
    let lcid = match lcid {
        LOCALE_USER_DEFAULT => locales.user_default()?,
        LOCALE_SYSTEM_DEFAULT | LOCALE_CUSTOM_DEFAULT => locales.system_default()?,
        LOCALE_CUSTOM_UI_DEFAULT => return Err(STATUS_UNSUCCESSFUL),
        lcid => lcid,
    };
    Ok(admit(locales.table()?.by_lcid(lcid), flags)?.name)
}

/// The LCID of `name`. `has_output` is whether the caller passed somewhere to put it.
pub fn locale_name_to_lcid(
    locales: &impl Locales,
    name: Option<impl Iterator<Item = u16> + Clone>,
    has_output: bool,
    flags: u32,
) -> Result<u32, u32> {
    let name = name.ok_or(STATUS_INVALID_PARAMETER_1)?;
    if !has_output {
        return Err(STATUS_INVALID_PARAMETER_2);
    }
    if flags & !NAME_TO_LCID_FLAGS != 0 {
        return Err(STATUS_INVALID_PARAMETER_3);
    }
    Ok(admit(locales.table()?.by_name(name), flags)?.lcid)
}

fn admit(entry: Option<LocaleEntry<'static>>, flags: u32) -> Result<LocaleEntry<'static>, u32> {
    entry
        .filter(|entry| {
            flags & ALLOW_NEUTRAL_NAMES != 0 || entry.locale.is_neutral() == Some(false)
        })
        .ok_or(STATUS_INVALID_PARAMETER_1)
}

#[cfg(test)]
pub(crate) mod tests {
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::*;

    /// Each locale's name, LCID and parent, in the order of their names.
    const LOCALES: [(&str, u32, &str); 9] = [
        ("", 0x7f, ""),
        ("de", 0x07, ""),
        ("de-DE", 0x407, "de"),
        ("en", 0x09, ""),
        ("en-GB", 0x809, "en"),
        ("en-US", 0x409, "en"),
        ("fr", 0x0c, ""),
        ("fr-BE", 0x80c, "fr"),
        ("fr-FR", 0x40c, "fr"),
    ];

    /// The parts of a `locale.nls` the reader uses.
    pub(crate) fn table() -> LocaleTable<'static> {
        const TABLE: usize = 0x20;
        const SIZE: usize = 0x118;
        let count = LOCALES.len();
        let (locales, lcids) = (0x48, 0x48 + count * SIZE);
        let (names, strings) = (lcids + 8 * count, lcids + 16 * count);
        let mut file = alloc::vec![0u8; TABLE + strings];
        let string = |file: &mut Vec<u8>, text: &str| {
            let at = (file.len() - TABLE - strings) / 2;
            let units = core::iter::once(text.len() as u16)
                .chain(text.encode_utf16())
                .chain([0]);
            file.extend(units.flat_map(u16::to_le_bytes));
            at as u32
        };
        let word = |file: &mut Vec<u8>, at: usize, value: usize| {
            file[TABLE + at..][..2].copy_from_slice(&(value as u16).to_le_bytes());
        };
        let ulong = |file: &mut Vec<u8>, at: usize, value: u32| {
            file[TABLE + at..][..4].copy_from_slice(&value.to_le_bytes());
        };
        file[0x10] = TABLE as u8;
        for (at, value) in [(0x1e, count), (0x20, count), (0x22, SIZE), (0x28, count)] {
            word(&mut file, at, value);
        }
        for (at, value) in [
            (0x24, locales),
            (0x2c, lcids),
            (0x30, names),
            (0x40, strings),
        ] {
            ulong(&mut file, at, value as u32);
        }
        let mut by_lcid = Vec::new();
        for (index, (name, lcid, parent)) in LOCALES.into_iter().enumerate() {
            let data = locales + index * SIZE;
            let name_at = string(&mut file, name);
            let parent_at = string(&mut file, parent);
            ulong(&mut file, data, name_at);
            word(&mut file, data + 0x08, lcid as usize);
            word(
                &mut file,
                data + 0x18,
                usize::from(lcid > 0x3ff || lcid == 0x7f),
            );
            word(&mut file, data + 0x6e, 1252);
            ulong(&mut file, data + 0xb8, parent_at);
            ulong(&mut file, data + 0x114, name_at);
            word(&mut file, names + 8 * index, name_at as usize);
            word(&mut file, names + 8 * index + 2, index);
            ulong(&mut file, names + 8 * index + 4, lcid);
            by_lcid.push((lcid, index, name_at as usize));
        }
        by_lcid.sort();
        for (at, (lcid, index, name)) in by_lcid.into_iter().enumerate() {
            ulong(&mut file, lcids + 8 * at, lcid);
            word(&mut file, lcids + 8 * at + 4, index);
            word(&mut file, lcids + 8 * at + 6, name);
        }
        LocaleTable::new(file.leak()).unwrap()
    }

    struct German;
    impl Locales for German {
        fn table(&self) -> Result<LocaleTable<'static>, u32> {
            Ok(table())
        }
        fn system_default(&self) -> Result<u32, u32> {
            Ok(0x407)
        }
        fn user_default(&self) -> Result<u32, u32> {
            Ok(0x80c)
        }
    }

    fn name(lcid: u32, flags: u32) -> Result<String, u32> {
        let name = lcid_to_locale_name(&German, lcid, true, flags)?;
        Ok(String::from_utf16(&name.units().collect::<Vec<_>>()).unwrap())
    }

    fn lcid(name: &str, flags: u32) -> Result<u32, u32> {
        locale_name_to_lcid(&German, Some(name.encode_utf16()), true, flags)
    }

    #[test]
    fn a_language_without_a_country_needs_the_flag() {
        assert_eq!(name(0x409, 0).as_deref(), Ok("en-US"));
        assert_eq!(name(0x7f, 0).as_deref(), Ok(""));
        assert_eq!(name(9, 0), Err(STATUS_INVALID_PARAMETER_1));
        assert_eq!(name(9, 2).as_deref(), Ok("en"));
        assert_eq!((lcid("eN-uS", 0), lcid("", 0)), (Ok(0x409), Ok(0x7f)));
        assert_eq!(lcid("en", 1), Err(STATUS_INVALID_PARAMETER_1));
        assert_eq!((lcid("en", 2), lcid("en", 3)), (Ok(9), Ok(9)));
    }

    #[test]
    fn default_lcids_are_the_users_and_the_systems() {
        assert_eq!(name(0x400, 0).as_deref(), Ok("fr-BE"));
        assert_eq!(name(0x800, 0).as_deref(), Ok("de-DE"));
        assert_eq!(name(0xc00, 0).as_deref(), Ok("de-DE"));
        assert_eq!(name(0x1000, 2), Err(STATUS_INVALID_PARAMETER_1));
        assert_eq!(name(0x1400, 2), Err(STATUS_UNSUCCESSFUL));
        assert_eq!(
            lcid("!sys-default-locale", 0),
            Err(STATUS_INVALID_PARAMETER_1)
        );
    }

    #[test]
    fn the_first_bad_parameter_in_windows_order_is_reported() {
        for (lcid, output, flags, status) in [
            (0x409, true, 1, STATUS_INVALID_PARAMETER_3),
            (0x409, false, 8, STATUS_INVALID_PARAMETER_3),
            (0xf2ee, false, 0, STATUS_INVALID_PARAMETER_2),
            (0xf2ee, true, 0, STATUS_INVALID_PARAMETER_1),
            (0x10_0409, true, 0, STATUS_INVALID_PARAMETER_1),
        ] {
            assert_eq!(
                lcid_to_locale_name(&German, lcid, output, flags),
                Err(status)
            );
        }
        for (name, output, flags, status) in [
            (None, false, 8, STATUS_INVALID_PARAMETER_1),
            (Some("en-UX"), false, 0, STATUS_INVALID_PARAMETER_2),
            (Some("en-US"), false, 8, STATUS_INVALID_PARAMETER_2),
            (Some("en-US"), true, 4, STATUS_INVALID_PARAMETER_3),
            (Some("en-UX"), true, 0, STATUS_INVALID_PARAMETER_1),
        ] {
            let name = name.map(str::encode_utf16);
            assert_eq!(
                locale_name_to_lcid(&German, name, output, flags),
                Err(status)
            );
        }
    }
}
