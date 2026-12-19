//! Counted fields for the bounded font path receipts. All input is already owned or captured.

pub(super) const WIDE_SAMPLE_UNITS: usize = 260;

pub(super) fn is_fonts_registry_key(path: &str) -> bool {
    if !path.starts_with('\\') || path.ends_with('\\') {
        return false;
    }
    let mut components = path.split('\\').filter(|part| !part.is_empty());
    for expected in [
        "Registry",
        "Machine",
        "Software",
        "Microsoft",
        "Windows NT",
        "CurrentVersion",
        "Fonts",
    ] {
        if !components
            .next()
            .is_some_and(|part| part.eq_ignore_ascii_case(expected))
        {
            return false;
        }
    }
    components.next().is_none()
}

fn take_component(units: &[u16]) -> (&[u16], &[u16]) {
    let start = units
        .iter()
        .position(|&unit| unit != u16::from(b'\\'))
        .unwrap_or(units.len());
    let units = &units[start..];
    let end = units
        .iter()
        .position(|&unit| unit == u16::from(b'\\'))
        .unwrap_or(units.len());
    units.split_at(end)
}

fn component_matches(units: &[u16], expected: &[u8]) -> bool {
    units.len() == expected.len()
        && units.iter().zip(expected).all(|(&unit, &byte)| {
            u8::try_from(unit).is_ok_and(|ascii| ascii.eq_ignore_ascii_case(&byte))
        })
}

pub(super) fn is_systemroot_fonts_path(units: &[u16]) -> bool {
    if units.first() != Some(&u16::from(b'\\')) {
        return false;
    }
    let (root, rest) = take_component(units);
    let (directory, tail) = take_component(rest);
    component_matches(root, b"SystemRoot")
        && component_matches(directory, b"Fonts")
        && !tail.is_empty()
}

/// Parse only the counted name and data in a root-owned KEY_VALUE_FULL_INFORMATION result.
/// Empty data uses the builder's absent data offset; never include alignment padding or capacity.
pub(super) fn full_value_fields(class: u64, bytes: &[u8]) -> Option<(u32, &[u8], &[u8])> {
    if !matches!(class, 1 | 3) || bytes.len() < 20 {
        return None;
    }
    let word = |offset: usize| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
    let ty = word(4);
    let data_offset = word(8) as usize;
    let data_len = word(12) as usize;
    let name_end = 20usize.checked_add(word(16) as usize)?;
    let name = bytes.get(20..name_end)?;
    let data = if data_len == 0 {
        &[][..]
    } else {
        if data_offset < name_end {
            return None;
        }
        bytes.get(data_offset..data_offset.checked_add(data_len)?)?
    };
    Some((ty, name, data))
}

/// A prefix of complete UTF-16LE units only. The caller reports the full byte
/// extent and whether the observed prefix covers it, including any odd tail.
pub(super) fn sample_utf16_le(bytes: &[u8]) -> (&[u8], Option<usize>) {
    let sample = &bytes[..bytes.len().min(WIDE_SAMPLE_UNITS * 2) & !1];
    let first_nul = sample.chunks_exact(2).position(|unit| unit == [0, 0]);
    (sample, first_nul)
}

/// Independently qualify a likely font value by its counted TrueType title suffix.
/// The released loader writes this suffix. A local broker handle is not key authority.
pub(super) fn is_likely_font_value(ty: u32, name: &[u8]) -> bool {
    const SUFFIX: &[u8] = b" (TrueType)";
    if ty != 1 || name.len() % 2 != 0 || name.len() <= SUFFIX.len() * 2 {
        return false;
    }
    name[name.len() - SUFFIX.len() * 2..]
        .chunks_exact(2)
        .zip(SUFFIX)
        .all(|(pair, byte)| pair[1] == 0 && pair[0].eq_ignore_ascii_case(byte))
}

/// Local SET observes the already captured UTF-8 name, independently of any
/// key identity. Match the same conventional TrueType suffix as copyout.
pub(super) fn is_likely_font_set_name(ty: u64, name: &[u8]) -> bool {
    const SUFFIX: &[u8] = b" (TrueType)";
    ty == 1
        && name.len() > SUFFIX.len()
        && name[name.len() - SUFFIX.len()..].eq_ignore_ascii_case(SUFFIX)
        && core::str::from_utf8(name).is_ok()
        && !name.contains(&0)
}

/// Only display a bounded, complete REG_SZ that is shaped like a relative
/// font filename. Other uploads still receive metadata, without raw content.
pub(super) fn font_set_filename(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() > WIDE_SAMPLE_UNITS * 2 || bytes.len() % 2 != 0 {
        return None;
    }
    let filename = bytes.strip_suffix(&[0, 0])?;
    // All the fallback filename extensions are four WCHARs including the dot.
    const EXTENSION_BYTES: usize = 8;
    if filename.len() <= EXTENSION_BYTES {
        return None;
    }
    let extension = &filename[filename.len() - EXTENSION_BYTES..];
    let has_font_extension = [b".ttf", b".ttc", b".otf", b".otc", b".fon", b".fnt"]
        .iter()
        .any(|expected| {
            extension
                .chunks_exact(2)
                .zip(expected.iter())
                .all(|(pair, byte)| pair[1] == 0 && pair[0].eq_ignore_ascii_case(byte))
        });
    if !has_font_extension {
        return None;
    }
    let units = filename
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
    if !core::char::decode_utf16(units).all(|character| {
        character.is_ok_and(|ch| {
            !ch.is_control() && !matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
    }) {
        return None;
    }
    Some(bytes)
}
