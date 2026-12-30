//! The names of a process image: its NT path, and its path below a drive letter.

extern crate alloc;

use crate::{canonical_hosted_nt_image_path, HostedImageRoot, MAX_EXE_LEAF, MAX_NT_IMAGE_PATH};
use alloc::vec::Vec;

/// The file name of a process image. NT looks at the image and not at its name, so every name a
/// file can have is good. The catalog keeps bytes: only ASCII for now.
pub fn process_image_leaf(path: &[u8]) -> Option<&[u8]> {
    let leaf = path.rsplit(|&byte| byte == b'\\').next()?;
    let good = |&byte: &u8| {
        matches!(byte, b' '..=b'~') && !matches!(byte, b'"' | b'*' | b'/' | b':' | b'<' | b'>' | b'?' | b'|')
    };
    (!leaf.is_empty() && leaf.len() <= MAX_EXE_LEAF && leaf.iter().all(good)).then_some(leaf)
}

/// Name an image by the File it was opened as. `path` starts at the root of the volume `device`;
/// `installed_root` is given only when that is the volume the system is installed on. An image
/// that is not a system image is named by its volume. The name never selects the image.
pub fn process_image_name(
    installed_root: Option<&[u8]>,
    device: &[u8],
    path: &[u8],
    out: &mut [u8; MAX_NT_IMAGE_PATH],
) -> Option<(usize, HostedImageRoot)> {
    if let Some(system) = installed_root
        .and_then(|root| canonical_hosted_nt_image_path(path, root, out))
    {
        return Some(system);
    }
    process_image_leaf(path)?;
    let len = device.len().checked_add(path.len())?;
    if device.is_empty() || !path.starts_with(b"\\") || len > out.len() {
        return None;
    }
    out[..device.len()].copy_from_slice(device);
    out[device.len()..len].copy_from_slice(path);
    Some((len, HostedImageRoot::Volume))
}

/// The path below the first drive letter whose link names `device`. `links` are the names and
/// targets of the links in the DOS device directory.
pub fn dos_drive_path<'a>(
    links: impl Iterator<Item = (&'a [u8], &'a [u8])>,
    device: &[u16],
    path: &[u16],
) -> Option<Vec<u16>> {
    let names_device = |target: &[u8]| {
        target.len() == device.len()
            && target.iter().zip(device).all(|(byte, &unit)| {
                u8::try_from(unit).is_ok_and(|unit| unit.eq_ignore_ascii_case(byte))
            })
    };
    let letter = links
        .filter_map(|(name, target)| match name {
            [letter, b':'] if letter.is_ascii_alphabetic() && names_device(target) => {
                Some(letter.to_ascii_uppercase())
            }
            _ => None,
        })
        .min()?;
    let mut dos = Vec::new();
    dos.try_reserve_exact(path.len().checked_add(2)?).ok()?;
    dos.extend([u16::from(letter), u16::from(b':')]);
    dos.extend_from_slice(path);
    Some(dos)
}
