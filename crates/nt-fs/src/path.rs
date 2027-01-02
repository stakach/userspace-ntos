//! NT path model + the Mount Manager (spec §7, §13).
//!
//! A mount point maps a namespace prefix to a file-system volume device. [`MountManager`]
//! resolves a full NT path to a volume-relative path by longest-prefix match (spec §13.3).

use alloc::string::String;
use alloc::vec::Vec;

use nt_nls::case_fold::fold_char;

/// The v0.1 volume device (spec §6.3).
pub const MEMFS_VOLUME: &str = r"\Device\MemFsVolume0";
pub const DOS_DRIVE_FIXED: u8 = 3;

/// Build the process drive view from live DOS links whose targets are registered devices.
/// Missing or unregistered aliases do not contribute a drive bit.
pub fn process_device_map_from_links<'a>(
    links: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    mut registered_drive_type: impl FnMut(&[u8]) -> Option<u8>,
) -> (u32, [u8; 32]) {
    let mut drive_map = 0u32;
    let mut drive_type = [0u8; 32];
    for (name, target) in links {
        if name.len() != 2 || name[1] != b':' {
            continue;
        }
        let letter = name[0].to_ascii_uppercase();
        if !letter.is_ascii_uppercase() {
            continue;
        }
        let Some(kind) = registered_drive_type(target) else {
            continue;
        };
        let index = usize::from(letter - b'A');
        drive_map |= 1u32 << index;
        drive_type[index] = kind;
    }
    (drive_map, drive_type)
}

/// One namespace mount: `prefix` → `target` (a volume-device-relative root) (spec §6.4).
struct Mount {
    prefix: String,
    target: String,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MountError {
    InvalidPrefix,
    InvalidTarget,
}

/// The Mount Manager (spec §13): resolves an NT path to a volume + volume-relative path.
pub struct MountManager {
    mounts: Vec<Mount>,
}

impl Default for MountManager {
    fn default() -> Self {
        Self::new()
    }
}

impl MountManager {
    /// An unconfigured mount table for volumes discovered at runtime.
    pub fn empty() -> Self {
        Self { mounts: Vec::new() }
    }

    /// A Mount Manager with the required v0.1 mounts (spec §13.2): `\SystemRoot` →
    /// `\Device\MemFsVolume0\Windows`, `\??\C:` → `\Device\MemFsVolume0`.
    pub fn new() -> Self {
        let mut m = Self::empty();
        m.mount(r"\SystemRoot", &alloc::format!("{MEMFS_VOLUME}\\Windows"))
            .expect("valid default SystemRoot mount");
        m.mount(r"\??\C:", MEMFS_VOLUME)
            .expect("valid default drive mount");
        m.mount(r"\DosDevices\C:", MEMFS_VOLUME)
            .expect("valid default drive alias");
        m
    }

    pub fn mount(&mut self, prefix: &str, target: &str) -> Result<(), MountError> {
        let prefix = normalize_separators(prefix);
        let target = normalize_separators(target);
        if prefix == "\\" || !prefix.starts_with('\\') || has_parent_component(&prefix) {
            return Err(MountError::InvalidPrefix);
        }
        if !target.starts_with('\\')
            || has_parent_component(&target)
            || split_volume(&target).is_none()
        {
            return Err(MountError::InvalidTarget);
        }
        self.mounts
            .retain(|m| !m.prefix.eq_ignore_ascii_case(&prefix));
        self.mounts.push(Mount { prefix, target });
        Ok(())
    }

    /// Return the NT `PROCESS_DEVICEMAP_INFORMATION.Query` view for the mounted DOS drive letters.
    pub fn process_device_map(&self) -> (u32, [u8; 32]) {
        let mut drive_map = 0u32;
        let mut drive_type = [0u8; 32];
        for mount in &self.mounts {
            if let Some(index) = dos_drive_index(&mount.prefix) {
                drive_map |= 1u32 << index;
                if drive_type[index] == 0 {
                    drive_type[index] = DOS_DRIVE_FIXED;
                }
            }
        }
        (drive_map, drive_type)
    }

    /// Resolve a full NT path to `(volume_device, volume_relative_path)` by longest-prefix match
    /// (spec §13.3). `volume_relative_path` starts with `\` and uses normalized separators.
    pub fn resolve(&self, path: &str) -> Option<(String, String)> {
        let norm = normalize_separators(path);
        if !norm.starts_with('\\') || has_parent_component(&norm) {
            return None;
        }
        // Longest matching mount prefix wins.
        let mut best: Option<&Mount> = None;
        for m in &self.mounts {
            if path_has_prefix(&norm, &m.prefix)
                && best
                    .map(|b| m.prefix.len() > b.prefix.len())
                    .unwrap_or(true)
            {
                best = Some(m);
            }
        }
        let m = best?;
        // The mount target is `\Device\<vol>[\<sub>]`; split off the volume device.
        let rest = &norm[m.prefix.len()..];
        let full_target = alloc::format!("{}{}", m.target, rest);
        split_volume(&full_target)
    }
}

fn has_parent_component(path: &str) -> bool {
    path.split('\\').any(|component| component == "..")
}

/// Collapse `/` → `\` and any run of separators to a single `\`.
pub fn normalize_separators(path: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = false;
    for ch in path.chars() {
        let c = if ch == '/' { '\\' } else { ch };
        if c == '\\' {
            if !prev_sep {
                out.push('\\');
            }
            prev_sep = true;
        } else {
            out.push(c);
            prev_sep = false;
        }
    }
    // Drop a trailing separator (except a lone root).
    if out.len() > 1 && out.ends_with('\\') {
        out.pop();
    }
    out
}

/// Whether an NT object path names the named-pipe filesystem, case-insensitively.
pub fn is_named_pipe_path(path: &[u16]) -> bool {
    const DOS_PIPE: &[u8] = b"\\??\\pipe\\";
    const DOS_DEVICES_PIPE: &[u8] = b"\\dosdevices\\pipe\\";
    const DEVICE_PIPE: &[u8] = b"\\device\\namedpipe\\";

    fn starts_ascii_case_insensitive(path: &[u16], prefix: &[u8]) -> bool {
        path.len() >= prefix.len()
            && path
                .iter()
                .zip(prefix)
                .all(|(&unit, &byte)| unit <= 0x7f && (unit as u8).eq_ignore_ascii_case(&byte))
    }

    starts_ascii_case_insensitive(path, DOS_PIPE)
        || starts_ascii_case_insensitive(path, DOS_DEVICES_PIPE)
        || starts_ascii_case_insensitive(path, DEVICE_PIPE)
}

/// What an NT object path that names the pipe device or its root leaves for the driver's CREATE:
/// nothing for the device itself, a separator for the root directory. `None` for any other path.
pub fn named_pipe_root_name(path: &[u16]) -> Option<&[u16]> {
    const SEPARATOR: u16 = b'\\' as u16;
    const DEVICE: [&[u8]; 3] = [b"\\??\\pipe", b"\\dosdevices\\pipe", b"\\device\\namedpipe"];

    let end = path.iter().rposition(|unit| *unit != SEPARATOR)? + 1;
    let (device, rest) = path.split_at(end);
    DEVICE
        .iter()
        .any(|name| {
            name.len() == device.len()
                && device
                    .iter()
                    .zip(*name)
                    .all(|(&unit, &byte)| unit <= 0x7f && (unit as u8).eq_ignore_ascii_case(&byte))
        })
        .then(|| &rest[..rest.len().min(1)])
}

/// The name for a CREATE, and how the caller spelled it.
#[derive(Clone, Copy, Debug)]
pub struct CreateName<'a> {
    /// The folded path that finds the file.
    pub path: &'a [u8],
    /// The caller's name, with or without its directories. A new entry takes its last component.
    spelling: &'a [u16],
}

impl<'a> CreateName<'a> {
    pub const fn spelled(path: &'a [u8], spelling: &'a [u16]) -> Self {
        Self { path, spelling }
    }

    /// The path as UTF-16LE for an information buffer, with the caller's spelling of its last
    /// component. `None` if it does not fit.
    pub fn encode_utf16le(&self, output: &mut [u8]) -> Option<usize> {
        let path = core::str::from_utf8(self.path).ok()?;
        let leaf = path.rfind('\\').map_or(0, |separator| separator + 1);
        let (parent, leaf) = path.split_at(leaf);
        let mut length = 0;
        let mut push = |unit: u16| -> Option<()> {
            output
                .get_mut(length..length + 2)?
                .copy_from_slice(&unit.to_le_bytes());
            length += 2;
            Some(())
        };
        parent.encode_utf16().try_for_each(&mut push)?;
        match self.leaf_spelling(leaf) {
            Some(spelling) => spelling.iter().copied().try_for_each(&mut push)?,
            None => leaf.encode_utf16().try_for_each(&mut push)?,
        }
        Some(length)
    }

    /// The caller's spelling of `leaf`, the last component of the folded path. The caller can have
    /// used another name of the same directory, as `C:\Windows` is one for the installed root.
    pub(crate) fn leaf_spelling(&self, leaf: &str) -> Option<&'a [u16]> {
        let spelling = self
            .spelling
            .rsplit(is_separator)
            .find(|component| !component.is_empty() && **component != [u16::from(b'.')])?;
        char::decode_utf16(spelling.iter().copied())
            .map(|character| character.ok().map(fold_char))
            .eq(leaf.chars().map(|character| Some(fold_char(character))))
            .then_some(spelling)
    }
}

/// A file that no caller named, such as one the system makes for itself: its name is the path's.
impl<'a> From<&'a [u8]> for CreateName<'a> {
    fn from(path: &'a [u8]) -> Self {
        Self::spelled(path, &[])
    }
}

impl<'a, const LENGTH: usize> From<&'a [u8; LENGTH]> for CreateName<'a> {
    fn from(path: &'a [u8; LENGTH]) -> Self {
        Self::spelled(path, &[])
    }
}

/// A volume-relative path being built: folded components with one separator between two of them.
/// It is UTF-8, in which no byte of a longer character is a separator.
struct VolumePath<'a> {
    out: &'a mut [u8],
    len: usize,
}

impl VolumePath<'_> {
    fn push_byte(&mut self, byte: u8) -> Option<()> {
        *self.out.get_mut(self.len)? = byte;
        self.len += 1;
        Some(())
    }

    /// `.` names the directory it is in. There is no way up, and no stream or drive.
    fn push(&mut self, component: &[u16]) -> Option<()> {
        let is = |text: &[u8]| component.iter().copied().eq(text.iter().map(|&b| u16::from(b)));
        if component.is_empty() || is(b".") {
            return Some(());
        }
        if is(b"..") || component.contains(&u16::from(b':')) {
            return None;
        }
        if self.len != 0 {
            self.push_byte(b'\\')?;
        }
        for character in char::decode_utf16(component.iter().copied()) {
            let mut encoded = [0; 4];
            for &byte in fold_char(character.ok()?).encode_utf8(&mut encoded).as_bytes() {
                self.push_byte(byte)?;
            }
        }
        Some(())
    }

    fn push_system_root(&mut self, system_root: &[u8]) -> Option<()> {
        for &byte in system_root {
            self.push_byte(byte.to_ascii_lowercase())?;
        }
        Some(())
    }
}

fn is_separator(unit: &u16) -> bool {
    *unit == u16::from(b'\\') || *unit == u16::from(b'/')
}

fn is_ascii_name(component: &[u16], name: &[u8]) -> bool {
    component.len() == name.len()
        && component
            .iter()
            .zip(name)
            .all(|(&unit, byte)| unit <= 0x7f && (unit as u8).eq_ignore_ascii_case(byte))
}

fn dos_drive_index(prefix: &str) -> Option<usize> {
    let norm = normalize_separators(prefix);
    let bytes = norm.as_bytes();
    for base in [b"\\??\\" as &[u8], b"\\dosdevices\\" as &[u8]] {
        if bytes.len() == base.len() + 2
            && bytes[..base.len()].eq_ignore_ascii_case(base)
            && bytes[base.len() + 1] == b':'
        {
            let drive = bytes[base.len()].to_ascii_uppercase();
            if drive.is_ascii_uppercase() {
                return Some((drive - b'A') as usize);
            }
        }
    }
    None
}

/// Translate the local NT/DOS path forms used by user-mode file opens into a folded,
/// root-relative path of the executive's mounted volume.
///
/// The hosted PEB exposes the canonical DOS SystemRoot as C:\Windows while the tree may be mounted
/// under another name, `system_root`. Both spellings name the same directory.
pub fn nt_path_to_volume_relative_into(
    path: &[u16],
    system_root: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    if system_root.is_empty()
        || system_root
            .iter()
            .any(|byte| !byte.is_ascii() || matches!(byte, b'\\' | b'/' | b':'))
    {
        return None;
    }
    let mut components = path
        .split(is_separator)
        .filter(|component| !component.is_empty())
        .peekable();
    let mut volume_path = VolumePath { out, len: 0 };
    let first = components.next()?;
    if path.first().is_some_and(is_separator) {
        if is_ascii_name(first, b"systemroot") {
            volume_path.push_system_root(system_root)?;
        } else {
            if !is_ascii_name(first, b"??") && !is_ascii_name(first, b"dosdevices")
                || !is_ascii_name(components.next()?, b"c:")
            {
                return None;
            }
            push_windows(&mut components, system_root, &mut volume_path)?;
        }
    } else {
        // A drive without a separator names the current directory of that drive.
        if !is_ascii_name(first, b"c:") || !path.get(first.len()).is_some_and(is_separator) {
            return None;
        }
        push_windows(&mut components, system_root, &mut volume_path)?;
    }
    for component in components {
        volume_path.push(component)?;
    }
    Some(volume_path.len)
}

fn push_windows<'a>(
    components: &mut core::iter::Peekable<impl Iterator<Item = &'a [u16]>>,
    system_root: &[u8],
    volume_path: &mut VolumePath<'_>,
) -> Option<()> {
    if components
        .next_if(|component| is_ascii_name(component, b"windows"))
        .is_some()
    {
        volume_path.push_system_root(system_root)?;
    }
    Some(())
}

/// Canonicalize a caller's file name for parsing beneath an existing directory FILE_OBJECT.
/// The result is lowercase ASCII, uses `\\` separators, drops `.` and repeated separators, and
/// rejects absolute names, parent traversal, drive prefixes, and output overflow.
pub fn nt_file_relative_path_into(path: &[u16], out: &mut [u8]) -> Option<usize> {
    if path.first().is_none_or(is_separator) {
        return None;
    }
    let mut relative = VolumePath { out, len: 0 };
    for component in path.split(is_separator) {
        relative.push(component)?;
    }
    (relative.len != 0).then_some(relative.len)
}

/// Room for the folded UTF-8 of any name of this length: one UTF-16 unit takes three bytes at most.
pub const fn volume_path_capacity(name: &[u16]) -> usize {
    name.len().saturating_mul(3)
}

pub fn nt_path_to_volume_relative(path: &[u16], system_root: &[u8]) -> Option<Vec<u8>> {
    let mut out = alloc::vec![0u8; volume_path_capacity(path).saturating_add(system_root.len())];
    let len = nt_path_to_volume_relative_into(path, system_root, &mut out)?;
    out.truncate(len);
    Some(out)
}

/// Whether `volume_relative` (the output of [`nt_path_to_volume_relative`] — lowercase, no leading
/// separator) is AT or UNDER one of `prefixes` (each itself a lowercase volume-relative path).
///
/// This is the general "writable mount at prefix P" test (spec §13.4): a namespace subtree is
/// declared writable, and every path inside it — at any depth — belongs to the writable volume.
/// Component-wise, so `profiles2` is NOT under `profiles`.
pub fn is_under_prefix(volume_relative: &[u8], prefixes: &[&[u8]]) -> bool {
    prefixes.iter().any(|prefix| {
        !prefix.is_empty()
            && volume_relative.len() >= prefix.len()
            && volume_relative[..prefix.len()] == **prefix
            && volume_relative
                .get(prefix.len())
                .is_none_or(|byte| *byte == b'\\')
    })
}

/// Resolve an NT path to the WRITABLE volume's relative path, or `None` when the path is outside
/// every writable mount prefix (in which case the caller's read-only namespace still owns it).
///
/// The writable volume shares the read-only volume's namespace convention — the same
/// [`nt_path_to_volume_relative`] canonicalisation — so swapping the backing store (RAM today,
/// FAT write-through later) needs no change above this seam.
pub fn writable_mount_relative(
    path: &[u16],
    system_root: &[u8],
    prefixes: &[&[u8]],
) -> Option<Vec<u8>> {
    let relative = nt_path_to_volume_relative(path, system_root)?;
    is_under_prefix(&relative, prefixes).then_some(relative)
}

pub fn writable_mount_relative_into(
    path: &[u16],
    system_root: &[u8],
    prefixes: &[&[u8]],
    out: &mut [u8],
) -> Option<usize> {
    let len = nt_path_to_volume_relative_into(path, system_root, out)?;
    is_under_prefix(&out[..len], prefixes).then_some(len)
}

/// Case-insensitive component-wise prefix test.
fn path_has_prefix(path: &str, prefix: &str) -> bool {
    let p: Vec<&str> = path.split('\\').filter(|c| !c.is_empty()).collect();
    let q: Vec<&str> = prefix.split('\\').filter(|c| !c.is_empty()).collect();
    q.len() <= p.len() && q.iter().zip(&p).all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// Split `\Device\MemFsVolume0\A\B` into (`\Device\MemFsVolume0`, `\A\B`).
fn split_volume(full: &str) -> Option<(String, String)> {
    let comps: Vec<&str> = full.split('\\').filter(|c| !c.is_empty()).collect();
    // Expect `Device`, `<VolumeName>`, then the relative components.
    if comps.len() < 2 || !comps[0].eq_ignore_ascii_case("Device") {
        return None;
    }
    let volume = alloc::format!("\\{}\\{}", comps[0], comps[1]);
    let mut rel = String::new();
    for c in &comps[2..] {
        rel.push('\\');
        rel.push_str(c);
    }
    if rel.is_empty() {
        rel.push('\\');
    }
    Some((volume, rel))
}
