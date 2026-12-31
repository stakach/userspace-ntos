//! The volume names, `Volume{GUID}`, that the mount manager made links of.
//!
//! `IoVolumeDeviceToGuid` cannot ask the mount manager: a file system calls it while it mounts a
//! volume, and the mount manager opens volumes with its own lock held.

use alloc::vec::Vec;

use crate::{IoManager, ObjectManagerPort};
use nt_status::NtStatus;
use nt_types::NtPath;

/// The links that name a volume, each with the device it leads to.
#[derive(Default)]
pub(crate) struct VolumeNames(Vec<(NtPath, NtPath)>);

impl VolumeNames {
    /// So that recording a name cannot fail once its link exists.
    pub(crate) fn reserve(&mut self) -> Result<(), NtStatus> {
        self.0.try_reserve(1).map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)
    }

    pub(crate) fn created(&mut self, link: &NtPath, device: &NtPath) {
        if guid_text(link).is_some() {
            self.0.push((link.clone(), device.clone()));
        }
    }

    pub(crate) fn deleted(&mut self, link: &NtPath) {
        self.0.retain(|(known, _)| known != link);
    }

    fn of_device(&self, device: &NtPath) -> Option<[u16; GUID_LEN]> {
        self.0.iter().find(|(_, target)| target == device).and_then(|(link, _)| guid_text(link))
    }
}

/// `{8-4-4-4-12}`.
const GUID_LEN: usize = 38;

/// The GUID in braces at the end of `…\Volume{GUID}`.
fn guid_text(link: &NtPath) -> Option<[u16; GUID_LEN]> {
    const PATTERN: &[u8] = br"\Volume{********-****-****-****-************}";
    let link = link.to_unicode_string();
    let units = link.as_units();
    let name = &units[units.len().checked_sub(PATTERN.len())?..];
    let matches = name.iter().zip(PATTERN).all(|(unit, expected)| match *expected {
        b'*' => u8::try_from(*unit).is_ok_and(|digit| digit.is_ascii_hexdigit()),
        expected => *unit == u16::from(expected),
    });
    matches.then(|| name[PATTERN.len() - GUID_LEN..].try_into().unwrap())
}

impl<P: ObjectManagerPort> IoManager<P> {
    /// The GUID, in braces, by which the mount manager names the volume on `device`.
    pub fn volume_guid(&self, device: &NtPath) -> Option<[u16; GUID_LEN]> {
        self.volume_names.of_device(device)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MockObjectPort;

    const GUID: &str = "{0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0}";

    fn path(text: &str) -> NtPath {
        NtPath::parse_str(text).unwrap()
    }

    fn guid(io: &IoManager<MockObjectPort>, device: &str) -> Option<alloc::string::String> {
        io.volume_guid(&path(device)).map(|text| alloc::string::String::from_utf16(&text).unwrap())
    }

    #[test]
    fn a_volume_has_its_name_as_long_as_the_link_exists() {
        let mut io = IoManager::new(MockObjectPort::new());
        let (letter, name) = (path(r"\??\E:"), path(&alloc::format!(r"\??\Volume{GUID}")));
        let device = path(r"\Device\HarddiskVolume2");
        io.create_symbolic_link(&letter, &device).unwrap();
        assert_eq!(guid(&io, r"\Device\HarddiskVolume2"), None);
        io.create_symbolic_link(&name, &device).unwrap();
        assert_eq!(guid(&io, r"\Device\HarddiskVolume2").as_deref(), Some(GUID));
        assert_eq!(guid(&io, r"\Device\HarddiskVolume1"), None);
        io.delete_symbolic_link(&letter).unwrap();
        assert!(guid(&io, r"\Device\HarddiskVolume2").is_some());
        io.delete_symbolic_link(&name).unwrap();
        assert_eq!(guid(&io, r"\Device\HarddiskVolume2"), None);
    }

    #[test]
    fn a_link_that_was_refused_names_nothing() {
        let mut io = IoManager::new(MockObjectPort::new());
        let name = path(&alloc::format!(r"\??\Volume{GUID}"));
        io.create_symbolic_link(&name, &path(r"\Device\HarddiskVolume1")).unwrap();
        io.create_symbolic_link(&name, &path(r"\Device\HarddiskVolume2")).unwrap_err();
        assert_eq!(guid(&io, r"\Device\HarddiskVolume2"), None);
        assert!(guid(&io, r"\Device\HarddiskVolume1").is_some());
    }

    #[test]
    fn only_a_whole_volume_name_counts() {
        for link in [r"\??\Volume{0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", r"\??\Volume",
            r"\??\MyVolume{0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0}",
            r"\??\Volume{0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1fx}"]
        {
            assert!(guid_text(&path(link)).is_none(), "{link}");
        }
    }
}
