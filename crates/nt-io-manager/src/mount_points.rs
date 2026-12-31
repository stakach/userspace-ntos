//! What the kernel sends to the mount manager: NT's drive letter assignment, and the question for
//! a volume's GUID name.

use alloc::vec::Vec;
use nt_types::NtPath;

pub const MOUNT_MANAGER_DEVICE: &str = r"\Device\MountPointManager";

/// `CTL_CODE(MOUNTMGRCONTROLTYPE, 0, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)`.
pub const IOCTL_MOUNTMGR_CREATE_POINT: u32 = 0x006D_C000;

/// `CTL_CODE(MOUNTMGRCONTROLTYPE, 5, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)`.
/// From then on the mount manager gives every volume without a drive letter one. It takes no
/// input and has no output.
pub const IOCTL_MOUNTMGR_AUTO_DL_ASSIGNMENTS: u32 = 0x006D_C014;

/// `CTL_CODE(MOUNTMGRCONTROLTYPE, 2, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
pub const IOCTL_MOUNTMGR_QUERY_POINTS: u32 = 0x006D_0008;

/// `CTL_CODE(MOUNTDEVCONTROLTYPE, 2, METHOD_BUFFERED, FILE_ANY_ACCESS)`: a volume device answers
/// with a `MOUNTDEV_NAME`, its length and its name.
pub const IOCTL_MOUNTDEV_QUERY_DEVICE_NAME: u32 = 0x004D_0008;

const HEADER_LEN: usize = 8;

/// `MOUNTMGR_MOUNT_POINT`: offset and length of a link, a unique id and a device name.
const MOUNT_POINT_LEN: usize = 24;

/// A `MOUNTMGR_MOUNT_POINT` that asks for every link to the device of a `MOUNTDEV_NAME`.
pub fn links_of_device(device: &[u8]) -> Option<Vec<u8>> {
    let len = u16::from_le_bytes([*device.first()?, *device.get(1)?]);
    let name = device.get(2..2 + usize::from(len))?;
    let mut request = Vec::new();
    request.try_reserve_exact(MOUNT_POINT_LEN + name.len()).ok()?;
    request.extend_from_slice(&[0; 16]);
    request.extend_from_slice(&(MOUNT_POINT_LEN as u32).to_le_bytes());
    request.extend_from_slice(&u32::from(len).to_le_bytes());
    request.extend_from_slice(name);
    Some(request)
}

/// The size of the whole answer, which the mount manager tells even when it did not fit.
pub fn answer_size(answer: &[u8]) -> Option<u32> {
    word(answer, 0)
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// The volume name among the links of a `MOUNTMGR_MOUNT_POINTS`: `\??\Volume{…}`.
pub fn volume_name(answer: &[u8]) -> Option<Vec<u16>> {
    let count = word(answer, 4)? as usize;
    answer.get(HEADER_LEN..)?.chunks_exact(MOUNT_POINT_LEN).take(count).find_map(|point| {
        let at = word(point, 0)? as usize;
        let len = word(point, 4)? as usize & 0xFFFF;
        let link = answer.get(at..at.checked_add(len)?)?;
        is_volume_name(link).then(|| {
            link.chunks_exact(2).map(|unit| u16::from_le_bytes([unit[0], unit[1]])).collect()
        })
    })
}

/// Where the braces of a GUID begin in a volume name.
pub const VOLUME_NAME_GUID: usize = 10;

/// `MOUNTMGR_IS_VOLUME_NAME`, without the form that ends in a backslash.
fn is_volume_name(link: &[u8]) -> bool {
    const PATTERN: &[u8] = br"\??\Volume{********-****-****-****-************}";
    link.len() == PATTERN.len() * 2
        && link.chunks_exact(2).zip(PATTERN).all(|(unit, expected)| {
            unit[1] == 0 && (*expected == b'*' || unit[0] == *expected)
        })
}

/// A `MOUNTMGR_CREATE_POINT_INPUT` that gives `device` the drive letter `letter`. `None` for
/// something that is no letter, for a name too long for the request, or without memory.
pub fn drive_letter_request(letter: u8, device: &NtPath) -> Option<Vec<u8>> {
    if !letter.is_ascii_alphabetic() {
        return None;
    }
    let link = [b"\\DosDevices\\".as_slice(), &[letter.to_ascii_uppercase(), b':']];
    let link_units = link.iter().map(|part| part.len()).sum::<usize>();
    let device = device.to_unicode_string();
    let device_offset = HEADER_LEN + link_units * 2;
    let device_len = device.as_units().len() * 2;
    let len = device_offset + device_len;
    u16::try_from(len).ok()?;
    let mut request = Vec::new();
    request.try_reserve_exact(len).ok()?;
    for word in [HEADER_LEN, link_units * 2, device_offset, device_len] {
        request.extend_from_slice(&(word as u16).to_le_bytes());
    }
    for unit in link.iter().copied().flatten() {
        request.extend_from_slice(&u16::from(*unit).to_le_bytes());
    }
    for unit in device.as_units() {
        request.extend_from_slice(&unit.to_le_bytes());
    }
    Some(request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    fn field(request: &[u8], index: usize) -> usize {
        u16::from_le_bytes([request[index * 2], request[index * 2 + 1]]) as usize
    }

    fn name(request: &[u8], offset: usize, len: usize) -> String {
        let units: Vec<u16> = request[offset..offset + len]
            .chunks(2)
            .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
            .collect();
        String::from_utf16(&units).unwrap()
    }

    #[test]
    fn the_request_names_the_link_and_the_device() {
        let device = NtPath::parse_str(r"\Device\HarddiskVolume1").unwrap();
        let request = drive_letter_request(b'c', &device).unwrap();
        let [link_at, link_len, device_at, device_len] = [0, 1, 2, 3].map(|i| field(&request, i));
        assert_eq!(name(&request, link_at, link_len), r"\DosDevices\C:");
        assert_eq!(name(&request, device_at, device_len), r"\Device\HarddiskVolume1");
        assert_eq!((link_at, device_at, request.len()),
            (8, link_at + link_len, device_at + device_len));
    }

    #[test]
    fn a_volume_is_asked_for_by_its_device_name() {
        let device: Vec<u8> = [8u16].iter().copied().chain("\\Vol".encode_utf16())
            .flat_map(u16::to_le_bytes).chain([0xEE]).collect();
        let request = links_of_device(&device).unwrap();
        assert_eq!(request[..16], [0; 16]);
        assert_eq!((word(&request, 16), word(&request, 20)), (Some(24), Some(8)));
        assert_eq!(name(&request, 24, 8), r"\Vol");
        assert_eq!(request.len(), 32);
        assert!(links_of_device(&device[..9]).is_none() && links_of_device(&[]).is_none());
    }

    #[test]
    fn a_volume_is_named_by_its_guid() {
        const VOLUME: &str = r"\??\Volume{0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0}";
        let answer = |links: &[&str]| {
            let mut points: Vec<u8> = Vec::new();
            let mut names: Vec<u8> = Vec::new();
            for link in links {
                let at = 8 + links.len() * 24 + names.len();
                let bytes: Vec<u8> = link.encode_utf16().flat_map(u16::to_le_bytes).collect();
                points.extend((at as u32).to_le_bytes());
                points.extend((bytes.len() as u32).to_le_bytes());
                points.extend([0; 16]);
                names.extend(bytes);
            }
            let size = 8 + points.len() + names.len();
            let mut answer: Vec<u8> = [size as u32, links.len() as u32].map(u32::to_le_bytes)
                .concat();
            answer.extend(points);
            answer.extend(names);
            answer
        };
        let units: Vec<u16> = VOLUME.encode_utf16().collect();
        let known = answer(&[r"\DosDevices\E:", VOLUME]);
        assert_eq!(volume_name(&known), Some(units.clone()));
        assert_eq!(answer_size(&known), Some(known.len() as u32));
        assert_eq!(units[VOLUME_NAME_GUID], u16::from(b'{'));
        assert_eq!(volume_name(&answer(&[r"\DosDevices\E:"])), None);
        // A broken answer is no name and no fault.
        assert_eq!(volume_name(&known[..known.len() - 1]), None);
        assert_eq!(volume_name(&[]), None);
    }

    #[test]
    fn only_a_letter_makes_a_request() {
        let device = NtPath::parse_str(r"\Device\HarddiskVolume1").unwrap();
        for no_letter in [b'1', b':', 0, 0xc4] {
            assert!(drive_letter_request(no_letter, &device).is_none());
        }
    }
}
