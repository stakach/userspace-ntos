//! What NT's drive letter assignment sends to the mount manager.

use alloc::vec::Vec;
use nt_types::NtPath;

pub const MOUNT_MANAGER_DEVICE: &str = r"\Device\MountPointManager";

/// `CTL_CODE(MOUNTMGRCONTROLTYPE, 0, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)`.
pub const IOCTL_MOUNTMGR_CREATE_POINT: u32 = 0x006D_C000;

/// `CTL_CODE(MOUNTMGRCONTROLTYPE, 5, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)`.
/// From then on the mount manager gives every volume without a drive letter one. It takes no
/// input and has no output.
pub const IOCTL_MOUNTMGR_AUTO_DL_ASSIGNMENTS: u32 = 0x006D_C014;

const HEADER_LEN: usize = 8;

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
    fn only_a_letter_makes_a_request() {
        let device = NtPath::parse_str(r"\Device\HarddiskVolume1").unwrap();
        for no_letter in [b'1', b':', 0, 0xc4] {
            assert!(drive_letter_request(no_letter, &device).is_none());
        }
    }
}
