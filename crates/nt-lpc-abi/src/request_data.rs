//! `LPCP_DATA_INFO`: the client buffers a request lets its server read and write.
//!
//! `PORT_MESSAGE.u2.s2.DataInfoOffset` gives its place in the message: a count, then an address
//! and a length for each buffer.

use super::{port_message_total_length, PORT_MESSAGE_HEADER_LEN};

const DATA_INFO_OFFSET: usize = 6;
const ENTRIES_OFFSET: usize = 8;
const ENTRY_BYTES: usize = 16;

/// The data information reaches outside its message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidDataInfo;

/// Every buffer `message` offers, as its address in the client and its length. A message that
/// offers none gives an empty iterator.
pub fn request_data(
    message: &[u8],
) -> Result<impl ExactSizeIterator<Item = (u64, u32)> + '_, InvalidDataInfo> {
    entries(message).map(|entries| {
        entries.iter().map(|entry| {
            let (address, rest) = entry
                .split_first_chunk()
                .expect("an entry holds an address");
            let length = rest.first_chunk().expect("an entry holds a length");
            (u64::from_le_bytes(*address), u32::from_le_bytes(*length))
        })
    })
}

/// Whether the message has data information at all.
pub fn has_request_data(message: &[u8]) -> bool {
    message
        .get(DATA_INFO_OFFSET..DATA_INFO_OFFSET + 2)
        .is_some_and(|offset| offset != [0, 0])
}

fn entries(message: &[u8]) -> Result<&[[u8; ENTRY_BYTES]], InvalidDataInfo> {
    if !has_request_data(message) {
        return Ok(&[]);
    }
    let offset = usize::from(u16::from_le_bytes([
        message[DATA_INFO_OFFSET],
        message[DATA_INFO_OFFSET + 1],
    ]));
    let total = message
        .first_chunk()
        .and_then(|header| port_message_total_length(*header));
    let info = total
        .and_then(|total| message.get(..total))
        .filter(|_| offset >= PORT_MESSAGE_HEADER_LEN)
        .and_then(|message| message.get(offset..))
        // Even an empty list has room for one entry.
        .filter(|info| info.len() >= ENTRIES_OFFSET + ENTRY_BYTES)
        .ok_or(InvalidDataInfo)?;
    let count = u32::from_le_bytes([info[0], info[1], info[2], info[3]]) as usize;
    let entries = info[ENTRIES_OFFSET..].as_chunks().0;
    entries.get(..count).ok_or(InvalidDataInfo)
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate alloc;
    use alloc::{vec, vec::Vec};

    fn message(count: u32, entries: &[(u64, u32)]) -> Vec<u8> {
        let mut message = vec![0; PORT_MESSAGE_HEADER_LEN];
        message[DATA_INFO_OFFSET] = PORT_MESSAGE_HEADER_LEN as u8;
        message.extend(u64::from(count).to_le_bytes());
        for (address, length) in entries {
            message.extend(address.to_le_bytes());
            message.extend(u64::from(*length).to_le_bytes());
        }
        let total = message.len() as u16;
        message[..2].copy_from_slice(&(total - PORT_MESSAGE_HEADER_LEN as u16).to_le_bytes());
        message[2..4].copy_from_slice(&total.to_le_bytes());
        message
    }

    fn read(message: &[u8]) -> Result<Vec<(u64, u32)>, InvalidDataInfo> {
        request_data(message).map(Iterator::collect)
    }

    #[test]
    fn a_request_lists_its_buffers() {
        let offered = [(0x1_0000, 0x20), (0x7ff_0000_1000, 0x3000)];
        assert_eq!(read(&message(2, &offered)), Ok(offered.to_vec()));
        assert_eq!(read(&message(0, &offered)), Ok(Vec::new()));
        let mut none = message(2, &offered);
        none[DATA_INFO_OFFSET] = 0;
        assert_eq!(read(&none), Ok(Vec::new()));
        assert!(!has_request_data(&none));
    }

    #[test]
    fn data_information_must_lie_inside_its_message() {
        let offered = [(0x1_0000, 0x20)];
        assert_eq!(read(&message(2, &offered)), Err(InvalidDataInfo));
        assert_eq!(read(&message(u32::MAX, &offered)), Err(InvalidDataInfo));
        assert_eq!(read(&message(0, &[])), Err(InvalidDataInfo));
        for offset in [8, PORT_MESSAGE_HEADER_LEN as u8 + 8, 0xff] {
            let mut message = message(1, &offered);
            message[DATA_INFO_OFFSET] = offset;
            assert_eq!(read(&message), Err(InvalidDataInfo), "{offset}");
        }
    }
}
