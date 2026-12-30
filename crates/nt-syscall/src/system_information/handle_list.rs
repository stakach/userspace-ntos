//! `SYSTEM_HANDLE_INFORMATION` and `SYSTEM_HANDLE_INFORMATION_EX`.

use super::{put_u16, put_u32, put_u64};
use alloc::vec::Vec;

pub const SYSTEM_HANDLE_INFORMATION_CLASS: u32 = 16;
pub const SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS: u32 = 64;

const HEADER_SIZE: usize = 0x08;
const ENTRY_SIZE: usize = 0x18;
const EXTENDED_HEADER_SIZE: usize = 0x10;
const EXTENDED_ENTRY_SIZE: usize = 0x28;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemHandle {
    pub process_id: u64,
    pub handle: u64,
    pub granted_access: u32,
    /// `OBJ_PROTECT_CLOSE` and `OBJ_INHERIT`.
    pub attributes: u32,
    pub object_type_index: u8,
}

/// The list in the layout of `class`. The object's address stays zero: Windows shows it only to a
/// program that may debug the system, and here an object need not have one.
pub fn encode_handle_list(class: u32, handles: impl Iterator<Item = SystemHandle>) -> Vec<u8> {
    let extended = class == SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS;
    let mut output = alloc::vec![0; if extended { EXTENDED_HEADER_SIZE } else { HEADER_SIZE }];
    let mut count = 0u32;
    for handle in handles {
        let at = output.len();
        if extended {
            output.resize(at + EXTENDED_ENTRY_SIZE, 0);
            let entry = &mut output[at..];
            put_u64(entry, 0x08, handle.process_id);
            put_u64(entry, 0x10, handle.handle);
            put_u32(entry, 0x18, handle.granted_access);
            put_u16(entry, 0x1e, handle.object_type_index.into());
            put_u32(entry, 0x20, handle.attributes);
        } else {
            // The older record has 16 bits for a process and a handle.
            output.resize(at + ENTRY_SIZE, 0);
            let entry = &mut output[at..];
            put_u16(entry, 0x00, handle.process_id as u16);
            entry[0x04] = handle.object_type_index;
            entry[0x05] = handle.attributes as u8;
            put_u16(entry, 0x06, handle.handle as u16);
            put_u32(entry, 0x10, handle.granted_access);
        }
        count += 1;
    }
    put_u32(&mut output, 0, count);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    const HANDLES: [SystemHandle; 2] = [
        SystemHandle {
            process_id: 0x8c,
            handle: 0x40,
            granted_access: 0x001F_0003,
            attributes: 3,
            object_type_index: 11,
        },
        SystemHandle {
            process_id: 0x1_0004,
            handle: 0x1_0008,
            granted_access: 0x20019,
            attributes: 0,
            object_type_index: 21,
        },
    ];

    #[test]
    fn the_older_list_has_16_bit_ids() {
        let list = encode_handle_list(16, HANDLES.into_iter());
        assert_eq!(list.len(), 8 + 2 * 24);
        assert_eq!(list[..8], [2, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(list[8..16], [0x8c, 0, 0, 0, 11, 3, 0x40, 0]);
        assert_eq!(list[16..24], [0; 8], "no object address");
        assert_eq!(list[24..28], 0x001F_0003u32.to_le_bytes());
        assert_eq!(list[32..40], [4, 0, 0, 0, 21, 0, 8, 0]);
    }

    #[test]
    fn the_extended_list_has_whole_ids() {
        let list = encode_handle_list(64, HANDLES.into_iter());
        assert_eq!(list.len(), 16 + 2 * 40);
        assert_eq!(list[..16], [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let entry = &list[56..];
        assert_eq!(entry[..8], [0; 8], "no object address");
        assert_eq!(entry[8..16], 0x1_0004u64.to_le_bytes());
        assert_eq!(entry[16..24], 0x1_0008u64.to_le_bytes());
        assert_eq!(entry[24..28], 0x20019u32.to_le_bytes());
        assert_eq!(entry[28..32], [0, 0, 21, 0]);
        assert_eq!(entry[32..40], [0; 8]);
        assert_eq!(list[16 + 32..][..4], 3u32.to_le_bytes());
    }

    #[test]
    fn an_empty_list_is_its_header() {
        assert_eq!(encode_handle_list(16, core::iter::empty()), [0; 8]);
        assert_eq!(encode_handle_list(64, core::iter::empty()), [0; 16]);
    }
}
