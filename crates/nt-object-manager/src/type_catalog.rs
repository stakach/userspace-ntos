//! The object types of the kernel as programs see them: their names, their numbers, and the
//! records `NtQueryObject` answers with. A handle list names a type only by its number, so the
//! number a program finds there has to be the one these records carry.

use alloc::vec::Vec;

/// NT numbers its types from 2, in the order in which they were created.
const FIRST_INDEX: u8 = 2;
/// `OBJECT_TYPE_INFORMATION`.
const RECORD_BYTES: usize = 0x68;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NativeObjectType {
    Directory = FIRST_INDEX,
    SymbolicLink,
    Token,
    Job,
    Process,
    Thread,
    UserApcReserve,
    IoCompletionReserve,
    DebugObject,
    Event,
    Mutant,
    Semaphore,
    Timer,
    KeyedEvent,
    WindowStation,
    Desktop,
    IoCompletion,
    File,
    Section,
    Key,
    AlpcPort,
    /// An object of a type that a driver registered.
    Object,
}

impl NativeObjectType {
    pub const ALL: [Self; 22] = [
        Self::Directory,
        Self::SymbolicLink,
        Self::Token,
        Self::Job,
        Self::Process,
        Self::Thread,
        Self::UserApcReserve,
        Self::IoCompletionReserve,
        Self::DebugObject,
        Self::Event,
        Self::Mutant,
        Self::Semaphore,
        Self::Timer,
        Self::KeyedEvent,
        Self::WindowStation,
        Self::Desktop,
        Self::IoCompletion,
        Self::File,
        Self::Section,
        Self::Key,
        Self::AlpcPort,
        Self::Object,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Directory => "Directory",
            Self::SymbolicLink => "SymbolicLink",
            Self::Token => "Token",
            Self::Job => "Job",
            Self::Process => "Process",
            Self::Thread => "Thread",
            Self::UserApcReserve => "UserApcReserve",
            Self::IoCompletionReserve => "IoCompletionReserve",
            Self::DebugObject => "DebugObject",
            Self::Event => "Event",
            Self::Mutant => "Mutant",
            Self::Semaphore => "Semaphore",
            Self::Timer => "Timer",
            Self::KeyedEvent => "KeyedEvent",
            Self::WindowStation => "WindowStation",
            Self::Desktop => "Desktop",
            Self::IoCompletion => "IoCompletion",
            Self::File => "File",
            Self::Section => "Section",
            Self::Key => "Key",
            Self::AlpcPort => "ALPC Port",
            Self::Object => "Object",
        }
    }

    /// `OBJECT_TYPE_INFORMATION.TypeIndex` and the type of a listed handle.
    pub const fn index(self) -> u8 {
        self as u8
    }

    /// `OBJECT_TYPE_INFORMATION` at `address`, followed by the name it points to. `objects` and
    /// `handles` are what the caller counted.
    pub fn information(self, address: u64, objects: u32, handles: u32) -> Vec<u8> {
        let mut record = alloc::vec![0; RECORD_BYTES];
        let name_bytes = self.name().len() as u16 * 2;
        record[0x00..0x02].copy_from_slice(&name_bytes.to_le_bytes());
        record[0x02..0x04].copy_from_slice(&(name_bytes + 2).to_le_bytes());
        let name = address.wrapping_add(RECORD_BYTES as u64);
        record[0x08..0x10].copy_from_slice(&name.to_le_bytes());
        record[0x10..0x14].copy_from_slice(&objects.to_le_bytes());
        record[0x14..0x18].copy_from_slice(&handles.to_le_bytes());
        record[0x54..0x58].copy_from_slice(&0x001F_FFFFu32.to_le_bytes());
        record[0x59] = 1; // MaintainHandleCount
        record[0x5a] = self.index();
        for unit in self.name().encode_utf16().chain([0]) {
            record.extend_from_slice(&unit.to_le_bytes());
        }
        record
    }
}

/// `OBJECT_TYPES_INFORMATION` at `address`: every type, each record at the next multiple of 8.
/// `totals` gives the number of objects and of handles of a type.
pub fn all_types_information(
    address: u64,
    totals: impl Fn(NativeObjectType) -> (u32, u32),
) -> Vec<u8> {
    let mut output = alloc::vec![0; 8];
    output[..4].copy_from_slice(&(NativeObjectType::ALL.len() as u32).to_le_bytes());
    for object_type in NativeObjectType::ALL {
        let at = address.wrapping_add(output.len() as u64);
        let (objects, handles) = totals(object_type);
        output.extend(object_type.information(at, objects, handles));
        output.resize(output.len().next_multiple_of(8), 0);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    fn u16_at(bytes: &[u8], at: usize) -> u16 {
        u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
    }

    fn u64_at(bytes: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
    }

    fn name_at(bytes: &[u8], base: u64, record: usize) -> String {
        let length = usize::from(u16_at(bytes, record));
        assert_eq!(usize::from(u16_at(bytes, record + 2)), length + 2);
        let start = (u64_at(bytes, record + 8) - base) as usize;
        assert_eq!(u16_at(bytes, start + length), 0);
        let units: Vec<u16> = (start..start + length).step_by(2)
            .map(|at| u16_at(bytes, at)).collect();
        String::from_utf16(&units).unwrap()
    }

    #[test]
    fn a_type_carries_its_name_and_number() {
        let record = NativeObjectType::Key.information(0x1000, 3, 5);
        assert_eq!(record.len(), 0x68 + 8);
        assert_eq!(name_at(&record, 0x1000, 0), "Key");
        assert_eq!(record[0x10..0x18], [3, 0, 0, 0, 5, 0, 0, 0]);
        assert_eq!(record[0x54..0x58], 0x001F_FFFFu32.to_le_bytes());
        assert_eq!(record[0x59..0x5b], [1, NativeObjectType::Key.index()]);
    }

    #[test]
    fn the_list_of_types_is_in_the_order_of_their_numbers() {
        let base = 0x7000;
        let list = all_types_information(base, |object_type| match object_type {
            NativeObjectType::Event => (4, 6),
            _ => (0, 0),
        });
        assert_eq!(list[..4], 22u32.to_le_bytes());
        let mut record = 8;
        for (position, object_type) in NativeObjectType::ALL.into_iter().enumerate() {
            assert_eq!(record % 8, 0);
            assert_eq!(name_at(&list, base, record), object_type.name());
            assert_eq!(list[record + 0x5a], object_type.index());
            let event = object_type == NativeObjectType::Event;
            assert_eq!(u64_at(&list, record + 0x10), if event { 4 | 6 << 32 } else { 0 });
            assert_eq!(usize::from(object_type.index()), position + 2);
            record = (record + 0x68 + object_type.name().len() * 2 + 2).next_multiple_of(8);
        }
        assert_eq!(record, list.len());
    }

    #[test]
    fn no_two_types_share_a_name() {
        for (position, one) in NativeObjectType::ALL.iter().enumerate() {
            assert!(NativeObjectType::ALL[..position].iter().all(|other| other.name() != one.name()));
        }
    }
}
