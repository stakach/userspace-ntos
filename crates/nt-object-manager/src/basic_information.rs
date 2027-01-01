//! `OBJECT_BASIC_INFORMATION`, the answer of `NtQueryObject(ObjectBasicInformation)`.

pub const OBJECT_BASIC_INFORMATION_BYTES: usize = 56;

pub const OBJ_PERMANENT: u32 = 0x10;

/// Quota charges, the size of the security descriptor and the creation time of a symbolic link are
/// not reported: they stay 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectBasicInformation {
    /// `OBJ_PROTECT_CLOSE` and `OBJ_INHERIT` of the handle.
    pub handle_attributes: u32,
    pub permanent: bool,
    pub granted_access: u32,
    /// The handles of the object in all processes.
    pub handle_count: u32,
    pub name_information_size: u32,
    pub type_information_size: u32,
}

impl ObjectBasicInformation {
    pub fn encode(self) -> [u8; OBJECT_BASIC_INFORMATION_BYTES] {
        let permanent = if self.permanent { OBJ_PERMANENT } else { 0 };
        // Every handle refers to the object once, and so does the query while it runs. Other
        // references inside the kernel have no common owner that could count them.
        let pointer_count = self.handle_count.saturating_add(1);
        let mut record = [0; OBJECT_BASIC_INFORMATION_BYTES];
        for (at, value) in [
            (0, self.handle_attributes | permanent),
            (4, self.granted_access),
            (8, self.handle_count),
            (12, pointer_count),
            (36, self.name_information_size),
            (40, self.type_information_size),
        ] {
            record[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        record
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INFORMATION: ObjectBasicInformation = ObjectBasicInformation {
        handle_attributes: 2,
        permanent: false,
        granted_access: 0x0012_0089,
        handle_count: 3,
        name_information_size: 0x40,
        type_information_size: 0x74,
    };

    fn field(record: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(record[at..at + 4].try_into().unwrap())
    }

    #[test]
    fn every_field_has_its_place() {
        let record = INFORMATION.encode();
        assert_eq!([0, 4, 8].map(|at| field(&record, at)), [2, 0x0012_0089, 3]);
        assert_eq!([36, 40].map(|at| field(&record, at)), [0x40, 0x74]);
        assert!(record[16..36].iter().chain(&record[44..]).all(|byte| *byte == 0));
    }

    #[test]
    fn the_query_itself_holds_a_reference() {
        assert_eq!(field(&INFORMATION.encode(), 12), 4);
        let pseudo = ObjectBasicInformation { handle_count: 0, ..INFORMATION };
        assert_eq!(field(&pseudo.encode(), 12), 1);
    }

    #[test]
    fn permanence_is_added_to_the_attributes_of_the_handle() {
        let permanent = ObjectBasicInformation { permanent: true, ..INFORMATION };
        assert_eq!(field(&permanent.encode(), 0), 0x12);
    }
}
