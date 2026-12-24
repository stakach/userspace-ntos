//! The `MEM_EXTENDED_PARAMETER` list of `NtCreateSectionEx`.
//!
//! Sections number their parameters by `MEM_SECTION_EXTENDED_PARAMETER_TYPE`, not by the types
//! allocations and views use.

use crate::extended_allocation::STATUS_NOT_SUPPORTED;
use crate::STATUS_INVALID_PARAMETER;

/// The types a list has named so far; each is valid once.
#[derive(Clone, Copy, Debug, Default)]
pub struct SectionExtendedParameters {
    present: u32,
}

impl SectionExtendedParameters {
    /// `sizeof(MEM_EXTENDED_PARAMETER)`
    pub const ENTRY_BYTES: usize = 16;

    pub fn admit(&mut self, entry: &[u8; Self::ENTRY_BYTES]) -> Result<(), u32> {
        const USER_PHYSICAL_FLAGS: u8 = 1;
        const NUMA_NODE: u8 = 2;
        const SIGNING_LEVEL: u8 = 3;

        let kind = entry[0];
        if !(USER_PHYSICAL_FLAGS..=SIGNING_LEVEL).contains(&kind)
            || self.present & (1 << kind) != 0
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.present |= 1 << kind;
        let value = u32::from_le_bytes(entry[8..12].try_into().unwrap());
        match (kind, value) {
            // There is one node.
            (NUMA_NODE, 0) => Ok(()),
            (NUMA_NODE, _) => Err(STATUS_INVALID_PARAMETER),
            _ => Err(STATUS_NOT_SUPPORTED),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: u8, value: u64) -> [u8; 16] {
        let mut entry = [0; 16];
        entry[0] = kind;
        entry[8..].copy_from_slice(&value.to_le_bytes());
        entry
    }

    #[test]
    fn a_section_accepts_the_only_node_once() {
        let mut parameters = SectionExtendedParameters::default();
        assert_eq!(parameters.admit(&entry(2, 0)), Ok(()));
        assert_eq!(parameters.admit(&entry(2, 0)), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(
            SectionExtendedParameters::default().admit(&entry(2, 1)),
            Err(STATUS_INVALID_PARAMETER)
        );
    }

    #[test]
    fn what_cannot_be_honoured_is_refused() {
        for (kind, status) in [
            (0, STATUS_INVALID_PARAMETER),
            (1, STATUS_NOT_SUPPORTED),
            (3, STATUS_NOT_SUPPORTED),
            (4, STATUS_INVALID_PARAMETER),
        ] {
            assert_eq!(SectionExtendedParameters::default().admit(&entry(kind, 0)), Err(status));
        }
    }
}
