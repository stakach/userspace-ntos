//! What a driver may ask about the process that issued one of its IRPs.

use crate::ProcessManager;

#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrpRequestorQuery {
    /// `IoGetRequestorProcess`: its `EPROCESS`, or 0 when the IRP has no requestor.
    Process = 0,
    /// `IoIs32bitProcess`: 1 for a WOW64 process.
    Is32Bit = 1,
}

impl IrpRequestorQuery {
    pub const fn from_raw(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(Self::Process),
            1 => Some(Self::Is32Bit),
            _ => None,
        }
    }

    /// Answer for the requestor's validated `EPROCESS`, if it has one.
    pub fn answer(self, pm: &ProcessManager, process: Option<u64>) -> Result<u64, u32> {
        match (self, process) {
            (_, None) => Ok(0),
            (Self::Process, Some(process)) => Ok(process),
            (Self::Is32Bit, Some(process)) => pm
                .wow64_pointer_for_kernel_process_object(process)
                .map(|wow64| u64::from(wow64 != 0)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::IrpRequestorQuery::{self, Is32Bit, Process};
    use crate::{ProcessManager, STATUS_INVALID_HANDLE, STATUS_INVALID_IMAGE_FORMAT};
    use nt_driver_test_fixtures::minimal_pe;
    use nt_pe_loader::PeFile;

    #[test]
    fn the_answer_is_about_the_requestor_and_never_guessed() {
        let mut manager = ProcessManager::new();
        let pid = manager.create_process("requestor.exe", None, None);
        assert!(manager.publish_process_kernel_object(pid, 0x1000));
        assert_eq!(Process.answer(&manager, Some(0x1000)), Ok(0x1000));
        assert_eq!(Is32Bit.answer(&manager, Some(0x1000)), Err(STATUS_INVALID_IMAGE_FORMAT));
        let image = minimal_pe();
        manager
            .admit_validated_process_image(pid, &PeFile::parse(&image).unwrap())
            .unwrap();
        assert_eq!(Is32Bit.answer(&manager, Some(0x1000)), Ok(0));
        assert_eq!(Is32Bit.answer(&manager, Some(0x2000)), Err(STATUS_INVALID_HANDLE));
        assert_eq!(Is32Bit.answer(&manager, None), Ok(0));
        assert_eq!(Process.answer(&manager, None), Ok(0));
    }

    #[test]
    fn raw_values_round_trip() {
        for query in [Process, Is32Bit] {
            assert_eq!(IrpRequestorQuery::from_raw(query as u64), Some(query));
        }
        assert_eq!(IrpRequestorQuery::from_raw(2), None);
    }
}
