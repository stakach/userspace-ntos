//! What a driver may ask about the process that issued one of its IRPs.

use crate::{ProcessManager, STATUS_INVALID_HANDLE};

#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrpRequestorQuery {
    /// `IoGetRequestorProcess`: its `EPROCESS`, or 0 when the IRP has no requestor.
    Process = 0,
    /// `IoGetRequestorSessionId`: its session, or [`NO_REQUESTOR_SESSION`] without a requestor.
    SessionId = 1,
}

/// Not a session number, which is a ULONG.
pub const NO_REQUESTOR_SESSION: u64 = u64::MAX;

impl IrpRequestorQuery {
    pub const fn from_raw(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(Self::Process),
            1 => Some(Self::SessionId),
            _ => None,
        }
    }

    /// Answer for the requestor's validated `EPROCESS`, if it has one.
    pub fn answer(self, pm: &ProcessManager, process: Option<u64>) -> Result<u64, u32> {
        match (self, process) {
            (Self::SessionId, None) => Ok(NO_REQUESTOR_SESSION),
            (_, None) => Ok(0),
            (Self::Process, Some(process)) => Ok(process),
            // A process outside every session counts as one of session 0 here.
            (Self::SessionId, Some(process)) => pm
                .kernel_process_session_id_ex(process)
                .map(|session| if session == u32::MAX { 0 } else { u64::from(session) })
                .ok_or(STATUS_INVALID_HANDLE),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::IrpRequestorQuery::{self, Process, SessionId};
    use super::NO_REQUESTOR_SESSION;
    use crate::{ProcessManager, STATUS_INVALID_HANDLE};

    #[test]
    fn the_answer_is_about_the_requestor_and_never_guessed() {
        let mut manager = ProcessManager::new();
        let pid = manager.create_process("requestor.exe", None, None);
        assert!(manager.publish_process_kernel_object(pid, 0x1000));
        assert_eq!(Process.answer(&manager, Some(0x1000)), Ok(0x1000));
        assert_eq!(Process.answer(&manager, None), Ok(0));
    }

    #[test]
    fn the_session_is_the_requestors_and_none_is_not_session_zero() {
        let mut manager = ProcessManager::new();
        let pid = manager.create_process("requestor.exe", None, None);
        assert!(manager.publish_process_kernel_object(pid, 0x1000));
        assert_eq!(SessionId.answer(&manager, Some(0x1000)), Ok(0), "in no session");
        manager.attach_process_session(pid, 3).unwrap();
        assert_eq!(SessionId.answer(&manager, Some(0x1000)), Ok(3));
        assert_eq!(SessionId.answer(&manager, Some(0x2000)), Err(STATUS_INVALID_HANDLE));
        assert_eq!(SessionId.answer(&manager, None), Ok(NO_REQUESTOR_SESSION));
    }

    #[test]
    fn raw_values_round_trip() {
        for query in [Process, SessionId] {
            assert_eq!(IrpRequestorQuery::from_raw(query as u64), Some(query));
        }
        assert_eq!(IrpRequestorQuery::from_raw(2), None);
    }
}
