//! `IopUpdateOperationCount` and `IopUpdateTransferCount`: each File request is counted once, for
//! the process that made it, where it ends. A request that ends in the call that made it is
//! counted after the call; one that waited is counted when its owner row retires.
//!
//! Closing a File is not counted.

use super::*;
use nt_process::IoTransferKind;

fn kind_of_service(service: NativeService) -> IoTransferKind {
    match service {
        NativeService::NtReadFile | NativeService::NtReadFileScatter => IoTransferKind::Read,
        NativeService::NtWriteFile | NativeService::NtWriteFileGather => IoTransferKind::Write,
        _ => IoTransferKind::Other,
    }
}

fn kind_of_major(major: u8) -> IoTransferKind {
    match major {
        major::IRP_MJ_READ => IoTransferKind::Read,
        major::IRP_MJ_WRITE => IoTransferKind::Write,
        _ => IoTransferKind::Other,
    }
}

impl ExecNtHandler {
    /// The current call's File request has ended after transferring `bytes`.
    pub(super) fn note_file_io_answer(&mut self, bytes: u64) {
        self.file_io_answer = Some(bytes);
    }

    /// Count the File request that `service` has just finished, if it made one.
    pub(super) fn count_answered_file_io(&mut self, service: NativeService) {
        if let Some(bytes) = self.file_io_answer.take() {
            self.count_file_io(self.pi, kind_of_service(service), bytes);
        }
    }

    /// Count a File request whose owner row retires. NT does not count what a CREATE transfers.
    pub(crate) fn count_retired_file_io(&mut self, pi: u32, major: u8, information: u64) {
        let creates = matches!(major, major::IRP_MJ_CREATE | major::IRP_MJ_CREATE_NAMED_PIPE);
        let bytes = if creates { 0 } else { information };
        self.count_file_io(pi as usize, kind_of_major(major), bytes);
    }

    fn count_file_io(&mut self, pi: usize, kind: IoTransferKind, bytes: u64) {
        if let Some(pid) = self.pm_pid_for_pi(pi) {
            self.pm.count_io(pid, kind, bytes);
        }
    }
}
