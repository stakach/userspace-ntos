//! Which argument of a service is the I/O status block that a later completion fills in.

use crate::NativeService;

/// What decides whether the request is asynchronous.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asynchronous {
    /// The mode of the File in argument 0.
    File,
    /// This BOOLEAN argument.
    Argument(usize),
}

/// The status block's argument index, for the services that can end after they return.
pub const fn asynchronous_status_block(service: NativeService) -> Option<(usize, Asynchronous)> {
    use NativeService::*;
    match service {
        NtReadFile | NtReadFileScatter | NtWriteFile | NtWriteFileGather | NtDeviceIoControlFile
        | NtFsControlFile | NtLockFile | NtQueryDirectoryFile | NtQueryDirectoryFileEx
        | NtNotifyChangeDirectoryFile | NtNotifyChangeDirectoryFileEx | NtFlushBuffersFileEx => {
            Some((4, Asynchronous::File))
        }
        NtFlushBuffersFile => Some((1, Asynchronous::File)),
        NtNotifyChangeKey => Some((4, Asynchronous::Argument(9))),
        NtNotifyChangeMultipleKeys => Some((6, Asynchronous::Argument(11))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn services_that_end_before_they_return_have_none() {
        for service in [
            NativeService::NtCreateFile,
            NativeService::NtQueryInformationFile,
            NativeService::NtSetInformationFile,
            NativeService::NtCancelIoFile,
        ] {
            assert_eq!(asynchronous_status_block(service), None);
        }
    }

    #[test]
    fn a_registry_watch_says_itself_whether_it_waits() {
        assert_eq!(
            asynchronous_status_block(NativeService::NtNotifyChangeKey),
            Some((4, Asynchronous::Argument(9)))
        );
        assert_eq!(
            asynchronous_status_block(NativeService::NtNotifyChangeMultipleKeys),
            Some((6, Asynchronous::Argument(11)))
        );
    }
}
