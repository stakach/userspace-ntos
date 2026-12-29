//! Canonical File ownership without encoding filesystem domains into object-number bits.

use nt_io_completion::FileCompletionId;

use super::{PendingFileIo, PendingFileIoOperation};

/// Independent local FILE_OBJECT namespaces. Zero is a valid object number in each table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalFileObject {
    ReadonlyFile(u32),
    Overlay(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingFileRoute {
    Hosted(u64),
    Local(LocalFileObject),
}

impl Default for PendingFileRoute {
    fn default() -> Self {
        Self::Hosted(0)
    }
}

impl PendingFileRoute {
    pub const fn hosted_file_id(self) -> Option<u64> {
        match self {
            Self::Hosted(file_id) => Some(file_id),
            Self::Local(_) => None,
        }
    }

    pub const fn local_file_object(self) -> Option<LocalFileObject> {
        match self {
            Self::Hosted(_) => None,
            Self::Local(file) => Some(file),
        }
    }

    pub(super) const fn is_valid(self) -> bool {
        !matches!(self, Self::Hosted(0))
    }
}

impl LocalFileObject {
    /// This FILE_OBJECT in the shared File-completion table.
    pub const fn completion_id(self) -> FileCompletionId {
        match self {
            Self::ReadonlyFile(object_id) => FileCompletionId::local_readonly(object_id),
            Self::Overlay(file_object) => FileCompletionId::local_overlay(file_object),
        }
    }
}

impl PendingFileRoute {
    /// This route's File in the shared File-completion table.
    pub const fn completion_id(self) -> FileCompletionId {
        match self {
            Self::Hosted(file_id) => FileCompletionId::hosted(file_id),
            Self::Local(file) => file.completion_id(),
        }
    }
}

/// One completion-port packet a finished operation owes, before the File's binding and
/// notification modes decide whether it is queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileCompletionPacketRequest {
    pub file: FileCompletionId,
    pub apc_context: u64,
    pub status: u32,
    pub information: u64,
    /// The operation returned its terminal status to the caller, so
    /// `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` applies.
    pub completed_inline: bool,
    pub suppressed: bool,
}

impl PendingFileIo {
    /// The packet this operation's terminal `status`/`information` owes its File's port.
    pub fn completion_packet(self, status: u32, information: u64) -> FileCompletionPacketRequest {
        FileCompletionPacketRequest {
            file: self.route.completion_id(),
            apc_context: self.apc_context,
            status,
            information,
            // Hosted completions reach the port only after the request pended. A local operation
            // returns its terminal status inline unless it parked as a byte-lock or notify wait.
            completed_inline: self.is_local()
                && matches!(
                    self.operation,
                    PendingFileIoOperation::OwnedInline(_)
                        | PendingFileIoOperation::LocalBuffered(_)
                ),
            suppressed: self.completion_port_suppressed,
        }
    }

    pub const fn hosted_file_id(self) -> Option<u64> {
        self.route.hosted_file_id()
    }

    pub const fn local_file_object(self) -> Option<LocalFileObject> {
        self.route.local_file_object()
    }

    pub(super) fn route_matches_operation(self) -> bool {
        use LocalFileObject::{Overlay, ReadonlyFile};
        use PendingFileRoute::{Hosted, Local};
        match self.operation {
            PendingFileIoOperation::Transfer
            | PendingFileIoOperation::Create(_)
            | PendingFileIoOperation::AttributeQuery(_)
            | PendingFileIoOperation::ObjectNameQuery(_)
            | PendingFileIoOperation::ShimCacheQuery(_)
            | PendingFileIoOperation::Security(_)
            | PendingFileIoOperation::SetFileName(_) => matches!(self.route, Hosted(_)),
            PendingFileIoOperation::LocalByteLock(_) => {
                matches!(self.route, Local(ReadonlyFile(_) | Overlay(_)))
            }
            PendingFileIoOperation::LocalDirectoryNotify(_) => matches!(self.route, Local(Overlay(_))),
            PendingFileIoOperation::OwnedInline(_) => self.route.is_valid(),
            PendingFileIoOperation::OwnedModeInputCapture(_)
            | PendingFileIoOperation::OwnedModePrecommit(_) => matches!(self.route,
                Hosted(_) | Local(Overlay(_))),
            PendingFileIoOperation::OwnedBasicPreflight(_) => matches!(self.route, Local(Overlay(_))),
            PendingFileIoOperation::LocalBuffered(_) => match self.major {
                nt_io_abi::major::IRP_MJ_READ => {
                    matches!(self.route, Local(ReadonlyFile(_) | Overlay(_)))
                }
                nt_io_abi::major::IRP_MJ_DIRECTORY_CONTROL => matches!(self.route, Local(Overlay(_))),
                _ => false,
            },
            PendingFileIoOperation::LocalFlush(_) => matches!(self.route, Local(Overlay(_))),
        }
    }
}

#[cfg(test)]
#[path = "route/tests.rs"]
mod tests;
