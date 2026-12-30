//! File object records + their lifecycle state machine (spec §12).

use nt_io_abi::{DeviceId, FileId};
use nt_types::{AccessMask, ClientId, ObjectId, UnicodeString};

bitflags::bitflags! {
    /// `FILE_SHARE_*` share access.
    #[repr(transparent)]
    #[derive(Copy, Clone, PartialEq, Eq, Hash, Debug, Default)]
    pub struct ShareAccess: u32 {
        const READ = 0x0000_0001;
        const WRITE = 0x0000_0002;
        const DELETE = 0x0000_0004;
    }
}

bitflags::bitflags! {
    /// `FILE_*` create options.
    #[repr(transparent)]
    #[derive(Copy, Clone, PartialEq, Eq, Hash, Debug, Default)]
    pub struct CreateOptions: u32 {
        const DIRECTORY_FILE = 0x0000_0001;
        const WRITE_THROUGH = 0x0000_0002;
        const SEQUENTIAL_ONLY = 0x0000_0004;
        const NO_INTERMEDIATE_BUFFERING = 0x0000_0008;
        const SYNCHRONOUS_IO_ALERT = 0x0000_0010;
        const SYNCHRONOUS_IO_NONALERT = 0x0000_0020;
        const NON_DIRECTORY_FILE = 0x0000_0040;
        const DELETE_ON_CLOSE = 0x0000_1000;
        const OPEN_BY_FILE_ID = 0x0000_2000;
        const OPEN_FOR_BACKUP_INTENT = 0x0000_4000;
    }
}

/// File lifecycle (spec §12.2). `IRP_MJ_CREATE` must succeed (→ `Open`) before a
/// usable handle is returned; cleanup (handle release) and close (final deref)
/// are kept distinct even where a simple device collapses them.
#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub enum FileState {
    #[default]
    Allocated,
    CreateIrpDispatched,
    Open,
    CleanupPending,
    CleanupComplete,
    ClosePending,
    Closed,
}

pub(crate) fn create_terminal_opens_file(status: nt_status::NtStatus) -> bool {
    status.is_success() && status != nt_status::NtStatus::REPARSE
}

#[cfg(test)]
mod create_terminal_tests {
    use super::{create_terminal_opens_file, FileRecord, FileState};
    use nt_status::NtStatus;

    #[test]
    fn reparse_is_not_an_open_even_though_nt_success_is_true() {
        assert!(create_terminal_opens_file(NtStatus::SUCCESS));
        assert!(!create_terminal_opens_file(NtStatus::REPARSE));
        assert!(!create_terminal_opens_file(NtStatus::ACCESS_DENIED));
    }

    #[test]
    fn terminal_create_preserves_abandoned_success_but_closes_failure_and_reparse() {
        for abandoned in [false, true] {
            for status in [NtStatus::SUCCESS, NtStatus::ACCESS_DENIED, NtStatus::REPARSE] {
                let mut file = FileRecord::new(
                    nt_types::ObjectId(1), nt_types::ClientId(1), crate::DeviceId::NULL,
                    nt_types::AccessMask::GENERIC_READ, crate::ShareAccess::empty(),
                    crate::CreateOptions::empty(), nt_types::UnicodeString::from_str("child"),
                );
                file.state = if abandoned { FileState::ClosePending } else { FileState::CreateIrpDispatched };
                file.close_deferred = abandoned;
                file.complete_create(status, Some(0x1234));
                let opened = status == NtStatus::SUCCESS;
                assert_eq!(file.state, if opened {
                    if abandoned { FileState::ClosePending } else { FileState::Open }
                } else { FileState::Closed });
                assert_eq!(file.driver_context, opened.then_some(0x1234));
                assert_eq!(file.close_deferred, abandoned);
                assert!(!file.cleanup_dispatched && !file.close_dispatched);
            }
        }
    }

    #[test]
    fn early_create_failure_preserves_existing_context_and_deferred_owner() {
        let mut file = FileRecord::new(
            nt_types::ObjectId(1), nt_types::ClientId(1), crate::DeviceId::NULL,
            nt_types::AccessMask::GENERIC_READ, crate::ShareAccess::empty(),
            crate::CreateOptions::empty(), nt_types::UnicodeString::from_str("child"),
        );
        file.driver_context = Some(0x5678);
        file.close_deferred = true;
        file.complete_create(NtStatus::ACCESS_DENIED, Some(0x1234));
        assert_eq!(file.state, FileState::Closed);
        assert_eq!(file.driver_context, Some(0x5678));
        assert!(file.close_deferred);
    }
}

impl FileState {
    /// Whether `self -> next` is an allowed transition (spec §12.2).
    pub fn can_transition_to(self, next: FileState) -> bool {
        use FileState::*;
        matches!(
            (self, next),
            (Allocated, CreateIrpDispatched)
                | (Allocated, Closed) // create never dispatched (early failure)
                | (CreateIrpDispatched, Open)
                | (CreateIrpDispatched, ClosePending) // pending create cancelled by sync caller
                | (CreateIrpDispatched, Closed) // create failed
                | (Open, CleanupPending)
                | (CleanupPending, Open) // cleanup rejected before reaching the driver
                | (Open, ClosePending)
                | (CleanupPending, CleanupComplete)
                | (CleanupPending, ClosePending)
                | (CleanupComplete, ClosePending)
                | (CleanupComplete, Closed)
                | (ClosePending, Closed)
        )
    }

    /// A usable (opened, not yet cleaned-up) file.
    pub fn is_open(self) -> bool {
        matches!(self, FileState::Open)
    }

    /// The file has been fully closed.
    pub fn is_closed(self) -> bool {
        matches!(self, FileState::Closed)
    }
}

/// Canonical I/O Manager file-object record (spec §12.1). A File is an open
/// instance of a Device. `object_id` points at the Object Manager `File` object;
/// the canonical handle lives in the Object Manager's per-client table.
///
/// Note: the spec's separate `cleanup_done`/`close_done` booleans are subsumed by
/// the [`FileState`] machine here, which keeps cleanup and close distinct.
pub struct FileRecord {
    pub id: FileId,
    pub object_id: ObjectId,
    /// Opaque Object Manager strong-reference token held for this record.
    pub object_reference: u64,
    pub client_id: ClientId,
    pub device_id: DeviceId,
    pub desired_access: AccessMask,
    pub share_access: ShareAccess,
    /// Original CREATE options; mutable FileModeInformation lives in `mode_state`.
    pub create_options: CreateOptions,
    mode_state: crate::FileModeState,
    /// Object Attributes case policy captured by accepted CREATE, never a mutable driver flag.
    pub(crate) opened_case_sensitive: bool,
    /// Opened directly on the device (`FO_DIRECT_DEVICE_OPEN`), decided once by the open.
    pub(crate) direct_device_open: bool,
    /// Parent captured for a handle-relative CREATE. `allocate_irp` transfers this identity into
    /// the CREATE stack and clears it here; the CREATE IRP, not the child File lifetime, retains
    /// the parent.
    pub related_file: Option<FileId>,
    /// Exact `FILE_OBJECT.FileName` supplied to the filesystem. It may be absolute, relative, or
    /// empty; it is not an Object Manager path and therefore must not be parsed as `NtPath`.
    pub file_name: UnicodeString,
    /// The opened path of the parent a handle-relative CREATE named, empty for any other File.
    parent_path: UnicodeString,
    /// Mutable driver-owned `FILE_OBJECT.FsContext` payload. Canonical identity
    /// is always `id`; drivers may share, replace, tag, clear, or leave this
    /// value null.
    pub driver_context: Option<u64>,
    pub state: FileState,
    /// IRPs whose canonical records still reference this file, including
    /// terminal completions that have not yet been acknowledged by their owner.
    pub outstanding_irp_refs: u32,
    /// The user handle is gone, but final close may wait for IRP or pointer references.
    pub close_deferred: bool,
    /// Allocation-free scheduling latch consumed by the outer completion pump.
    pub(crate) close_retry_queued: bool,
    /// `IRP_MJ_CLEANUP` has been handed to the driver exactly once.
    pub cleanup_dispatched: bool,
    /// CLOSE entry has begun. Set before backend entry to forbid pointer resurrection; reset only
    /// when dispatch proves the request was never accepted.
    pub close_dispatched: bool,
}

impl FileRecord {
    /// The context word that requests and captures of this File carry: zero for a File whose
    /// driver keeps `FsContext` in its own FILE_OBJECT.
    pub fn request_context(&self) -> u64 {
        self.driver_context.unwrap_or(0)
    }

    /// This File is the device itself, with no name of its own below it.
    pub(crate) fn names_device_itself(&self) -> bool {
        self.file_name.as_units().is_empty() && self.parent_path.as_units().is_empty()
    }

    /// Terminal CREATE alone determines whether the driver opened this File. Abandonment
    /// preserves CLOSE for a successful race, but a failed unopened File needs no driver CLOSE.
    pub(crate) fn complete_create(&mut self, status: nt_status::NtStatus, context: Option<u64>) {
        if create_terminal_opens_file(status) {
            self.driver_context = context;
            if self.state == FileState::CreateIrpDispatched {
                assert!(self.transition(FileState::Open));
            }
        } else if self.state != FileState::Closed {
            assert!(self.transition(FileState::Closed), "failed CREATE has an invalid File state");
        }
    }

    /// A freshly-allocated file record (id filled in by the store's caller).
    pub fn new(
        object_id: ObjectId,
        client_id: ClientId,
        device_id: DeviceId,
        desired_access: AccessMask,
        share_access: ShareAccess,
        create_options: CreateOptions,
        file_name: UnicodeString,
    ) -> Self {
        let direct_device_open = crate::direct_device_open::is_direct_device_open(
            !file_name.as_units().is_empty(),
            false,
            desired_access.bits(),
        );
        Self {
            id: FileId::NULL,
            object_id,
            object_reference: 0,
            client_id,
            device_id,
            desired_access,
            share_access,
            create_options,
            mode_state: crate::FileModeState::from_create_options(create_options),
            opened_case_sensitive: false,
            direct_device_open,
            related_file: None,
            file_name,
            parent_path: UnicodeString::new(),
            driver_context: None,
            state: FileState::Allocated,
            outstanding_irp_refs: 0,
            close_deferred: false,
            close_retry_queued: false,
            cleanup_dispatched: false,
            close_dispatched: false,
        }
    }

    /// Open this File by its name below `parent`. The path is kept because the parent's own
    /// lifetime ends with the CREATE.
    pub(crate) fn relative_to(mut self, id: FileId, parent: UnicodeString) -> Self {
        self.related_file = Some(id);
        self.direct_device_open = false;
        self.parent_path = parent;
        self
    }

    /// The path this File was opened by, from the root of its Device. A File opened by its
    /// file ID has none.
    pub fn opened_path(&self) -> Result<UnicodeString, alloc::collections::TryReserveError> {
        let (parent, name) = (self.parent_path.as_units(), self.file_name.as_units());
        if self.create_options.contains(CreateOptions::OPEN_BY_FILE_ID) {
            return Ok(UnicodeString::new());
        }
        const SEPARATOR: u16 = b'\\' as u16;
        let separator = !parent.is_empty() && !name.is_empty()
            && parent.last() != Some(&SEPARATOR);
        let mut path = alloc::vec::Vec::new();
        path.try_reserve_exact(parent.len() + usize::from(separator) + name.len())?;
        path.extend_from_slice(parent);
        if separator {
            path.push(SEPARATOR);
        }
        path.extend_from_slice(name);
        Ok(UnicodeString::from_owned_units(path))
    }

    pub fn opened_case_sensitive(&self) -> bool {
        self.opened_case_sensitive
    }

    pub fn mode_state(&self) -> crate::FileModeState {
        self.mode_state
    }

    pub(crate) fn set_mode_state(&mut self, mode: crate::FileModeState) {
        self.mode_state = mode;
    }

    /// Advance the lifecycle state if the transition is allowed. Returns whether
    /// the transition was applied.
    pub fn transition(&mut self, next: FileState) -> bool {
        if self.state.can_transition_to(next) {
            self.state = next;
            true
        } else {
            false
        }
    }
}
