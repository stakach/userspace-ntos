//! NT I/O completion-port objects and packet queues.

#![no_std]

extern crate alloc;

use alloc::vec::Vec;

mod file_io_serialization;
pub use file_io_serialization::FileIoSerialization;
mod file_create_output;
mod file_mode;
mod local_file;
mod remove;
pub use file_create_output::{file_create_output_plan, FileCreateOutputPlan};
pub use local_file::{FileCompletionDomain, FileCompletionId, LOCAL_FILE_DEVICE};
pub use remove::{CompletionOutput, COMPLETION_INFORMATION_SIZE};

pub const STATUS_SUCCESS: u32 = 0x0000_0000;
pub const STATUS_TIMEOUT: u32 = 0x0000_0102;
pub const STATUS_PENDING: u32 = 0x0000_0103;
pub const STATUS_VERIFY_REQUIRED: u32 = 0x8000_0016;
pub const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
pub const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
pub const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;
pub const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
pub const STATUS_QUOTA_EXCEEDED: u32 = 0xC000_0044;

pub const FILE_SKIP_COMPLETION_PORT_ON_SUCCESS: u32 = 0x0000_0001;
pub const FILE_SKIP_SET_EVENT_ON_HANDLE: u32 = 0x0000_0002;
pub const FILE_SKIP_SET_USER_EVENT_ON_FAST_IO: u32 = 0x0000_0004;
pub const FILE_IO_COMPLETION_NOTIFICATION_VALID_FLAGS: u32 = FILE_SKIP_COMPLETION_PORT_ON_SUCCESS
    | FILE_SKIP_SET_EVENT_ON_HANDLE
    | FILE_SKIP_SET_USER_EVENT_ON_FAST_IO;

/// FileIoCompletionNotificationInformation SET requires asynchronous I/O even
/// for zero or unknown flags. Native callers check before acquiring I/O or
/// committing a status block. Querying the same File remains valid.
pub fn validate_notification_mode_set(synchronous: bool) -> Result<(), u32> {
    if synchronous {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(())
}

/// FILE_OBJECT I/O mode derived from the mutually-exclusive synchronous create options. Alertable
/// and non-alertable synchronous Files share the same serialization lock but differ when a waiter
/// is interrupted by a user APC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FileIoMode {
    #[default]
    Asynchronous,
    SynchronousAlertable,
    SynchronousNonAlertable,
}

impl FileIoMode {
    pub const fn from_create_flags(
        alertable: bool,
        nonalertable: bool,
        synchronize_access: bool,
    ) -> Result<Self, u32> {
        if alertable && nonalertable {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if !alertable && !nonalertable {
            return Ok(Self::Asynchronous);
        }
        if !synchronize_access {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(if alertable {
            Self::SynchronousAlertable
        } else {
            Self::SynchronousNonAlertable
        })
    }

    pub const fn is_synchronous(self) -> bool {
        !matches!(self, Self::Asynchronous)
    }

    pub const fn is_alertable(self) -> bool {
        matches!(self, Self::SynchronousAlertable)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileIoAcquireResult {
    /// Asynchronous Files do not use the FILE_OBJECT serialization lock.
    Bypassed,
    Acquired,
    Contended {
        alertable: bool,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileIoRelease {
    pub waiters: u32,
}

/// NT file I/O APIs let callers set the low bit of an overlapped event handle to suppress
/// completion-port notification. The event object itself is still the handle with that bit cleared.
pub const fn normalize_io_event_handle(handle: u64) -> Option<u64> {
    let untagged = handle & !1;
    if untagged == 0 {
        None
    } else {
        Some(untagged)
    }
}

pub const fn io_event_suppresses_completion_port(handle: u64) -> bool {
    handle & 1 != 0
}

/// Whether a returned I/O status owns caller-visible completion publication. Warnings are terminal
/// completions, but an error returned inline leaves the IOSB, user/File events, APC, and completion
/// port alone.
/// An error delivered after the operation returned pending is still a real completion.
pub const fn file_io_status_publishes_completion(status: u32, completed_inline: bool) -> bool {
    status & 0xC000_0000 != 0xC000_0000 || !completed_inline
}

/// Buffered output is copied for success and warning statuses, but never for an NT error.
pub const fn file_io_status_copies_output(status: u32) -> bool {
    status != STATUS_VERIFY_REQUIRED && status & 0xC000_0000 != 0xC000_0000
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileCompletionBinding {
    pub port_id: u32,
    pub key_context: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileReferenceRelease {
    pub cleanup_required: bool,
    pub close_required: bool,
    pub device_id: u64,
    pub port_id: Option<u32>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FileCompletionEntry {
    domain: FileCompletionDomain,
    file_id: u64,
    device_id: u64,
    references: u32,
    handle_references: u32,
    handle_publication_reserved: bool,
    io_mode: FileIoMode,
    serialization: FileIoSerialization,
    signaled: bool,
    cleanup_sent: bool,
    /// The final handle reference has become the close procedure's cleanup
    /// reference and must be released only after CLEANUP has drained.
    cleanup_reference_held: bool,
    cleanup_lifecycle_started: bool,
    notification_modes: u32,
    /// The driver set FO_SKIP_SET_EVENT: FILE_OBJECT.Event is its own readiness event, so the
    /// I/O manager neither clears nor sets it and the driver's KEVENT edits are authoritative.
    driver_event: bool,
    binding: Option<FileCompletionBinding>,
}

/// Outcome of mirroring a driver-owned FILE_OBJECT.Event edit.
impl FileCompletionEntry {
    fn id(&self) -> FileCompletionId {
        FileCompletionId {
            domain: self.domain,
            object: self.file_id,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverEventMirror {
    Adopted,
    Updated {
        signaled: bool,
    },
    /// No reference to the File remains, so no handle can observe the event.
    Unobserved,
}

/// Fixed FILE_OBJECT-to-completion-port associations. Handles duplicated from the same file object
/// share one entry and one immutable completion binding. Pending operations retain the same entry,
/// so closing the last handle cannot tear down an association before its final completion packet.
pub struct FileCompletionTable<const FILES: usize> {
    entries: [FileCompletionEntry; FILES],
}

impl<const FILES: usize> FileCompletionTable<FILES> {
    pub const fn new() -> Self {
        assert!(FILES > 0);
        Self {
            entries: [FileCompletionEntry {
                domain: FileCompletionDomain::Hosted,
                file_id: 0,
                device_id: 0,
                references: 0,
                handle_references: 0,
                handle_publication_reserved: false,
                io_mode: FileIoMode::Asynchronous,
                serialization: FileIoSerialization::new(),
                signaled: false,
                cleanup_sent: false,
                cleanup_reference_held: false,
                cleanup_lifecycle_started: false,
                notification_modes: 0,
                driver_event: false,
                binding: None,
            }; FILES],
        }
    }

    pub fn clear(&mut self) {
        for entry in self.entries.iter_mut() {
            *entry = FileCompletionEntry::default();
        }
    }

    pub fn insert_file(
        &mut self,
        file_id: u64,
        device_id: u64,
        synchronous: bool,
    ) -> Result<(), u32> {
        self.insert_file_with_mode(
            file_id,
            device_id,
            if synchronous {
                FileIoMode::SynchronousNonAlertable
            } else {
                FileIoMode::Asynchronous
            },
        )
    }

    pub fn insert_file_with_mode(
        &mut self,
        file_id: u64,
        device_id: u64,
        io_mode: FileIoMode,
    ) -> Result<(), u32> {
        if file_id == 0 || device_id == 0 {
            return Err(STATUS_INVALID_HANDLE);
        }
        if let Some(entry) = self.entry_mut(file_id) {
            if entry.device_id != device_id
                || entry.io_mode != io_mode
                || entry.cleanup_sent
                || entry.handle_publication_reserved
            {
                return Err(STATUS_INVALID_PARAMETER);
            }
            entry.references = entry
                .references
                .checked_add(1)
                .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
            entry.handle_references = entry
                .handle_references
                .checked_add(1)
                .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.references == 0)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        *entry = FileCompletionEntry {
            domain: FileCompletionDomain::Hosted,
            file_id,
            device_id,
            references: 1,
            handle_references: 1,
            handle_publication_reserved: false,
            io_mode,
            serialization: FileIoSerialization::new(),
            signaled: true,
            cleanup_sent: false,
            cleanup_reference_held: false,
            cleanup_lifecycle_started: false,
            notification_modes: 0,
            driver_event: false,
            binding: None,
        };
        Ok(())
    }

    /// Claim one fixed File-completion slot before dispatching CREATE. The reservation owns the
    /// future handle reference, but is not yet a user-visible handle and can be rolled back without
    /// generating CLEANUP/CLOSE completion policy.
    pub fn reserve_file_handle_publication(
        &mut self,
        file_id: u64,
        device_id: u64,
        synchronous: bool,
    ) -> Result<(), u32> {
        self.reserve_file_handle_publication_with_mode(
            file_id,
            device_id,
            if synchronous {
                FileIoMode::SynchronousNonAlertable
            } else {
                FileIoMode::Asynchronous
            },
        )
    }

    pub fn reserve_file_handle_publication_with_mode(
        &mut self,
        file_id: u64,
        device_id: u64,
        io_mode: FileIoMode,
    ) -> Result<(), u32> {
        if file_id == 0 || device_id == 0 {
            return Err(STATUS_INVALID_HANDLE);
        }
        if self.entry(file_id).is_some() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.references == 0)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        *entry = FileCompletionEntry {
            domain: FileCompletionDomain::Hosted,
            file_id,
            device_id,
            references: 1,
            handle_references: 0,
            handle_publication_reserved: true,
            io_mode,
            serialization: FileIoSerialization::new(),
            signaled: true,
            cleanup_sent: false,
            cleanup_reference_held: false,
            cleanup_lifecycle_started: false,
            notification_modes: 0,
            driver_event: false,
            binding: None,
        };
        Ok(())
    }

    /// Convert an exact pre-CREATE reservation into the first real handle reference.
    pub fn commit_reserved_file_handle(&mut self, file_id: u64) -> Result<(), u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        if !entry.handle_publication_reserved
            || entry.handle_references != 0
            || entry.references != 1
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        entry.handle_publication_reserved = false;
        entry.handle_references = 1;
        Ok(())
    }

    /// Roll back an unpublished pre-CREATE reservation without manufacturing handle-close policy.
    pub fn cancel_reserved_file_handle(&mut self, file_id: u64) -> Result<(), u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        if !entry.handle_publication_reserved
            || entry.handle_references != 0
            || entry.references != 1
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        *entry = FileCompletionEntry::default();
        Ok(())
    }

    pub fn retain_handle(&mut self, file_id: u64) -> Result<(), u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        if entry.cleanup_sent || entry.handle_publication_reserved {
            return Err(STATUS_INVALID_PARAMETER);
        }
        entry.references = entry
            .references
            .checked_add(1)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        entry.handle_references = entry
            .handle_references
            .checked_add(1)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        Ok(())
    }

    pub fn retain_file(&mut self, file_id: u64) -> Result<(), u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        if entry.handle_publication_reserved {
            return Err(STATUS_INVALID_PARAMETER);
        }
        entry.references = entry
            .references
            .checked_add(1)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        Ok(())
    }

    /// Drop one non-handle file-object reference, usually held by a pending I/O operation.
    pub fn release_file(
        &mut self,
        file_id: impl Into<FileCompletionId>,
    ) -> Result<FileReferenceRelease, u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        if entry.handle_publication_reserved {
            return Err(STATUS_INVALID_PARAMETER);
        }
        entry.references -= 1;
        Ok(Self::finish_release(entry, false))
    }

    /// Drop one user-visible file handle reference. Cleanup is required when the last handle closes;
    /// that final handle reference transfers to the cleanup owner until the
    /// driver's CLEANUP/CLOSE lifecycle has drained.
    pub fn release_handle(&mut self, file_id: u64) -> Result<FileReferenceRelease, u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        if entry.handle_references == 0 {
            return Err(STATUS_INVALID_HANDLE);
        }
        entry.handle_references -= 1;
        let cleanup_required = entry.handle_references == 0 && !entry.cleanup_sent;
        if cleanup_required {
            entry.cleanup_sent = true;
            entry.cleanup_reference_held = true;
        } else {
            entry.references -= 1;
        }
        Ok(Self::finish_release(entry, cleanup_required))
    }

    /// Release the reference transferred from the final handle after the
    /// cleanup owner has finished the canonical driver lifecycle.
    pub fn release_cleanup_reference(&mut self, file_id: u64) -> Result<FileReferenceRelease, u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        if !entry.cleanup_reference_held
            || entry.handle_references != 0
            || entry.serialization.cleanup_waiting()
            || entry.serialization.is_cleanup_owner()
            || !entry.cleanup_lifecycle_started
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        entry.cleanup_reference_held = false;
        entry.cleanup_lifecycle_started = false;
        entry.references -= 1;
        Ok(Self::finish_release(entry, false))
    }

    pub fn cleanup_required_on_handle_close(&self, file_id: u64) -> Result<bool, u32> {
        let entry = self.entry(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        Ok(entry.handle_references == 1 && !entry.cleanup_sent)
    }

    pub fn associate(
        &mut self,
        file_id: impl Into<FileCompletionId>,
        binding: FileCompletionBinding,
    ) -> Result<(), u32> {
        let file_id = file_id.into();
        self.can_associate(file_id)?;
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        entry.binding = Some(binding);
        Ok(())
    }

    pub fn can_associate(&self, file_id: impl Into<FileCompletionId>) -> Result<(), u32> {
        let entry = self.entry(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        if entry.io_mode.is_synchronous()
            || entry.binding.is_some()
            || entry.handle_publication_reserved
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(())
    }

    pub fn binding(&self, file_id: impl Into<FileCompletionId>) -> Option<FileCompletionBinding> {
        self.entry(file_id).and_then(|entry| entry.binding)
    }

    pub fn set_notification_modes(
        &mut self,
        file_id: impl Into<FileCompletionId>,
        flags: u32,
    ) -> Result<u32, u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        validate_notification_mode_set(entry.io_mode.is_synchronous())?;
        entry.notification_modes |= flags & FILE_IO_COMPLETION_NOTIFICATION_VALID_FLAGS;
        Ok(entry.notification_modes)
    }

    pub fn notification_modes(&self, file_id: impl Into<FileCompletionId>) -> Result<u32, u32> {
        self.entry(file_id)
            .map(|entry| entry.notification_modes)
            .ok_or(STATUS_INVALID_HANDLE)
    }

    pub fn is_synchronous(&self, file_id: u64) -> Result<bool, u32> {
        self.entry(file_id)
            .map(|entry| entry.io_mode.is_synchronous())
            .ok_or(STATUS_INVALID_HANDLE)
    }

    pub fn io_mode(&self, file_id: u64) -> Result<FileIoMode, u32> {
        self.entry(file_id)
            .map(|entry| entry.io_mode)
            .ok_or(STATUS_INVALID_HANDLE)
    }

    /// Acquire the synchronous FILE_OBJECT Busy lock. Contention records one executive-owned
    /// waiter; the caller must either enqueue that waiter or immediately call `cancel_io_waiter`.
    pub fn begin_io(&mut self, file_id: u64, tid: u64) -> Result<FileIoAcquireResult, u32> {
        if tid == 0 || tid == u64::MAX {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        entry
            .serialization
            .begin_io(entry.io_mode, tid, entry.cleanup_reference_held)
    }

    /// Atomically retain a new operation and acquire Busy or count one waiting operation.
    /// The caller reserves waiter storage first. Refused admission changes neither ownership
    /// nor references; a promoted grant must instead use the explicit adoption operation.
    pub fn acquire_file_io(&mut self, file_id: u64, tid: u64) -> Result<FileIoAcquireResult, u32> {
        if tid == 0 || tid == u64::MAX {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mode = self.io_mode(file_id)?;
        self.acquire_file_io_with_mode(file_id, tid, mode)
    }

    /// Admit using the operation's captured wait policy. A concurrent FileModeInformation update
    /// may change alertability, but cannot change whether this File uses synchronous Busy.
    pub fn acquire_file_io_with_mode(
        &mut self,
        file_id: u64,
        tid: u64,
        captured_mode: FileIoMode,
    ) -> Result<FileIoAcquireResult, u32> {
        if tid == 0 || tid == u64::MAX {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        if entry.io_mode.is_synchronous() != captured_mode.is_synchronous()
            || entry.handle_publication_reserved
            || entry.serialization.io_grant_owner() == Some(tid)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if entry.cleanup_sent {
            return Err(STATUS_INVALID_HANDLE);
        }
        let references = entry
            .references
            .checked_add(1)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        let mut serialization = entry.serialization;
        let result = serialization.begin_io(captured_mode, tid, entry.cleanup_reference_held)?;
        entry.references = references;
        entry.serialization = serialization;
        Ok(result)
    }

    /// Consume only an exact promoted grant, including after the final handle closes. The
    /// original queued operation already owns its reference; no new retain or wait is allowed.
    pub fn adopt_io_grant(&mut self, file_id: u64, tid: u64) -> Result<(), u32> {
        if tid == 0 || tid == u64::MAX {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        if entry.handle_publication_reserved {
            return Err(STATUS_INVALID_PARAMETER);
        }
        entry.serialization.adopt_io_grant(entry.io_mode, tid)
    }

    /// Acquire Busy for the internal, non-alertable CLEANUP owner. A contended
    /// cleanup is held behind the ordinary waiter count and becomes eligible
    /// only after the final pre-existing operation releases Busy.
    pub fn begin_cleanup(&mut self, file_id: u64) -> Result<FileIoAcquireResult, u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        if !entry.cleanup_reference_held || entry.handle_references != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        entry.serialization.begin_cleanup(entry.io_mode)
    }

    /// Undo a contention count when the executive could not publish or no longer needs a waiter.
    pub fn cancel_io_waiter(&mut self, file_id: u64) -> Result<u32, u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        entry.serialization.cancel_io_waiter()
    }

    /// Transfer an unlocked synchronous File to one exact FIFO waiter before waking it. The grant
    /// prevents a racing new caller from stealing Busy before the promoted syscall runs again.
    pub fn promote_io_waiter(&mut self, file_id: u64, tid: u64) -> Result<u32, u32> {
        if tid == 0 || tid == u64::MAX {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        entry.serialization.promote_io_waiter(entry.io_mode, tid)
    }

    pub fn promote_cleanup_if_ready(&mut self, file_id: u64) -> Result<bool, u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        entry
            .serialization
            .promote_cleanup_if_ready(entry.io_mode, entry.cleanup_reference_held)
    }

    /// Mark the canonical manager lifecycle active before crossing the driver
    /// boundary. Repeated callers observe the existing owner and must redrive it
    /// rather than dispatching a second cleanup generation.
    pub fn mark_cleanup_lifecycle_started(&mut self, file_id: u64) -> Result<bool, u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        if !entry.cleanup_reference_held
            || entry.handle_references != 0
            || entry.serialization.cleanup_waiting()
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if entry.io_mode.is_synchronous() && !entry.serialization.is_cleanup_owner() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if entry.cleanup_lifecycle_started {
            return Ok(false);
        }
        entry.cleanup_lifecycle_started = true;
        Ok(true)
    }

    /// Allocation-free enumeration of cleanup owners whose canonical manager
    /// lifecycle has started but whose transferred File reference is still live.
    pub fn active_cleanup_from(&self, start: usize) -> Option<(usize, u64)> {
        self.entries
            .iter()
            .enumerate()
            .skip(start)
            .find_map(|(slot, entry)| {
                (entry.references != 0
                    && entry.domain == FileCompletionDomain::Hosted
                    && entry.cleanup_reference_held
                    && entry.cleanup_lifecycle_started)
                    .then_some((slot, entry.file_id))
            })
    }

    /// Release a completed synchronous operation. The executive uses the returned waiter count to
    /// promote exactly one FIFO acquisition owner before making that thread runnable.
    pub fn release_io(&mut self, file_id: u64, tid: u64) -> Result<FileIoRelease, u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        entry.serialization.release_io(entry.io_mode, tid)
    }

    pub fn release_cleanup_io(&mut self, file_id: u64) -> Result<FileIoRelease, u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        entry.serialization.release_cleanup_io()
    }

    /// Drop a promoted owner whose thread terminated before consuming its grant.
    pub fn cancel_promoted_io(&mut self, file_id: u64, tid: u64) -> Result<FileIoRelease, u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        entry.serialization.cancel_promoted_io(tid)
    }

    pub fn io_lock_owner(&self, file_id: u64) -> Result<Option<u64>, u32> {
        self.entry(file_id)
            .map(|entry| entry.serialization.io_lock_owner())
            .ok_or(STATUS_INVALID_HANDLE)
    }

    pub fn io_grant_owner(&self, file_id: u64) -> Result<Option<u64>, u32> {
        self.entry(file_id)
            .map(|entry| entry.serialization.io_grant_owner())
            .ok_or(STATUS_INVALID_HANDLE)
    }

    pub fn io_waiter_count(&self, file_id: u64) -> Result<u32, u32> {
        self.entry(file_id)
            .map(|entry| entry.serialization.io_waiter_count())
            .ok_or(STATUS_INVALID_HANDLE)
    }

    pub fn device_id(&self, file_id: u64) -> Result<u64, u32> {
        self.entry(file_id)
            .map(|entry| entry.device_id)
            .ok_or(STATUS_INVALID_HANDLE)
    }

    /// The I/O manager's own edit of FILE_OBJECT.Event. A driver-owned event (FO_SKIP_SET_EVENT)
    /// is left unchanged.
    pub fn set_signaled(&mut self, file_id: u64, signaled: bool) -> Result<(), u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        if !entry.driver_event {
            entry.signaled = signaled;
        }
        Ok(())
    }

    /// Adopt the driver's FILE_OBJECT.Event after it set FO_SKIP_SET_EVENT, starting from the
    /// driver's current KEVENT state. Completion and I/O admission stop editing it.
    /// Mirror the owning driver's edit of a FO_SKIP_SET_EVENT FILE_OBJECT.Event. The first edit
    /// adopts the event as driver-owned. Once the File's last reference has been released, no
    /// handle can wait on it, so a CLEANUP/CLOSE-time edit has no I/O-manager state to change
    /// (in NT it is only a KEVENT edit). The caller must already have authenticated the exact
    /// bound File; this table only owns waitable state.
    pub fn mirror_driver_event(
        &mut self,
        file_id: u64,
        signaled: bool,
    ) -> Result<DriverEventMirror, u32> {
        if file_id == 0 {
            return Err(STATUS_INVALID_HANDLE);
        }
        let Some(entry) = self.entry_mut(file_id) else {
            return Ok(DriverEventMirror::Unobserved);
        };
        let adopted = !entry.driver_event;
        entry.driver_event = true;
        entry.signaled = signaled;
        Ok(if adopted {
            DriverEventMirror::Adopted
        } else {
            DriverEventMirror::Updated { signaled }
        })
    }

    pub fn driver_event(&self, file_id: u64) -> Result<bool, u32> {
        self.entry(file_id)
            .map(|entry| entry.driver_event)
            .ok_or(STATUS_INVALID_HANDLE)
    }

    pub fn is_signaled(&self, file_id: u64) -> Result<bool, u32> {
        self.entry(file_id)
            .map(|entry| entry.signaled)
            .ok_or(STATUS_INVALID_HANDLE)
    }

    pub fn complete_file(&mut self, file_id: u64, status: u32) -> Result<bool, u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        if entry.driver_event
            || status == STATUS_SUCCESS
                && entry.notification_modes & FILE_SKIP_SET_EVENT_ON_HANDLE != 0
        {
            return Ok(false);
        }
        entry.signaled = true;
        Ok(true)
    }

    pub fn signal_on_completion_association(&mut self, file_id: u64) -> Result<bool, u32> {
        let entry = self.entry_mut(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        if entry.driver_event || entry.notification_modes & FILE_SKIP_SET_EVENT_ON_HANDLE != 0 {
            return Ok(false);
        }
        entry.signaled = true;
        Ok(true)
    }

    pub fn should_queue_completion_packet(
        &self,
        file_id: impl Into<FileCompletionId>,
        apc_context: u64,
        status: u32,
        completed_inline: bool,
        operation_suppressed: bool,
    ) -> Result<bool, u32> {
        let entry = self.entry(file_id).ok_or(STATUS_INVALID_HANDLE)?;
        if apc_context == 0 || operation_suppressed {
            return Ok(false);
        }
        if completed_inline
            && status == STATUS_SUCCESS
            && entry.notification_modes & FILE_SKIP_COMPLETION_PORT_ON_SUCCESS != 0
        {
            return Ok(false);
        }
        Ok(true)
    }

    fn entry(&self, id: impl Into<FileCompletionId>) -> Option<&FileCompletionEntry> {
        let id = id.into();
        self.entries
            .iter()
            .find(|entry| entry.references != 0 && entry.id() == id)
    }

    fn entry_mut(&mut self, id: impl Into<FileCompletionId>) -> Option<&mut FileCompletionEntry> {
        let id = id.into();
        self.entries
            .iter_mut()
            .find(|entry| entry.references != 0 && entry.id() == id)
    }

    fn finish_release(
        entry: &mut FileCompletionEntry,
        cleanup_required: bool,
    ) -> FileReferenceRelease {
        let close_required = entry.references == 0;
        assert!(
            !close_required || !entry.serialization.has_live_io(),
            "last File reference released while synchronous I/O still owns it"
        );
        let release = FileReferenceRelease {
            cleanup_required,
            close_required,
            device_id: entry.device_id,
            port_id: if close_required {
                entry.binding.map(|binding| binding.port_id)
            } else {
                None
            },
        };
        if close_required {
            *entry = FileCompletionEntry::default();
        }
        release
    }
}

impl<const FILES: usize> Default for FileCompletionTable<FILES> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompletionPacket {
    pub key_context: u64,
    pub apc_context: u64,
    pub status: u32,
    pub information: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransportCompletion {
    pub request_id: u64,
    pub user_data: u64,
    pub status: i32,
    pub information: u64,
}

impl From<TransportCompletion> for CompletionPacket {
    fn from(completion: TransportCompletion) -> Self {
        Self {
            // SURT preserves `user_data` as the caller's opaque cookie. The NT adapter uses it as
            // the completion key and uses the stable request id as the APC/overlapped context.
            key_context: completion.user_data,
            apc_context: completion.request_id,
            status: completion.status as u32,
            information: completion.information,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoveMode {
    Poll,
    Wait,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoveResult {
    Packet(CompletionPacket),
    Empty(u32),
}

/// Executive-owned state for one blocking completion remove.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompletionWaiter {
    pub port_id: u32,
    pub process_index: u8,
    pub process: Option<nt_types::ProcessIdentity>,
    pub _reserved: [u8; 3],
    pub reply_cap: u64,
    pub thread_id: u64,
    pub badge: u64,
    pub output: CompletionOutput,
    /// Where the caller resumes if a user APC ends an alertable wait.
    pub user_apc: Option<nt_types::UserApcContinuation>,
    pub deadline: nt_time::Deadline,
    sequence: u64,
    phase: CompletionWaiterPhase,
    packet: Option<CompletionPacket>,
}

impl CompletionWaiter {
    pub fn sequence(self) -> u64 {
        self.sequence
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CompletionWaiterPhase {
    #[default]
    Waiting,
    ReplyEntered,
    CancelEntered,
    WakeReady,
    PacketRequeuePending,
}

/// Wait table shared by completion ports. Per-port release is LIFO, matching NT KQUEUE scheduling;
/// deadline and cancellation scans retain deterministic park order. Storage grows with real parked
/// waiter demand and reuses cleared rows so the crate does not impose an IOCP waiter ceiling.
pub struct CompletionWaiterTable {
    slots: Vec<Option<CompletionWaiter>>,
    next_sequence: u64,
    allocation_failures: u64,
    store_failures: u64,
}

impl CompletionWaiterTable {
    pub const fn new() -> Self {
        Self {
            slots: Vec::new(),
            next_sequence: 0,
            allocation_failures: 0,
            store_failures: 0,
        }
    }

    pub fn reset(&mut self, initial_reserve: usize) -> bool {
        self.slots.clear();
        if self.slots.capacity() < initial_reserve
            && self.slots.try_reserve(initial_reserve).is_err()
        {
            self.allocation_failures = self.allocation_failures.saturating_add(1);
            return false;
        }
        true
    }

    pub fn insert(&mut self, mut waiter: CompletionWaiter) -> Result<(), u32> {
        if waiter.reply_cap == 0
            || !waiter
                .process
                .is_some_and(nt_types::ProcessIdentity::is_valid)
            || self.slots.iter().flatten().any(|existing| {
                existing.reply_cap == waiter.reply_cap
                    && existing.phase != CompletionWaiterPhase::PacketRequeuePending
            })
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let index = if let Some(index) = self.slots.iter().position(|slot| slot.is_none()) {
            index
        } else {
            if self.slots.len() == self.slots.capacity() && self.slots.try_reserve(1).is_err() {
                self.allocation_failures = self.allocation_failures.saturating_add(1);
                self.store_failures = self.store_failures.saturating_add(1);
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            let index = self.slots.len();
            self.slots.push(None);
            index
        };
        waiter.sequence = self.next_sequence;
        waiter.phase = CompletionWaiterPhase::Waiting;
        waiter.packet = None;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        self.slots[index] = Some(waiter);
        Ok(())
    }

    /// Release the newest waiter for `port_id`, matching NT KQUEUE/IOCP LIFO thread scheduling.
    /// Packet order remains FIFO in [`CompletionPortTable`].
    pub fn pop_port(&mut self, port_id: u32) -> Option<CompletionWaiter> {
        let index = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(index, waiter)| waiter.map(|waiter| (index, waiter)))
            .filter(|(_, waiter)| waiter.port_id == port_id)
            .filter(|(_, waiter)| waiter.phase == CompletionWaiterPhase::Waiting)
            .max_by_key(|(_, waiter)| waiter.sequence)
            .map(|(index, _)| index)?;
        self.slots[index].take()
    }

    /// Remove the oldest waiter owned by a terminating thread.
    pub fn pop_thread(&mut self, thread_id: u64) -> Option<CompletionWaiter> {
        self.pop_oldest_matching(|waiter| waiter.thread_id == thread_id)
    }

    /// Remove the oldest waiter owned by a terminating process.
    pub fn pop_process(&mut self, process_index: u8) -> Option<CompletionWaiter> {
        self.pop_oldest_matching(|waiter| waiter.process_index == process_index)
    }

    /// Remove the earliest expired waiter. Equal deadlines retain park order.
    pub fn pop_due(&mut self, now: nt_time::TimeSnapshot) -> Option<CompletionWaiter> {
        let index = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(index, waiter)| waiter.map(|waiter| (index, waiter)))
            .filter(|(_, waiter)| waiter.deadline.is_due(now))
            .filter(|(_, waiter)| waiter.phase == CompletionWaiterPhase::Waiting)
            .min_by_key(|(_, waiter)| (waiter.deadline.ordering_key(now), waiter.sequence))
            .map(|(index, _)| index)?;
        self.slots[index].take()
    }

    /// Observe a cancellation candidate without surrendering its Reply or port reference.
    pub fn oldest_thread_for_cancellation(&self, thread_id: u64) -> Option<CompletionWaiter> {
        self.oldest_cancellable(|waiter| waiter.thread_id == thread_id)
    }

    pub fn oldest_process_for_cancellation(
        &self,
        process_index: u8,
        process: nt_types::ProcessIdentity,
    ) -> Option<CompletionWaiter> {
        self.oldest_cancellable(|waiter| {
            waiter.process_index == process_index && waiter.process == Some(process)
        })
    }

    pub fn newest_port_for_wake(&self, port_id: u32) -> Option<CompletionWaiter> {
        self.slots
            .iter()
            .flatten()
            .filter(|waiter| {
                waiter.port_id == port_id && waiter.phase == CompletionWaiterPhase::Waiting
            })
            .max_by_key(|waiter| waiter.sequence)
            .copied()
    }

    pub fn newest_waiting_if(&self, ready: impl Fn(u32) -> bool) -> Option<CompletionWaiter> {
        self.slots
            .iter()
            .flatten()
            .filter(|waiter| {
                waiter.phase == CompletionWaiterPhase::Waiting && ready(waiter.port_id)
            })
            .max_by_key(|waiter| waiter.sequence)
            .copied()
    }

    pub fn attach_packet_exact(
        &mut self,
        waiter: CompletionWaiter,
        packet: CompletionPacket,
    ) -> bool {
        let Some(current) = self.exact_mut(waiter) else {
            return false;
        };
        if current.phase != CompletionWaiterPhase::Waiting {
            return false;
        }
        current.packet = Some(packet);
        current.phase = CompletionWaiterPhase::WakeReady;
        true
    }

    pub fn next_wake_from(
        &self,
        slot: usize,
    ) -> Option<(usize, CompletionWaiter, CompletionPacket)> {
        self.slots
            .iter()
            .enumerate()
            .skip(slot)
            .find_map(|(slot, row)| {
                let waiter = row.as_ref()?;
                if waiter.phase != CompletionWaiterPhase::WakeReady {
                    return None;
                }
                Some((slot, *waiter, waiter.packet?))
            })
    }

    pub fn begin_wake_reply_exact(&mut self, waiter: CompletionWaiter) -> bool {
        let Some(current) = self.exact_mut(waiter) else {
            return false;
        };
        if current.phase != CompletionWaiterPhase::WakeReady {
            return false;
        }
        current.phase = CompletionWaiterPhase::ReplyEntered;
        true
    }

    /// Physical cancellation has completed. A selected packet still belongs to the port until
    /// it is restored ahead of newer queued packets or claimed by another remover.
    pub fn acknowledge_cancel_exact(
        &mut self,
        waiter: CompletionWaiter,
    ) -> Option<Option<CompletionPacket>> {
        let current = self.exact_mut(waiter)?;
        if current.phase != CompletionWaiterPhase::CancelEntered {
            return None;
        }
        if current.packet.is_some() {
            current.phase = CompletionWaiterPhase::PacketRequeuePending;
        }
        Some(current.packet)
    }

    pub fn requeue_for_port(&self, port_id: u32) -> Option<(CompletionWaiter, CompletionPacket)> {
        self.slots
            .iter()
            .flatten()
            .filter(|waiter| {
                waiter.port_id == port_id
                    && waiter.phase == CompletionWaiterPhase::PacketRequeuePending
            })
            .min_by_key(|waiter| waiter.sequence)
            .and_then(|waiter| Some((*waiter, waiter.packet?)))
    }

    /// Move a cancelled caller's packet to another waiting caller in one table transition.
    /// The returned row's port reference can then be released without a packet-loss window.
    pub fn transfer_requeued_packet_exact(
        &mut self,
        returned: CompletionWaiter,
        waiting: CompletionWaiter,
    ) -> Option<CompletionWaiter> {
        let old = self.slots.iter().position(|row| {
            row.is_some_and(|row| {
                row.reply_cap == returned.reply_cap
                    && row.process == returned.process
                    && row.sequence == returned.sequence
                    && row.phase == CompletionWaiterPhase::PacketRequeuePending
                    && row.packet.is_some()
            })
        })?;
        let next = self.slots.iter().position(|row| {
            row.is_some_and(|row| {
                row.reply_cap == waiting.reply_cap
                    && row.process == waiting.process
                    && row.sequence == waiting.sequence
                    && row.phase == CompletionWaiterPhase::Waiting
            })
        })?;
        if old == next {
            return None;
        }
        let former = self.slots[old]?;
        let current = self.slots[next].as_mut()?;
        current.packet = former.packet;
        current.phase = CompletionWaiterPhase::WakeReady;
        self.slots[old] = None;
        Some(former)
    }

    pub fn latest_requeue_before(
        &self,
        before: Option<u64>,
    ) -> Option<(CompletionWaiter, CompletionPacket)> {
        self.slots
            .iter()
            .flatten()
            .filter(|waiter| {
                waiter.phase == CompletionWaiterPhase::PacketRequeuePending
                    && before.is_none_or(|sequence| waiter.sequence < sequence)
            })
            .max_by_key(|waiter| waiter.sequence)
            .and_then(|waiter| Some((*waiter, waiter.packet?)))
    }

    pub fn earliest_due(&self, now: nt_time::TimeSnapshot) -> Option<CompletionWaiter> {
        self.slots
            .iter()
            .flatten()
            .filter(|waiter| {
                waiter.phase == CompletionWaiterPhase::Waiting && waiter.deadline.is_due(now)
            })
            .min_by_key(|waiter| (waiter.deadline.ordering_key(now), waiter.sequence))
            .copied()
    }

    pub fn begin_cancel_exact(&mut self, waiter: CompletionWaiter) -> bool {
        let Some(current) = self.exact_mut(waiter) else {
            return false;
        };
        if !matches!(
            current.phase,
            CompletionWaiterPhase::Waiting
                | CompletionWaiterPhase::WakeReady
                | CompletionWaiterPhase::ReplyEntered
        ) {
            return false;
        }
        current.phase = CompletionWaiterPhase::CancelEntered;
        true
    }

    pub fn begin_reply_exact(&mut self, waiter: CompletionWaiter) -> bool {
        self.begin_exact(waiter, CompletionWaiterPhase::ReplyEntered)
    }

    fn begin_exact(&mut self, waiter: CompletionWaiter, phase: CompletionWaiterPhase) -> bool {
        let Some(current) = self.exact_mut(waiter) else {
            return false;
        };
        if current.phase != CompletionWaiterPhase::Waiting {
            return false;
        }
        current.phase = phase;
        true
    }

    fn exact_mut(&mut self, waiter: CompletionWaiter) -> Option<&mut CompletionWaiter> {
        self.slots.iter_mut().flatten().find(|current| {
            current.reply_cap == waiter.reply_cap
                && current.process == waiter.process
                && current.sequence == waiter.sequence
        })
    }

    /// Only an acknowledged Reply or physically proven cancellation can release this row.
    pub fn finish_exact(
        &mut self,
        waiter: CompletionWaiter,
        proven: bool,
    ) -> Option<CompletionWaiter> {
        if !proven {
            return None;
        }
        let slot = self.slots.iter_mut().find(|slot| {
            slot.is_some_and(|current| {
                current.reply_cap == waiter.reply_cap
                    && current.process == waiter.process
                    && current.sequence == waiter.sequence
                    && current.phase != CompletionWaiterPhase::Waiting
            })
        })?;
        slot.take()
    }

    pub fn has_process_exact(&self, process_index: u8, process: nt_types::ProcessIdentity) -> bool {
        self.slots.iter().flatten().any(|waiter| {
            waiter.process_index == process_index
                && waiter.process == Some(process)
                && waiter.phase != CompletionWaiterPhase::PacketRequeuePending
        })
    }

    pub fn has_thread(&self, thread_id: u64) -> bool {
        self.slots.iter().flatten().any(|waiter| {
            waiter.thread_id == thread_id
                && waiter.phase != CompletionWaiterPhase::PacketRequeuePending
        })
    }

    fn oldest_cancellable(
        &self,
        predicate: impl Fn(&CompletionWaiter) -> bool,
    ) -> Option<CompletionWaiter> {
        self.slots
            .iter()
            .flatten()
            .filter(|waiter| {
                matches!(
                    waiter.phase,
                    CompletionWaiterPhase::Waiting
                        | CompletionWaiterPhase::WakeReady
                        | CompletionWaiterPhase::ReplyEntered
                ) && predicate(waiter)
            })
            .min_by_key(|waiter| waiter.sequence)
            .copied()
    }

    pub fn next_deadline(&self, now: nt_time::TimeSnapshot) -> Option<u64> {
        self.slots
            .iter()
            .flatten()
            .filter(|waiter| waiter.phase == CompletionWaiterPhase::Waiting)
            .filter_map(|waiter| waiter.deadline.monotonic_target(now))
            .min()
    }

    pub fn len(&self) -> usize {
        self.slots.iter().filter(|slot| slot.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn records(&self) -> usize {
        self.slots.len()
    }

    pub fn capacity(&self) -> usize {
        self.slots.capacity()
    }

    pub fn allocation_failures(&self) -> u64 {
        self.allocation_failures
    }

    pub fn store_failures(&self) -> u64 {
        self.store_failures
    }

    fn pop_oldest_matching(
        &mut self,
        predicate: impl Fn(&CompletionWaiter) -> bool,
    ) -> Option<CompletionWaiter> {
        let index = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(index, waiter)| waiter.map(|waiter| (index, waiter)))
            .filter(|(_, waiter)| predicate(waiter))
            .min_by_key(|(_, waiter)| waiter.sequence)
            .map(|(index, _)| index)?;
        self.slots[index].take()
    }
}

impl Default for CompletionWaiterTable {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy)]
struct CompletionPort<const PACKETS: usize> {
    occupied: bool,
    references: u16,
    concurrency: u32,
    packets: [CompletionPacket; PACKETS],
    head: usize,
    len: usize,
}

impl<const PACKETS: usize> CompletionPort<PACKETS> {
    const fn empty() -> Self {
        Self {
            occupied: false,
            references: 0,
            concurrency: 0,
            packets: [CompletionPacket {
                key_context: 0,
                apc_context: 0,
                status: 0,
                information: 0,
            }; PACKETS],
            head: 0,
            len: 0,
        }
    }

    fn retain(&mut self) -> Result<(), u32> {
        self.references = self
            .references
            .checked_add(1)
            .ok_or(STATUS_QUOTA_EXCEEDED)?;
        Ok(())
    }

    fn reset(&mut self) {
        *self = Self::empty();
    }
}

/// Stable numeric port identities backed by fallible growth. Live references prevent slot reuse;
/// the packet bound is per port, independent of the number of hosted processes.
pub struct CompletionPortTable<const PACKETS: usize> {
    ports: Vec<CompletionPort<PACKETS>>,
    /// The port each thread last removed from, as (thread, port).
    associations: Vec<(u64, u32)>,
}

impl<const PACKETS: usize> CompletionPortTable<PACKETS> {
    pub const fn new() -> Self {
        assert!(PACKETS > 0);
        Self {
            ports: Vec::new(),
            associations: Vec::new(),
        }
    }

    pub fn clear(&mut self) {
        self.ports.clear();
        self.associations.clear();
    }

    /// Allocate one distinct completion-port body. Object Manager naming and collision policy live
    /// above this queue/reference store; the returned reference belongs to the first handle.
    pub fn create(&mut self, concurrency: u32) -> Result<u32, u32> {
        let index = match self.ports.iter().position(|port| !port.occupied) {
            Some(index) => index,
            None => {
                let index = self.ports.len();
                let _ = u32::try_from(index).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                self.ports
                    .try_reserve(1)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                self.ports.push(CompletionPort::empty());
                index
            }
        };
        let port = &mut self.ports[index];
        port.occupied = true;
        port.references = 1;
        port.concurrency = concurrency;
        Ok(index as u32)
    }

    /// Hold an executive-internal reference while a blocking remove is parked.
    pub fn retain(&mut self, id: u32) -> Result<(), u32> {
        self.port_mut(id)?.retain()
    }

    pub fn release(&mut self, id: u32) -> Result<(), u32> {
        let port = self.port_mut(id)?;
        if port.references > 1 {
            port.references -= 1;
        } else {
            port.reset();
            self.associations.retain(|row| row.1 != id);
        }
        Ok(())
    }

    pub fn enqueue(&mut self, id: u32, packet: CompletionPacket) -> Result<(), u32> {
        let port = self.port_mut(id)?;
        if port.len == PACKETS {
            return Err(STATUS_QUOTA_EXCEEDED);
        }
        let tail = (port.head + port.len) % PACKETS;
        port.packets[tail] = packet;
        port.len += 1;
        Ok(())
    }

    /// Return a packet selected for a waiter that was cancelled before delivery. The packet
    /// precedes completions queued after its original selection.
    pub fn enqueue_front(&mut self, id: u32, packet: CompletionPacket) -> Result<(), u32> {
        let port = self.port_mut(id)?;
        if port.len == PACKETS {
            return Err(STATUS_QUOTA_EXCEEDED);
        }
        port.head = (port.head + PACKETS - 1) % PACKETS;
        port.packets[port.head] = packet;
        port.len += 1;
        Ok(())
    }

    pub fn enqueue_transport(
        &mut self,
        id: u32,
        completion: TransportCompletion,
    ) -> Result<(), u32> {
        self.enqueue(id, completion.into())
    }

    pub fn remove(&mut self, id: u32, mode: RemoveMode) -> Result<RemoveResult, u32> {
        let port = self.port_mut(id)?;
        if port.len == 0 {
            return Ok(RemoveResult::Empty(match mode {
                RemoveMode::Poll => STATUS_TIMEOUT,
                RemoveMode::Wait => STATUS_PENDING,
            }));
        }
        let packet = port.packets[port.head];
        port.head = (port.head + 1) % PACKETS;
        port.len -= 1;
        Ok(RemoveResult::Packet(packet))
    }

    pub fn depth(&self, id: u32) -> Result<u32, u32> {
        Ok(self.port(id)?.len as u32)
    }

    /// An object wait observes queued packets without claiming them. A subsequent
    /// NtRemoveIoCompletion owns the packet transfer.
    pub fn wait_ready(&self, id: u32) -> Result<bool, u32> {
        Ok(self.port(id)?.len != 0)
    }

    pub fn concurrency(&self, id: u32) -> Result<u32, u32> {
        Ok(self.port(id)?.concurrency)
    }

    fn port(&self, id: u32) -> Result<&CompletionPort<PACKETS>, u32> {
        self.ports
            .get(id as usize)
            .filter(|port| port.occupied)
            .ok_or(STATUS_INVALID_HANDLE)
    }

    fn port_mut(&mut self, id: u32) -> Result<&mut CompletionPort<PACKETS>, u32> {
        self.ports
            .get_mut(id as usize)
            .filter(|port| port.occupied)
            .ok_or(STATUS_INVALID_HANDLE)
    }
}

impl<const PACKETS: usize> Default for CompletionPortTable<PACKETS> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod file_io_admission_tests;

#[cfg(test)]
mod local_file_tests;

#[cfg(test)]
mod remove_tests;

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    type Ports = CompletionPortTable<2>;

    #[test]
    fn completion_publication_distinguishes_inline_errors_from_deferred_errors() {
        assert!(file_io_status_copies_output(STATUS_SUCCESS));
        assert!(file_io_status_copies_output(0x8000_0005));
        assert!(!file_io_status_copies_output(STATUS_VERIFY_REQUIRED));
        assert!(!file_io_status_copies_output(STATUS_INVALID_PARAMETER));
        assert!(file_io_status_publishes_completion(STATUS_SUCCESS, true));
        assert!(file_io_status_publishes_completion(0x8000_0005, true));
        assert!(file_io_status_publishes_completion(
            STATUS_VERIFY_REQUIRED,
            true
        ));
        assert!(!file_io_status_publishes_completion(
            STATUS_INVALID_PARAMETER,
            true
        ));
        assert!(file_io_status_publishes_completion(
            STATUS_INVALID_PARAMETER,
            false
        ));
    }

    fn packet(value: u64) -> CompletionPacket {
        CompletionPacket {
            key_context: value,
            apc_context: value + 1,
            status: value as u32,
            information: value + 2,
        }
    }

    fn snapshot(monotonic_100ns: u64, system_time_100ns: u64) -> nt_time::TimeSnapshot {
        nt_time::TimeSnapshot {
            monotonic_100ns,
            system_time_100ns,
            clock_generation: 0,
        }
    }

    fn waiter(port_id: u32, value: u64, deadline: nt_time::Deadline) -> CompletionWaiter {
        CompletionWaiter {
            port_id,
            process_index: value as u8,
            process: Some(nt_types::ProcessIdentity {
                pid: value as u32 + 1,
                generation: nt_types::ProcessGeneration::Hosted(value + 1),
            }),
            reply_cap: value,
            thread_id: value + 100,
            output: CompletionOutput::Array {
                entries: value + 200,
                removed: 0,
            },
            deadline,
            ..CompletionWaiter::default()
        }
    }

    #[test]
    fn create_tracks_concurrency_and_distinct_anonymous_objects() {
        let mut ports = Ports::new();
        let first = ports.create(4).unwrap();
        let second = ports.create(0).unwrap();
        assert_ne!(first, second);
        assert_eq!(ports.concurrency(first), Ok(4));
    }

    #[test]
    fn retained_reference_shares_the_same_port_state() {
        let mut ports = Ports::new();
        let id = ports.create(2).unwrap();
        ports.retain(id).unwrap();
        ports.enqueue(id, packet(7)).unwrap();
        ports.release(id).unwrap();
        assert_eq!(ports.concurrency(id), Ok(2));
        assert_eq!(
            ports.remove(id, RemoveMode::Poll),
            Ok(RemoveResult::Packet(packet(7)))
        );
    }

    #[test]
    fn objects_grow_without_a_worker_lifetime_limit() {
        let mut ports = Ports::new();
        let ids: Vec<u32> = (0..3).map(|_| ports.create(1).unwrap()).collect();
        assert_eq!(ids, [0, 1, 2]);
    }

    #[test]
    fn independent_process_pools_can_create_more_than_legacy_worker_count() {
        let mut ports = CompletionPortTable::<8>::new();
        let ids: Vec<u32> = (0..6).map(|_| ports.create(0).unwrap()).collect();
        assert_eq!(ids, [0, 1, 2, 3, 4, 5]);
        ports.enqueue(ids[5], packet(42)).unwrap();
        assert_eq!(ports.depth(ids[0]), Ok(0));
        assert_eq!(
            ports.remove(ids[5], RemoveMode::Poll),
            Ok(RemoveResult::Packet(packet(42)))
        );
    }

    #[test]
    fn io_event_handles_strip_completion_port_suppression_bit() {
        assert_eq!(normalize_io_event_handle(0), None);
        assert_eq!(normalize_io_event_handle(1), None);
        assert_eq!(normalize_io_event_handle(0x40), Some(0x40));
        assert_eq!(normalize_io_event_handle(0x41), Some(0x40));
        assert!(!io_event_suppresses_completion_port(0x40));
        assert!(io_event_suppresses_completion_port(0x41));
    }

    #[test]
    fn packets_are_fifo_and_depth_is_exact() {
        let mut ports = Ports::new();
        let id = ports.create(1).unwrap();
        ports.enqueue(id, packet(10)).unwrap();
        ports.enqueue(id, packet(20)).unwrap();
        assert_eq!(ports.depth(id), Ok(2));
        assert_eq!(
            ports.remove(id, RemoveMode::Poll),
            Ok(RemoveResult::Packet(packet(10)))
        );
        assert_eq!(
            ports.remove(id, RemoveMode::Wait),
            Ok(RemoveResult::Packet(packet(20)))
        );
        assert_eq!(ports.depth(id), Ok(0));
    }

    #[test]
    fn front_requeue_preserves_fifo_across_wrap_and_last_handle_close() {
        let mut ports = Ports::new();
        let id = ports.create(1).unwrap();
        ports.retain(id).unwrap();
        ports.release(id).unwrap();
        ports.enqueue(id, packet(10)).unwrap();
        ports.enqueue(id, packet(20)).unwrap();
        assert_eq!(
            ports.remove(id, RemoveMode::Poll),
            Ok(RemoveResult::Packet(packet(10)))
        );
        ports.enqueue(id, packet(30)).unwrap();
        assert_eq!(
            ports.enqueue_front(id, packet(10)),
            Err(STATUS_QUOTA_EXCEEDED)
        );
        assert_eq!(
            ports.remove(id, RemoveMode::Poll),
            Ok(RemoveResult::Packet(packet(20)))
        );
        ports.enqueue_front(id, packet(10)).unwrap();
        assert_eq!(ports.depth(id), Ok(2));
        assert_eq!(
            ports.remove(id, RemoveMode::Poll),
            Ok(RemoveResult::Packet(packet(10)))
        );
        assert_eq!(
            ports.remove(id, RemoveMode::Poll),
            Ok(RemoveResult::Packet(packet(30)))
        );
        ports.release(id).unwrap();
        assert_eq!(
            ports.enqueue_front(id, packet(40)),
            Err(STATUS_INVALID_HANDLE)
        );
    }

    #[test]
    fn object_wait_observes_packets_without_consuming_them() {
        let mut ports = Ports::new();
        let id = ports.create(1).unwrap();
        assert_eq!(ports.wait_ready(id), Ok(false));
        ports.retain(id).unwrap(); // The parked wait owns the object after its handle closes.
        ports.release(id).unwrap();
        ports.enqueue(id, packet(10)).unwrap();
        assert_eq!(ports.wait_ready(id), Ok(true));
        assert_eq!(ports.depth(id), Ok(1));
        assert_eq!(
            ports.remove(id, RemoveMode::Poll),
            Ok(RemoveResult::Packet(packet(10)))
        );
        assert_eq!(ports.wait_ready(id), Ok(false));
        ports.release(id).unwrap();
        assert_eq!(ports.wait_ready(id), Err(STATUS_INVALID_HANDLE));
    }

    #[test]
    fn full_queue_is_reported_without_overwrite() {
        let mut ports = Ports::new();
        let id = ports.create(1).unwrap();
        ports.enqueue(id, packet(1)).unwrap();
        ports.enqueue(id, packet(2)).unwrap();
        assert_eq!(ports.enqueue(id, packet(3)), Err(STATUS_QUOTA_EXCEEDED));
        assert_eq!(
            ports.remove(id, RemoveMode::Poll),
            Ok(RemoveResult::Packet(packet(1)))
        );
    }

    #[test]
    fn empty_remove_distinguishes_poll_from_blocking_wait() {
        let mut ports = Ports::new();
        let id = ports.create(1).unwrap();
        assert_eq!(
            ports.remove(id, RemoveMode::Poll),
            Ok(RemoveResult::Empty(STATUS_TIMEOUT))
        );
        assert_eq!(
            ports.remove(id, RemoveMode::Wait),
            Ok(RemoveResult::Empty(STATUS_PENDING))
        );
    }

    #[test]
    fn invalid_and_released_ids_are_rejected() {
        let mut ports = Ports::new();
        assert_eq!(ports.depth(99), Err(STATUS_INVALID_HANDLE));
        let id = ports.create(1).unwrap();
        ports.release(id).unwrap();
        assert_eq!(ports.enqueue(id, packet(1)), Err(STATUS_INVALID_HANDLE));
    }

    #[test]
    fn final_release_recycles_but_shared_reference_does_not() {
        let mut ports = Ports::new();
        let id = ports.create(1).unwrap();
        ports.retain(id).unwrap();
        ports.release(id).unwrap();
        assert_eq!(ports.depth(id), Ok(0));
        ports.release(id).unwrap();
        assert_eq!(ports.depth(id), Err(STATUS_INVALID_HANDLE));
        assert_eq!(ports.create(3).unwrap(), id);
    }

    #[test]
    fn parked_waiter_reference_survives_last_handle_close() {
        let mut ports = Ports::new();
        let id = ports.create(1).unwrap();
        ports.retain(id).unwrap();
        ports.release(id).unwrap();
        assert_eq!(ports.depth(id), Ok(0));
        ports.enqueue(id, packet(1)).unwrap();
        assert_eq!(
            ports.remove(id, RemoveMode::Poll),
            Ok(RemoveResult::Packet(packet(1)))
        );
        ports.release(id).unwrap();
        assert_eq!(ports.depth(id), Err(STATUS_INVALID_HANDLE));
        assert_eq!(ports.create(2).unwrap(), id);
    }

    #[test]
    fn every_reference_path_reports_overflow_without_saturating() {
        let mut ports = Ports::new();
        let id = ports.create(1).unwrap();
        ports.ports[id as usize].references = u16::MAX;
        assert_eq!(ports.retain(id), Err(STATUS_QUOTA_EXCEEDED));
        assert_eq!(ports.ports[id as usize].references, u16::MAX);
    }

    #[test]
    fn transport_adapter_maps_surt_fields_without_transport_dependency() {
        let mut ports = Ports::new();
        let id = ports.create(1).unwrap();
        ports
            .enqueue_transport(
                id,
                TransportCompletion {
                    request_id: 0x1111,
                    user_data: 0x2222,
                    status: -7,
                    information: 0x3333,
                },
            )
            .unwrap();
        assert_eq!(
            ports.remove(id, RemoveMode::Poll),
            Ok(RemoveResult::Packet(CompletionPacket {
                key_context: 0x2222,
                apc_context: 0x1111,
                status: (-7i32) as u32,
                information: 0x3333,
            }))
        );
    }

    #[test]
    fn file_completion_binding_is_shared_until_the_last_handle_closes() {
        let mut files = FileCompletionTable::<2>::new();
        files.insert_file(10, 77, false).unwrap();
        files.retain_handle(10).unwrap();
        files
            .associate(
                10,
                FileCompletionBinding {
                    port_id: 3,
                    key_context: 0x1234,
                },
            )
            .unwrap();
        assert_eq!(
            files.binding(10),
            Some(FileCompletionBinding {
                port_id: 3,
                key_context: 0x1234,
            })
        );
        assert_eq!(
            files.release_handle(10),
            Ok(FileReferenceRelease {
                cleanup_required: false,
                close_required: false,
                device_id: 77,
                port_id: None,
            })
        );
        assert_eq!(files.binding(10).unwrap().key_context, 0x1234);
        assert_eq!(
            files.release_handle(10),
            Ok(FileReferenceRelease {
                cleanup_required: true,
                close_required: false,
                device_id: 77,
                port_id: None,
            })
        );
        assert_eq!(files.binding(10).unwrap().port_id, 3);
        assert_eq!(files.begin_cleanup(10), Ok(FileIoAcquireResult::Bypassed));
        assert_eq!(files.mark_cleanup_lifecycle_started(10), Ok(true));
        assert_eq!(
            files.release_cleanup_reference(10),
            Ok(FileReferenceRelease {
                cleanup_required: false,
                close_required: true,
                device_id: 77,
                port_id: Some(3),
            })
        );
        assert_eq!(files.binding(10), None);
    }

    #[test]
    fn reserved_file_handle_publication_commits_or_rolls_back_exactly() {
        let mut files = FileCompletionTable::<1>::new();
        files
            .reserve_file_handle_publication(10, 77, false)
            .unwrap();
        assert_eq!(files.retain_file(10), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(files.retain_handle(10), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(
            files.insert_file(10, 77, false),
            Err(STATUS_INVALID_PARAMETER)
        );
        assert_eq!(
            files.reserve_file_handle_publication(20, 77, false),
            Err(STATUS_INSUFFICIENT_RESOURCES)
        );

        files.commit_reserved_file_handle(10).unwrap();
        assert_eq!(files.is_synchronous(10), Ok(false));
        assert_eq!(files.retain_file(10), Ok(()));
        assert!(!files.release_file(10).unwrap().close_required);
        assert!(files.release_handle(10).unwrap().cleanup_required);
        assert_eq!(files.begin_cleanup(10), Ok(FileIoAcquireResult::Bypassed));
        files.mark_cleanup_lifecycle_started(10).unwrap();
        assert!(files.release_cleanup_reference(10).unwrap().close_required);

        files.reserve_file_handle_publication(20, 88, true).unwrap();
        assert_eq!(files.cancel_reserved_file_handle(20), Ok(()));
        assert_eq!(files.is_synchronous(20), Err(STATUS_INVALID_HANDLE));
        files
            .reserve_file_handle_publication(30, 99, false)
            .unwrap();
    }

    #[test]
    fn pending_operation_keeps_binding_alive_after_last_handle_closes() {
        let mut files = FileCompletionTable::<1>::new();
        files.insert_file(10, 77, false).unwrap();
        files
            .associate(
                10,
                FileCompletionBinding {
                    port_id: 3,
                    key_context: 0x1234,
                },
            )
            .unwrap();
        files.retain_file(10).unwrap();
        assert_eq!(
            files.release_handle(10),
            Ok(FileReferenceRelease {
                cleanup_required: true,
                close_required: false,
                device_id: 77,
                port_id: None,
            })
        );
        assert_eq!(files.is_synchronous(10), Ok(false));
        assert_eq!(files.binding(10).unwrap().port_id, 3);
        assert_eq!(
            files.release_file(10),
            Ok(FileReferenceRelease {
                cleanup_required: false,
                close_required: false,
                device_id: 77,
                port_id: None,
            })
        );
        assert_eq!(files.binding(10).unwrap().port_id, 3);
        assert_eq!(files.begin_cleanup(10), Ok(FileIoAcquireResult::Bypassed));
        files.mark_cleanup_lifecycle_started(10).unwrap();
        assert!(files.release_cleanup_reference(10).unwrap().close_required);
        assert_eq!(files.binding(10), None);
    }

    #[test]
    fn file_object_signal_state_tracks_pending_io() {
        let mut files = FileCompletionTable::<1>::new();
        files.insert_file(10, 77, false).unwrap();
        assert_eq!(files.is_signaled(10), Ok(true));

        assert_eq!(files.set_signaled(10, false), Ok(()));
        assert_eq!(files.is_signaled(10), Ok(false));

        assert_eq!(files.set_signaled(10, true), Ok(()));
        assert_eq!(files.is_signaled(10), Ok(true));
        assert_eq!(files.set_signaled(20, false), Err(STATUS_INVALID_HANDLE));
    }

    #[test]
    fn synchronous_file_mode_preserves_alertability() {
        let mut files = FileCompletionTable::<3>::new();
        files
            .insert_file_with_mode(10, 77, FileIoMode::Asynchronous)
            .unwrap();
        files
            .insert_file_with_mode(20, 77, FileIoMode::SynchronousAlertable)
            .unwrap();
        files
            .insert_file_with_mode(30, 77, FileIoMode::SynchronousNonAlertable)
            .unwrap();

        assert_eq!(files.io_mode(10), Ok(FileIoMode::Asynchronous));
        assert_eq!(files.is_synchronous(10), Ok(false));
        assert_eq!(files.io_mode(20), Ok(FileIoMode::SynchronousAlertable));
        assert_eq!(files.is_synchronous(20), Ok(true));
        assert_eq!(files.io_mode(30), Ok(FileIoMode::SynchronousNonAlertable));
        assert_eq!(
            FileIoMode::from_create_flags(true, false, true),
            Ok(FileIoMode::SynchronousAlertable)
        );
        assert_eq!(
            FileIoMode::from_create_flags(false, true, true),
            Ok(FileIoMode::SynchronousNonAlertable)
        );
        assert_eq!(
            FileIoMode::from_create_flags(false, false, false),
            Ok(FileIoMode::Asynchronous)
        );
        assert_eq!(
            FileIoMode::from_create_flags(true, true, true),
            Err(STATUS_INVALID_PARAMETER)
        );
        assert_eq!(
            FileIoMode::from_create_flags(true, false, false),
            Err(STATUS_INVALID_PARAMETER)
        );
    }

    #[test]
    fn synchronous_file_serializes_and_promotes_exactly_one_waiter() {
        let mut files = FileCompletionTable::<1>::new();
        files
            .insert_file_with_mode(10, 77, FileIoMode::SynchronousAlertable)
            .unwrap();

        assert_eq!(files.begin_io(10, 100), Ok(FileIoAcquireResult::Acquired));
        assert_eq!(files.io_lock_owner(10), Ok(Some(100)));
        assert_eq!(
            files.begin_io(10, 200),
            Ok(FileIoAcquireResult::Contended { alertable: true })
        );
        assert_eq!(
            files.begin_io(10, 300),
            Ok(FileIoAcquireResult::Contended { alertable: true })
        );
        assert_eq!(files.io_waiter_count(10), Ok(2));

        assert_eq!(files.release_io(10, 100), Ok(FileIoRelease { waiters: 2 }));
        assert_eq!(files.promote_io_waiter(10, 200), Ok(1));
        assert_eq!(files.io_lock_owner(10), Ok(Some(200)));
        assert_eq!(files.begin_io(10, 200), Ok(FileIoAcquireResult::Acquired));
        // A second operation from the same thread is not confused with the consumed promotion.
        assert_eq!(
            files.begin_io(10, 200),
            Ok(FileIoAcquireResult::Contended { alertable: true })
        );
        assert_eq!(files.cancel_io_waiter(10), Ok(1));
        assert_eq!(files.release_io(10, 200), Ok(FileIoRelease { waiters: 1 }));
        assert_eq!(files.promote_io_waiter(10, 300), Ok(0));
        assert_eq!(files.begin_io(10, 300), Ok(FileIoAcquireResult::Acquired));
        assert_eq!(files.release_io(10, 300), Ok(FileIoRelease { waiters: 0 }));
        assert_eq!(files.io_lock_owner(10), Ok(None));
    }

    #[test]
    fn last_handle_cleanup_follows_every_existing_synchronous_waiter() {
        let mut files = FileCompletionTable::<1>::new();
        files
            .insert_file_with_mode(10, 77, FileIoMode::SynchronousNonAlertable)
            .unwrap();
        files.begin_io(10, 100).unwrap();
        assert!(matches!(
            files.begin_io(10, 200),
            Ok(FileIoAcquireResult::Contended { .. })
        ));

        let release = files.release_handle(10).unwrap();
        assert!(release.cleanup_required);
        assert!(!release.close_required);
        assert_eq!(files.begin_io(10, 300), Err(STATUS_INVALID_HANDLE));
        assert!(matches!(
            files.begin_cleanup(10),
            Ok(FileIoAcquireResult::Contended { alertable: false })
        ));
        assert_eq!(files.io_waiter_count(10), Ok(1));

        assert_eq!(files.release_io(10, 100).unwrap().waiters, 1);
        assert_eq!(files.promote_cleanup_if_ready(10), Ok(false));
        files.promote_io_waiter(10, 200).unwrap();
        files.begin_io(10, 200).unwrap();
        assert_eq!(files.release_io(10, 200).unwrap().waiters, 0);
        assert_eq!(files.promote_cleanup_if_ready(10), Ok(true));
        assert!(files.io_lock_owner(10).unwrap().is_some());
        assert_eq!(files.promote_cleanup_if_ready(10), Ok(false));
        assert_eq!(files.mark_cleanup_lifecycle_started(10), Ok(true));
        assert_eq!(files.mark_cleanup_lifecycle_started(10), Ok(false));
        assert_eq!(files.active_cleanup_from(0), Some((0, 10)));
        assert_eq!(files.release_cleanup_io(10).unwrap().waiters, 0);
        assert!(files.release_cleanup_reference(10).unwrap().close_required);
        assert_eq!(files.io_mode(10), Err(STATUS_INVALID_HANDLE));
    }

    #[test]
    fn asynchronous_cleanup_bypasses_busy_but_keeps_its_reference() {
        let mut files = FileCompletionTable::<1>::new();
        files.insert_file(10, 77, false).unwrap();
        assert!(files.release_handle(10).unwrap().cleanup_required);
        assert_eq!(files.begin_cleanup(10), Ok(FileIoAcquireResult::Bypassed));
        files.mark_cleanup_lifecycle_started(10).unwrap();
        assert!(files.release_cleanup_reference(10).unwrap().close_required);
    }

    #[test]
    fn asynchronous_file_bypasses_serialization() {
        let mut files = FileCompletionTable::<1>::new();
        files.insert_file(10, 77, false).unwrap();
        assert_eq!(files.begin_io(10, 100), Ok(FileIoAcquireResult::Bypassed));
        assert_eq!(files.begin_io(10, 200), Ok(FileIoAcquireResult::Bypassed));
        assert_eq!(files.io_lock_owner(10), Ok(None));
        assert_eq!(files.io_waiter_count(10), Ok(0));
        assert_eq!(files.release_io(10, 100), Err(STATUS_INVALID_PARAMETER));
    }

    #[test]
    fn driver_event_edit_after_the_last_file_reference_is_unobserved() {
        let mut files = FileCompletionTable::<1>::new();
        files.insert_file(10, 77, false).unwrap();
        assert_eq!(
            files.mirror_driver_event(10, false),
            Ok(DriverEventMirror::Adopted)
        );
        assert_eq!(
            files.mirror_driver_event(10, true),
            Ok(DriverEventMirror::Updated { signaled: true })
        );
        assert_eq!(files.is_signaled(10), Ok(true));
        // The last handle closed: CLEANUP/CLOSE can still edit FILE_OBJECT.Event, but no
        // handle remains to wait on it, so the edit has no I/O-manager state to change.
        files.release_handle(10).unwrap();
        assert_eq!(
            files.mirror_driver_event(10, false),
            Ok(DriverEventMirror::Updated { signaled: false }),
            "CLEANUP still holds the final handle's reference"
        );
        files.mark_cleanup_lifecycle_started(10).unwrap();
        files.release_cleanup_reference(10).unwrap();
        assert_eq!(
            files.mirror_driver_event(10, true),
            Ok(DriverEventMirror::Unobserved)
        );
        assert_eq!(
            files.mirror_driver_event(0, true),
            Err(STATUS_INVALID_HANDLE)
        );
    }

    #[test]
    fn driver_owned_file_event_ignores_manager_edits_and_follows_the_driver() {
        let mut files = FileCompletionTable::<1>::new();
        files.insert_file(10, 77, false).unwrap();
        assert_eq!(files.driver_event(10), Ok(false));
        // FO_SKIP_SET_EVENT seen after CREATE: start from the driver's non-signaled KEVENT.
        assert_eq!(
            files.mirror_driver_event(10, false),
            Ok(DriverEventMirror::Adopted)
        );
        assert_eq!(files.driver_event(10), Ok(true));
        assert_eq!(files.is_signaled(10), Ok(false));
        assert_eq!(files.complete_file(10, STATUS_SUCCESS), Ok(false));
        assert_eq!(files.complete_file(10, 0xC000_0001), Ok(false));
        assert_eq!(files.signal_on_completion_association(10), Ok(false));
        assert_eq!(
            files.is_signaled(10),
            Ok(false),
            "completion never sets a driver event"
        );
        files.mirror_driver_event(10, true).unwrap();
        files.set_signaled(10, false).unwrap();
        assert_eq!(
            files.is_signaled(10),
            Ok(true),
            "I/O admission never clears it either"
        );
        files.mirror_driver_event(10, false).unwrap();
        assert_eq!(files.is_signaled(10), Ok(false));
    }

    #[test]
    fn cancelled_waiter_and_unconsumed_promotion_are_generation_exact() {
        let mut files = FileCompletionTable::<1>::new();
        files
            .insert_file_with_mode(10, 77, FileIoMode::SynchronousNonAlertable)
            .unwrap();
        files.begin_io(10, 100).unwrap();
        assert_eq!(
            files.begin_io(10, 200),
            Ok(FileIoAcquireResult::Contended { alertable: false })
        );
        assert_eq!(files.cancel_io_waiter(10), Ok(0));
        assert_eq!(files.cancel_io_waiter(10), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(files.release_io(10, 100), Ok(FileIoRelease { waiters: 0 }));

        files.begin_io(10, 300).unwrap();
        files.begin_io(10, 400).unwrap();
        files.release_io(10, 300).unwrap();
        files.promote_io_waiter(10, 400).unwrap();
        assert_eq!(
            files.cancel_promoted_io(10, 300),
            Err(STATUS_INVALID_PARAMETER)
        );
        assert_eq!(
            files.cancel_promoted_io(10, 400),
            Ok(FileIoRelease { waiters: 0 })
        );
    }

    #[test]
    fn file_completion_notification_modes_are_sticky_and_reject_sync_files() {
        let mut files = FileCompletionTable::<2>::new();
        files.insert_file(10, 77, false).unwrap();
        files.insert_file(20, 77, true).unwrap();

        assert_eq!(files.notification_modes(10), Ok(0));
        assert_eq!(
            files.set_notification_modes(10, FILE_SKIP_SET_EVENT_ON_HANDLE),
            Ok(FILE_SKIP_SET_EVENT_ON_HANDLE)
        );
        assert_eq!(
            files.set_notification_modes(10, 0),
            Ok(FILE_SKIP_SET_EVENT_ON_HANDLE)
        );
        assert_eq!(
            files.set_notification_modes(
                10,
                FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | FILE_SKIP_SET_USER_EVENT_ON_FAST_IO | 0x100,
            ),
            Ok(FILE_SKIP_SET_EVENT_ON_HANDLE
                | FILE_SKIP_COMPLETION_PORT_ON_SUCCESS
                | FILE_SKIP_SET_USER_EVENT_ON_FAST_IO)
        );
        assert_eq!(
            files.set_notification_modes(20, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS),
            Err(STATUS_INVALID_PARAMETER)
        );
    }

    #[test]
    fn notification_bits_round_trip_independently_without_completion_port() {
        for flag in [
            FILE_SKIP_COMPLETION_PORT_ON_SUCCESS,
            FILE_SKIP_SET_EVENT_ON_HANDLE,
            FILE_SKIP_SET_USER_EVENT_ON_FAST_IO,
        ] {
            let mut files = FileCompletionTable::<1>::new();
            files.insert_file(10, 77, false).unwrap();

            assert_eq!(files.binding(10), None);
            assert_eq!(files.notification_modes(10), Ok(0));
            assert_eq!(files.set_notification_modes(10, flag), Ok(flag));
            assert_eq!(files.notification_modes(10), Ok(flag));
            assert_eq!(files.binding(10), None);
        }
    }

    #[test]
    fn notification_modes_match_windows_exact_query_after_unknown_and_mixed_sets() {
        for (requested, expected) in [
            (0x100, 0),
            (0x8000_0000, 0),
            (0xffff_fff8, 0),
            (0x101, 1),
            (0xdead_beef, 7),
        ] {
            let mut files = FileCompletionTable::<1>::new();
            files.insert_file(10, 77, false).unwrap();
            assert_eq!(files.set_notification_modes(10, requested), Ok(expected));
            assert_eq!(files.notification_modes(10), Ok(expected));
        }
    }

    #[test]
    fn notification_modes_mask_unknown_bits_and_zero_does_not_clear() {
        let mut files = FileCompletionTable::<1>::new();
        files.insert_file(10, 77, false).unwrap();

        assert_eq!(files.set_notification_modes(10, 0x100), Ok(0));
        assert_eq!(files.notification_modes(10), Ok(0));
        assert_eq!(
            files.set_notification_modes(10, FILE_SKIP_SET_USER_EVENT_ON_FAST_IO),
            Ok(FILE_SKIP_SET_USER_EVENT_ON_FAST_IO)
        );
        assert_eq!(
            files.set_notification_modes(10, 0x100),
            Ok(FILE_SKIP_SET_USER_EVENT_ON_FAST_IO)
        );
        assert_eq!(
            files.set_notification_modes(10, 0),
            Ok(FILE_SKIP_SET_USER_EVENT_ON_FAST_IO)
        );
        assert_eq!(
            files.notification_modes(10),
            Ok(FILE_SKIP_SET_USER_EVENT_ON_FAST_IO)
        );
        assert_eq!(files.set_notification_modes(10, 0xdead_beef), Ok(7));
        assert_eq!(files.notification_modes(10), Ok(7));
        assert_eq!(files.set_notification_modes(10, 0), Ok(7));
        assert_eq!(files.notification_modes(10), Ok(7));
    }

    #[test]
    fn notification_modes_reject_every_set_for_both_synchronous_modes() {
        for mode in [
            FileIoMode::SynchronousAlertable,
            FileIoMode::SynchronousNonAlertable,
        ] {
            let mut files = FileCompletionTable::<1>::new();
            files.insert_file_with_mode(10, 77, mode).unwrap();
            // Windows Server 2022 x64, build 20348. See tests/native/windows/file_notification.rs.
            for flag in [
                0,
                0x100,
                0x8000_0000,
                0xffff_fff8,
                0x101,
                0xdead_beef,
                FILE_SKIP_COMPLETION_PORT_ON_SUCCESS,
                FILE_SKIP_SET_EVENT_ON_HANDLE,
                FILE_SKIP_SET_USER_EVENT_ON_FAST_IO,
                FILE_IO_COMPLETION_NOTIFICATION_VALID_FLAGS,
            ] {
                assert_eq!(
                    files.set_notification_modes(10, flag),
                    Err(STATUS_INVALID_PARAMETER)
                );
                assert_eq!(files.notification_modes(10), Ok(0));
                assert_eq!(files.io_mode(10), Ok(mode));
                assert_eq!(files.binding(10), None);
            }
        }
    }

    #[test]
    fn notification_modes_reject_invalid_file_identity_without_mutating_live_file() {
        let mut files = FileCompletionTable::<2>::new();
        files.insert_file(10, 77, false).unwrap();
        files
            .set_notification_modes(10, FILE_SKIP_SET_EVENT_ON_HANDLE)
            .unwrap();

        for file_id in [0, 20, u64::MAX] {
            assert_eq!(
                files.notification_modes(file_id),
                Err(STATUS_INVALID_HANDLE)
            );
            assert_eq!(
                files.set_notification_modes(file_id, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS),
                Err(STATUS_INVALID_HANDLE)
            );
            assert_eq!(
                files.notification_modes(10),
                Ok(FILE_SKIP_SET_EVENT_ON_HANDLE)
            );
        }
    }

    #[test]
    fn file_completion_policy_controls_handle_signal_and_port_packets() {
        let mut files = FileCompletionTable::<1>::new();
        files.insert_file(10, 77, false).unwrap();
        files
            .set_notification_modes(
                10,
                FILE_SKIP_SET_EVENT_ON_HANDLE | FILE_SKIP_COMPLETION_PORT_ON_SUCCESS,
            )
            .unwrap();

        files.set_signaled(10, false).unwrap();
        assert_eq!(files.complete_file(10, STATUS_SUCCESS), Ok(false));
        assert_eq!(files.is_signaled(10), Ok(false));
        assert_eq!(
            files.should_queue_completion_packet(10, 1, STATUS_SUCCESS, true, false),
            Ok(false)
        );
        assert_eq!(
            files.should_queue_completion_packet(10, 1, STATUS_SUCCESS, false, false),
            Ok(true)
        );
        assert_eq!(
            files.should_queue_completion_packet(10, 1, STATUS_TIMEOUT, true, false),
            Ok(true)
        );
        assert_eq!(
            files.should_queue_completion_packet(10, 1, STATUS_TIMEOUT, true, true),
            Ok(false)
        );
        assert_eq!(
            files.should_queue_completion_packet(10, 0, STATUS_TIMEOUT, false, false),
            Ok(false)
        );

        assert_eq!(files.complete_file(10, STATUS_TIMEOUT), Ok(true));
        assert_eq!(files.is_signaled(10), Ok(true));
    }

    #[test]
    fn completion_port_packets_preserve_null_apc_context() {
        let mut ports = Ports::new();
        let port = ports.create(0).unwrap();
        let packet = CompletionPacket {
            key_context: 0x1234_5678,
            apc_context: 0,
            status: STATUS_SUCCESS,
            information: 72,
        };

        assert_eq!(ports.enqueue(port, packet), Ok(()));
        assert_eq!(
            ports.remove(port, RemoveMode::Poll),
            Ok(RemoveResult::Packet(packet))
        );
    }

    #[test]
    fn file_completion_binding_rejects_sync_rebind_and_capacity_overflow() {
        let mut files = FileCompletionTable::<2>::new();
        files.insert_file(10, 77, true).unwrap();
        assert_eq!(
            files.associate(10, FileCompletionBinding::default()),
            Err(STATUS_INVALID_PARAMETER)
        );
        files.insert_file(20, 77, false).unwrap();
        assert_eq!(
            files.associate(
                20,
                FileCompletionBinding {
                    port_id: 1,
                    key_context: 2,
                },
            ),
            Ok(())
        );
        assert_eq!(
            files.associate(20, FileCompletionBinding::default()),
            Err(STATUS_INVALID_PARAMETER)
        );
        assert_eq!(files.can_associate(20), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(
            files.insert_file(30, 77, false),
            Err(STATUS_INSUFFICIENT_RESOURCES)
        );
        assert_eq!(files.retain_file(99), Err(STATUS_INVALID_HANDLE));
    }

    #[test]
    fn completion_packets_are_fifo_but_waiters_are_lifo_per_port() {
        let mut waiters = CompletionWaiterTable::new();
        waiters
            .insert(waiter(1, 10, nt_time::Deadline::Infinite))
            .unwrap();
        waiters
            .insert(waiter(2, 20, nt_time::Deadline::Infinite))
            .unwrap();
        waiters
            .insert(waiter(1, 30, nt_time::Deadline::Infinite))
            .unwrap();
        assert_eq!(waiters.pop_port(1).unwrap().reply_cap, 30);
        assert_eq!(waiters.pop_port(1).unwrap().reply_cap, 10);
        assert_eq!(waiters.pop_port(1), None);
        assert_eq!(waiters.pop_port(2).unwrap().reply_cap, 20);
        assert!(waiters.is_empty());
    }

    #[test]
    fn completion_waiter_reply_identity_and_dynamic_growth_are_enforced() {
        let mut waiters = CompletionWaiterTable::new();
        assert_eq!(
            waiters.insert(waiter(1, 0, nt_time::Deadline::Infinite)),
            Err(STATUS_INVALID_PARAMETER)
        );
        waiters
            .insert(waiter(1, 1, nt_time::Deadline::Infinite))
            .unwrap();
        assert_eq!(
            waiters.insert(waiter(2, 1, nt_time::Deadline::Infinite)),
            Err(STATUS_INVALID_PARAMETER)
        );
        waiters
            .insert(waiter(2, 2, nt_time::Deadline::Infinite))
            .unwrap();
        waiters
            .insert(waiter(3, 3, nt_time::Deadline::Infinite))
            .unwrap();
        assert_eq!(waiters.len(), 3);
        assert!(waiters.records() >= 3);
        assert!(waiters.capacity() >= waiters.records());
        assert_eq!(waiters.allocation_failures(), 0);
        assert_eq!(waiters.store_failures(), 0);
    }

    #[test]
    fn completion_waiter_deadlines_are_ordered_and_infinite_is_ignored() {
        let mut waiters = CompletionWaiterTable::new();
        waiters
            .insert(waiter(1, 1, nt_time::Deadline::Infinite))
            .unwrap();
        waiters
            .insert(waiter(
                1,
                2,
                nt_time::Deadline::Relative {
                    monotonic_100ns: 200,
                },
            ))
            .unwrap();
        waiters
            .insert(waiter(
                2,
                3,
                nt_time::Deadline::Relative {
                    monotonic_100ns: 100,
                },
            ))
            .unwrap();
        waiters
            .insert(waiter(
                3,
                4,
                nt_time::Deadline::Relative {
                    monotonic_100ns: 100,
                },
            ))
            .unwrap();
        assert_eq!(waiters.next_deadline(snapshot(0, 1_000)), Some(100));
        assert_eq!(waiters.pop_due(snapshot(99, 1_099)), None);
        assert_eq!(waiters.pop_due(snapshot(100, 1_100)).unwrap().reply_cap, 3);
        assert_eq!(waiters.pop_due(snapshot(100, 1_100)).unwrap().reply_cap, 4);
        assert_eq!(waiters.next_deadline(snapshot(100, 1_100)), Some(200));
        assert_eq!(waiters.pop_due(snapshot(200, 1_200)).unwrap().reply_cap, 2);
        assert_eq!(waiters.next_deadline(snapshot(200, 1_200)), None);
        assert_eq!(waiters.len(), 1);
    }

    #[test]
    fn completion_waiter_absolute_deadlines_follow_system_clock_changes() {
        let mut waiters = CompletionWaiterTable::new();
        waiters
            .insert(waiter(
                1,
                1,
                nt_time::Deadline::Absolute {
                    system_time_100ns: 2_000,
                },
            ))
            .unwrap();
        waiters
            .insert(waiter(
                1,
                2,
                nt_time::Deadline::Absolute {
                    system_time_100ns: 3_000,
                },
            ))
            .unwrap();

        assert_eq!(waiters.next_deadline(snapshot(100, 1_000)), Some(1_100));
        assert_eq!(waiters.next_deadline(snapshot(200, 4_000)), Some(200));
        assert_eq!(waiters.pop_due(snapshot(200, 4_000)).unwrap().reply_cap, 1);
        assert_eq!(waiters.pop_due(snapshot(200, 4_000)).unwrap().reply_cap, 2);
    }

    #[test]
    fn completion_waiters_cancel_by_thread_without_disturbing_others() {
        let mut waiters = CompletionWaiterTable::new();
        waiters
            .insert(waiter(1, 1, nt_time::Deadline::Infinite))
            .unwrap();
        let mut second = waiter(1, 2, nt_time::Deadline::Infinite);
        second.thread_id = 101;
        waiters.insert(second).unwrap();
        waiters
            .insert(waiter(2, 3, nt_time::Deadline::Infinite))
            .unwrap();
        assert_eq!(waiters.pop_thread(101).unwrap().reply_cap, 1);
        assert_eq!(waiters.pop_thread(101).unwrap().reply_cap, 2);
        assert_eq!(waiters.pop_thread(101), None);
        assert_eq!(waiters.pop_port(2).unwrap().reply_cap, 3);
    }

    #[test]
    fn completion_waiters_cancel_by_process_without_disturbing_others() {
        let mut waiters = CompletionWaiterTable::new();
        let mut first = waiter(1, 1, nt_time::Deadline::Infinite);
        first.process_index = 2;
        waiters.insert(first).unwrap();
        let mut second = waiter(2, 2, nt_time::Deadline::Infinite);
        second.process_index = 3;
        waiters.insert(second).unwrap();
        let mut third = waiter(1, 3, nt_time::Deadline::Infinite);
        third.process_index = 2;
        waiters.insert(third).unwrap();
        assert_eq!(waiters.pop_process(2).unwrap().reply_cap, 1);
        assert_eq!(waiters.pop_process(2).unwrap().reply_cap, 3);
        assert_eq!(waiters.pop_process(2), None);
        assert_eq!(waiters.pop_port(2).unwrap().reply_cap, 2);
    }

    #[test]
    fn uncertain_cancel_retains_exact_waiter_and_excludes_replay_or_port_selection() {
        let mut table = CompletionWaiterTable::new();
        let old = waiter(4, 11, nt_time::Deadline::Infinite);
        table.insert(old).unwrap();
        let selected = table.oldest_thread_for_cancellation(old.thread_id).unwrap();
        assert!(table.begin_cancel_exact(selected));
        assert!(!table.begin_cancel_exact(selected));
        assert_eq!(table.pop_port(4), None);
        assert_eq!(table.len(), 1);
        assert!(table.has_thread(old.thread_id));
        assert!(table.has_process_exact(old.process_index, old.process.unwrap()));
        assert!(table.finish_exact(selected, false).is_none());
        assert_eq!(table.len(), 1);
        assert_eq!(
            table.finish_exact(selected, true).unwrap().reply_cap,
            old.reply_cap
        );
        assert!(table.is_empty());
    }

    #[test]
    fn uncertain_timeout_keeps_reply_owner_and_ignores_reused_process_index() {
        let mut table = CompletionWaiterTable::new();
        let old = waiter(4, 11, nt_time::Deadline::Relative { monotonic_100ns: 5 });
        table.insert(old).unwrap();
        let selected = table.earliest_due(snapshot(6, 6)).unwrap();
        assert!(table.begin_reply_exact(selected));
        assert!(table.earliest_due(snapshot(7, 7)).is_none());
        assert_eq!(table.next_deadline(snapshot(7, 7)), None);
        assert_eq!(table.len(), 1);
        let replacement = nt_types::ProcessIdentity {
            pid: 12,
            generation: nt_types::ProcessGeneration::Hosted(99),
        };
        assert!(!table.has_process_exact(old.process_index, replacement));
        assert!(table.has_process_exact(old.process_index, old.process.unwrap()));
    }

    #[test]
    fn uncertain_reply_can_enter_exact_physical_cancellation_once() {
        let mut table = CompletionWaiterTable::new();
        let old = waiter(4, 6, nt_time::Deadline::Infinite);
        table.insert(old).unwrap();
        let selected = table.newest_port_for_wake(4).unwrap();
        assert!(table.attach_packet_exact(selected, packet(13)));
        assert!(table.begin_wake_reply_exact(selected));
        assert!(table.has_process_exact(selected.process_index, selected.process.unwrap()));
        let selected = table
            .oldest_thread_for_cancellation(selected.thread_id)
            .unwrap();
        assert!(table.begin_cancel_exact(selected));
        assert!(!table.begin_cancel_exact(selected));
        assert!(table.has_process_exact(selected.process_index, selected.process.unwrap()));
        assert_eq!(
            table.acknowledge_cancel_exact(selected),
            Some(Some(packet(13)))
        );
        assert!(!table.has_process_exact(selected.process_index, selected.process.unwrap()));
        assert_eq!(table.requeue_for_port(4).unwrap().1, packet(13));
    }

    #[test]
    fn uncertain_wake_does_not_block_another_waiter_or_port() {
        let mut table = CompletionWaiterTable::new();
        let first = waiter(1, 1, nt_time::Deadline::Infinite);
        let second = waiter(2, 2, nt_time::Deadline::Infinite);
        table.insert(first).unwrap();
        table.insert(second).unwrap();
        let packet1 = CompletionPacket {
            key_context: 11,
            apc_context: 0,
            status: 0,
            information: 0,
        };
        let packet2 = CompletionPacket {
            key_context: 22,
            apc_context: 0,
            status: 0,
            information: 0,
        };
        assert!(table.attach_packet_exact(table.newest_port_for_wake(1).unwrap(), packet1));
        assert!(table.attach_packet_exact(table.newest_port_for_wake(2).unwrap(), packet2));
        let (_, first_wake, _) = table.next_wake_from(0).unwrap();
        assert!(table.begin_wake_reply_exact(first_wake));
        let (_, next, packet) = table.next_wake_from(0).unwrap();
        assert_eq!(next.port_id, 2);
        assert_eq!(packet.key_context, 22);
        assert_eq!(table.finish_exact(next, false), None);
        assert_eq!(
            table.finish_exact(next, true).unwrap().reply_cap,
            second.reply_cap
        );
        assert!(table.has_process_exact(first.process_index, first.process.unwrap()));
    }

    #[test]
    fn cancelled_wake_keeps_packet_and_port_reference_until_fifo_return() {
        let mut table = CompletionWaiterTable::new();
        let selected = waiter(1, 1, nt_time::Deadline::Infinite);
        table.insert(selected).unwrap();
        let packet = CompletionPacket {
            key_context: 10,
            apc_context: 0,
            status: 0,
            information: 0,
        };
        let selected = table.newest_port_for_wake(1).unwrap();
        assert!(table.attach_packet_exact(selected, packet));
        assert!(table.begin_cancel_exact(selected));
        assert_eq!(table.acknowledge_cancel_exact(selected), Some(Some(packet)));
        assert!(!table.has_process_exact(selected.process_index, selected.process.unwrap()));
        assert_eq!(table.requeue_for_port(1).unwrap().1, packet);
        assert!(table.finish_exact(selected, false).is_none());

        let mut full = CompletionPortTable::<1>::new();
        let full_port = full.create(0).unwrap();
        full.enqueue(
            full_port,
            CompletionPacket {
                key_context: 20,
                ..packet
            },
        )
        .unwrap();
        assert_eq!(
            full.enqueue_front(full_port, packet),
            Err(STATUS_QUOTA_EXCEEDED)
        );
        assert_eq!(table.requeue_for_port(1).unwrap().1, packet);

        let mut ports = CompletionPortTable::<3>::new();
        let port = ports.create(0).unwrap();
        assert_eq!(port, 0);
        ports
            .enqueue(
                port,
                CompletionPacket {
                    key_context: 20,
                    ..packet
                },
            )
            .unwrap();
        ports.enqueue_front(port, packet).unwrap();
        assert_eq!(
            ports.remove(port, RemoveMode::Poll),
            Ok(RemoveResult::Packet(packet))
        );
        assert_eq!(
            ports.remove(port, RemoveMode::Poll),
            Ok(RemoveResult::Packet(CompletionPacket {
                key_context: 20,
                ..packet
            }))
        );
        assert_eq!(
            table.finish_exact(selected, true).unwrap().reply_cap,
            selected.reply_cap
        );
    }

    #[test]
    fn cancelled_packet_can_transfer_to_another_waiter_while_port_queue_is_full() {
        let mut table = CompletionWaiterTable::new();
        let former = waiter(1, 1, nt_time::Deadline::Infinite);
        let next = waiter(1, 2, nt_time::Deadline::Infinite);
        table.insert(former).unwrap();
        let former = table.newest_port_for_wake(1).unwrap();
        let selected_packet = CompletionPacket {
            key_context: 10,
            ..CompletionPacket::default()
        };
        assert!(table.attach_packet_exact(former, selected_packet));
        assert!(table.begin_cancel_exact(former));
        assert_eq!(
            table.acknowledge_cancel_exact(former),
            Some(Some(selected_packet))
        );
        table.insert(next).unwrap();
        let waiting = table
            .newest_waiting_if(|port| table.requeue_for_port(port).is_some())
            .unwrap();
        assert_eq!(waiting.reply_cap, next.reply_cap);
        let (cancelled, packet) = table.requeue_for_port(1).unwrap();
        assert_eq!(packet, selected_packet);
        assert_eq!(
            table
                .transfer_requeued_packet_exact(cancelled, waiting)
                .unwrap()
                .reply_cap,
            former.reply_cap
        );
        assert_eq!(table.next_wake_from(0).unwrap().2, selected_packet);
    }
}
