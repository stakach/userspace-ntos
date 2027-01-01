//! The source handle of `NtDuplicateObject`, as `ObpReferenceProcessObjectByHandle` resolves it.

use crate::{
    Handle, HandleFlags, HandleObject, ProcessId, ProcessManager, ThreadId, PROCESS_ALL_ACCESS,
    STATUS_INVALID_HANDLE, THREAD_ALL_ACCESS,
};

/// What a source handle names and carries into its duplicate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DuplicateSource {
    pub object: HandleObject,
    pub granted_access: u32,
    pub flags: HandleFlags,
}

const DUPLICATE_SAME_ATTRIBUTES: u32 = 0x4;

impl DuplicateSource {
    /// What the new handle carries: the attributes that the caller of `NtDuplicateObject` asks
    /// for, or with `DUPLICATE_SAME_ATTRIBUTES` those of the source.
    pub fn target_flags(&self, attributes: u32, options: u32) -> HandleFlags {
        if options & DUPLICATE_SAME_ATTRIBUTES != 0 {
            self.flags
        } else {
            HandleFlags::from_object_attributes(attributes)
        }
    }
}

impl ProcessManager {
    /// Resolve `handle` in the table of `source`, which may be another process than the caller's.
    /// `NtCurrentProcess()` is then the source process, and `NtCurrentThread()` still the calling
    /// thread. Both carry the object's whole access and no attributes.
    pub fn duplicate_source(
        &self,
        source: ProcessId,
        current_tid: ThreadId,
        handle: u64,
    ) -> Result<DuplicateSource, u32> {
        const CURRENT_PROCESS: u64 = u64::MAX;
        const CURRENT_THREAD: u64 = u64::MAX - 1;
        let pseudo = match handle {
            CURRENT_PROCESS => Some((HandleObject::Process(source), PROCESS_ALL_ACCESS)),
            CURRENT_THREAD => Some((HandleObject::Thread(current_tid), THREAD_ALL_ACCESS)),
            _ => None,
        };
        if let Some((object, granted_access)) = pseudo {
            return Ok(DuplicateSource {
                object,
                granted_access,
                flags: HandleFlags::default(),
            });
        }
        let handle = Handle::try_from(handle).map_err(|_| STATUS_INVALID_HANDLE)?;
        let resolve = || {
            Some(DuplicateSource {
                object: self.lookup_handle(source, handle)?,
                granted_access: self.handle_access(source, handle)?,
                flags: self.handle_flags(source, handle)?,
            })
        };
        resolve().ok_or(STATUS_INVALID_HANDLE)
    }
}
