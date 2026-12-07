//! Local filesystem FILE_OBJECTs share the completion table with hosted driver Files, so a port
//! binding, notification modes and the packet rule have one owner whichever stack serves the File.

use super::*;

/// The namespace a table File belongs to. Hosted driver Files and each local FILE_OBJECT table
/// number their objects independently; the domain is kept beside the number rather than encoded
/// into its bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FileCompletionDomain {
    #[default]
    Hosted,
    LocalReadonly,
    LocalOverlay,
}

/// One File of the completion table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileCompletionId {
    pub domain: FileCompletionDomain,
    pub object: u64,
}

impl FileCompletionId {
    pub const fn hosted(file_id: u64) -> Self {
        Self {
            domain: FileCompletionDomain::Hosted,
            object: file_id,
        }
    }

    pub const fn local_readonly(object_id: u32) -> Self {
        Self {
            domain: FileCompletionDomain::LocalReadonly,
            object: object_id as u64,
        }
    }

    pub const fn local_overlay(file_object: u64) -> Self {
        Self {
            domain: FileCompletionDomain::LocalOverlay,
            object: file_object,
        }
    }
}

impl From<u64> for FileCompletionId {
    fn from(file_id: u64) -> Self {
        Self::hosted(file_id)
    }
}

/// The device of local entries: no driver stack, so no CLEANUP or CLOSE is ever owed.
pub const LOCAL_FILE_DEVICE: u64 = u64::MAX;

impl<const FILES: usize> FileCompletionTable<FILES> {
    /// Admit a local FILE_OBJECT when it is first bound to a port or given notification modes.
    /// Its one reference belongs to that FILE_OBJECT: the local filesystem keeps the handle and
    /// in-flight counts, and releases this reference (`release_file`) when the object is
    /// destroyed, which hands back the bound port without posting a packet.
    pub fn insert_local_file(
        &mut self,
        id: FileCompletionId,
        io_mode: FileIoMode,
    ) -> Result<(), u32> {
        if id.domain == FileCompletionDomain::Hosted || self.entry(id).is_some() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.references == 0)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        *entry = FileCompletionEntry {
            domain: id.domain,
            file_id: id.object,
            device_id: LOCAL_FILE_DEVICE,
            references: 1,
            io_mode,
            signaled: true,
            ..FileCompletionEntry::default()
        };
        Ok(())
    }

    /// FileCompletionInformation on a local FILE_OBJECT: admit it if this is its first use and
    /// bind it, or change nothing. Returns whether the object was newly admitted, so the caller
    /// announces it to its filesystem.
    pub fn associate_local_file(
        &mut self,
        id: FileCompletionId,
        io_mode: FileIoMode,
        binding: FileCompletionBinding,
    ) -> Result<bool, u32> {
        if self.entry(id).is_some() {
            return self.associate(id, binding).map(|()| false);
        }
        if io_mode.is_synchronous() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.insert_local_file(id, io_mode)?;
        self.associate(id, binding)
            .expect("a newly admitted asynchronous File accepts its first binding");
        Ok(true)
    }
}
