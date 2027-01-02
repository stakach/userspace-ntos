//! Entries of the installed layer that were deleted or renamed away.
//!
//! The installed layer is read-only, so the writable layer records which of its entries are
//! gone. An installed entry is named by its `FatDirectoryRecord::with_parent_cluster` id, which
//! never changes: a disk image always holds both layers of one build. Without the record an
//! installed entry would come back as soon as the writable one that hid it had left.

use alloc::vec::Vec;

use super::*;

/// The bytes one removed entry takes in a saved volume.
const REMOVED_INSTALLED_LEN: usize = 8;

/// A sorted set of installed entry ids.
#[derive(Default)]
pub(super) struct RemovedInstalled(Vec<u64>);

impl RemovedInstalled {
    pub(super) fn contains(&self, id: u64) -> bool {
        self.0.binary_search(&id).is_ok()
    }

    pub(super) fn ids(&self) -> &[u64] {
        &self.0
    }

    /// Make room, so that the removals a request leads to cannot fail for memory later on.
    pub(super) fn reserve(&mut self, count: usize) -> Result<(), u32> {
        self.0.try_reserve(count).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)
    }

    /// Uses the room that [`Self::reserve`] made.
    pub(super) fn insert(&mut self, id: u64) {
        if let Err(index) = self.0.binary_search(&id) {
            self.0.insert(index, id);
        }
    }

    /// Add an id read from a saved volume, which lists them in ascending order.
    pub(super) fn restore(&mut self, id: u64) -> Result<(), MemFsSnapshotError> {
        if self.0.last().is_some_and(|last| *last >= id) {
            return Err(MemFsSnapshotError::InvalidRecord);
        }
        self.0.try_reserve(1).map_err(|_| MemFsSnapshotError::OutOfMemory)?;
        self.0.push(id);
        Ok(())
    }

    pub(super) fn encoded_len(&self) -> usize {
        self.0.len() * REMOVED_INSTALLED_LEN
    }
}

impl MemFs {
    /// Room for the deletion of every node there is, and for both names of a rename. Every
    /// request that can end in a removal asks for it, so the removals of the requests admitted
    /// so far always fit.
    pub(super) fn reserve_installed_removals(&mut self) -> Result<(), u32> {
        self.removed_installed.reserve(self.nodes.len() + 2)
    }

    /// The installed entry that the writable entry hides.
    pub(super) fn hidden_installed(&self, entry_id: u64) -> Option<u64> {
        let (parent, index, _) = self.entry_location(entry_id)?;
        self.node(parent)?.children[index].installed
    }

    /// The bytes a saved volume grows by when these installed entries are removed together.
    pub(super) fn removals_len<const N: usize>(&self, ids: [Option<u64>; N]) -> usize {
        let added = |index: usize| {
            ids[index].is_some_and(|id| !self.removed_installed.contains(id))
                && !ids[..index].contains(&ids[index])
        };
        (0..N).filter(|index| added(*index)).count() * REMOVED_INSTALLED_LEN
    }
}

impl FileSystem {
    /// Record which installed entry the open file's writable entry hides. That entry counts as
    /// removed once the writable one is deleted or renamed away.
    pub fn note_installed_entry(&mut self, handle: u64, installed: u64) -> u32 {
        let Some(entry_id) = self.obj(handle).map(|object| object.entry_id) else {
            return STATUS_INVALID_HANDLE;
        };
        let Some((parent, index, _)) = self.volume.entry_location(entry_id) else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        // Not saved, so this is not a change of the volume.
        self.volume.nodes[parent as usize].as_mut().expect("located parent")
            .children[index].installed = Some(installed);
        STATUS_SUCCESS
    }

    /// Whether the installed entry was deleted or renamed away.
    pub fn installed_entry_removed(&self, installed: u64) -> bool {
        self.volume.removed_installed.contains(installed)
    }

    /// Whether any installed entry was removed, so a listing can skip the check for each one.
    pub fn any_installed_entry_removed(&self) -> bool {
        !self.volume.removed_installed.ids().is_empty()
    }
}

#[cfg(test)]
#[path = "removed_installed_tests.rs"]
mod tests;
