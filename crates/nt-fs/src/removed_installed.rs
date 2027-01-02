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

/// A directory of the installed layer that an open writable directory hides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstalledDirectory {
    /// The id of its entry.
    pub id: u64,
    pub first_cluster: u32,
    /// How many entries the installed layer has in it, without `.` and `..`. This never changes.
    pub children: u32,
}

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

    /// How many entries of the directory that starts at this cluster are removed. The upper half
    /// of an id is the cluster of its directory.
    pub(super) fn count_in(&self, first_cluster: u32) -> usize {
        let before = |cluster: u64| self.0.partition_point(|id| id >> 32 < cluster);
        before(u64::from(first_cluster) + 1) - before(u64::from(first_cluster))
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
    /// Whether the directory has no entry in either layer. An installed entry that a writable
    /// one hides is in the writable directory as well.
    pub(super) fn directory_is_empty(&self, node: &MemFsNode) -> bool {
        node.children.is_empty() && node.installed_directory.is_none_or(|installed| {
            self.removed_installed.count_in(installed.first_cluster) >= installed.children as usize
        })
    }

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

    /// [`Self::note_installed_entry`] for an open directory. From now on it counts as empty only
    /// when the installed entries in it are removed too. A directory that was made only for this
    /// open takes the times and attributes of the installed one, `made_from`.
    pub fn note_installed_directory(
        &mut self,
        handle: u64,
        installed: InstalledDirectory,
        made_from: Option<&FileMetadata>,
    ) -> u32 {
        let Some(node_id) = self.obj(handle).map(|object| object.node_id) else {
            return STATUS_INVALID_HANDLE;
        };
        match self.volume.nodes[node_id as usize].as_mut() {
            Some(node) if node.is_dir => {
                node.installed_directory = Some(installed);
                if let Some(original) = made_from {
                    node.creation_time = original.creation_time;
                    node.last_access_time = original.last_access_time;
                    node.last_write_time = original.last_write_time;
                    node.change_time = original.change_time;
                    node.attributes =
                        original.attributes & FILE_ATTRIBUTE_SETTABLE | FILE_ATTRIBUTE_DIRECTORY;
                }
            }
            _ => return STATUS_NOT_A_DIRECTORY,
        }
        self.note_installed_entry(handle, installed.id)
    }

    /// Whether the installed entry was deleted or renamed away.
    pub fn installed_entry_removed(&self, installed: u64) -> bool {
        self.volume.removed_installed.contains(installed)
    }

    /// The installed walk can still reach a deleted directory. A new writable
    /// directory at that name restores the path, but not the old children.
    pub fn check_installed_parent(&self, installed: u64, relative: &[u8]) -> Result<(), u32> {
        if !self.installed_entry_removed(installed) {
            return Ok(());
        }
        let Some(end) = relative.iter().rposition(|byte| *byte == b'\\') else {
            return Ok(());
        };
        match self.try_query_metadata_relative(&relative[..end])? {
            Some(parent) if parent.is_directory => Ok(()),
            Some(_) => Err(STATUS_NOT_A_DIRECTORY),
            None => Err(STATUS_OBJECT_PATH_NOT_FOUND),
        }
    }

    /// Whether any installed entry was removed, so a listing can skip the check for each one.
    pub fn any_installed_entry_removed(&self) -> bool {
        !self.volume.removed_installed.ids().is_empty()
    }
}

#[cfg(test)]
#[path = "removed_installed_tests.rs"]
mod tests;
