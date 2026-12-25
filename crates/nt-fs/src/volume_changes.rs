//! When each file last changed, counted within this boot.
//!
//! A published volume image stays usable as the start of a log replay for as long as the log and
//! its hive file are what the image holds. The marks here prove that without comparing bytes.

use super::*;

impl MemFs {
    /// Every mutable access to a node counts as a change of it, needed or not.
    pub(super) fn note_change(&mut self) -> u64 {
        self.changes += 1;
        self.changes
    }

    /// A name in `parent` no longer leads where it did.
    pub(super) fn note_entry_left(&mut self, parent: u64) {
        let now = self.note_change();
        if let Some(node) = self.node_mut(parent) { node.entry_left = now; }
    }

    fn path_unchanged_since(&self, path: &str, mark: u64) -> bool {
        // Any path may lead somewhere else after a directory has moved.
        if self.directory_moved > mark { return false; }
        let mut id = 0;
        for name in path.split('\\').filter(|name| !name.is_empty()) {
            let Some(child) = self.child(id, name) else {
                return self.node(id).is_some_and(|directory| directory.entry_left <= mark);
            };
            id = child;
        }
        self.node(id).is_some_and(|node| node.changed <= mark)
    }
}

impl FileSystem {
    pub fn change_mark(&self) -> VolumeChangeMark {
        VolumeChangeMark::from_raw(self.volume.changes)
    }

    /// Whether `path` names the same unchanged file as at `mark`, or named none then either.
    /// `false` says only that this cannot be proven.
    pub fn path_unchanged_since(&self, path: &str, mark: VolumeChangeMark) -> bool {
        self.to_relative(&normalize_separators(path))
            .is_some_and(|relative| self.volume.path_unchanged_since(&relative, mark.raw()))
    }
}
