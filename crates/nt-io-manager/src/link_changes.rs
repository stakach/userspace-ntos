//! The symbolic links that drivers created and deleted, for name tables other than the I/O
//! manager's own.
//!
//! `IoCreateSymbolicLink` and `IoDeleteSymbolicLink` change the Object Manager's namespace. A
//! table that serves user processes from its own copy takes the changes in the order they were
//! made, and returns those it cannot apply yet.

use crate::{IoManager, ObjectManagerPort};
use alloc::vec::Vec;
use nt_status::NtStatus;
use nt_types::{NtPath, ObjectId};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LinkChange {
    Created {
        link: NtPath,
        target: NtPath,
        object: ObjectId,
    },
    Deleted {
        link: NtPath,
    },
}

/// What a name table did with one change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkApplied {
    /// Applied, or it can never be.
    Done,
    /// The link's Directory is not in the table yet. Changes to other links may go first: a
    /// later change to this link waits for the same Directory.
    NoDirectory,
    /// Out of memory. No later change may go first.
    Blocked,
}

/// Apply `changes` in order and keep those that have to wait.
pub fn apply_link_changes(
    changes: &mut Vec<LinkChange>,
    mut apply: impl FnMut(&LinkChange) -> LinkApplied,
) {
    let mut blocked = false;
    changes.retain(|change| {
        if blocked {
            return true;
        }
        let applied = apply(change);
        blocked = applied == LinkApplied::Blocked;
        applied != LinkApplied::Done
    });
}

impl<P: ObjectManagerPort> IoManager<P> {
    /// Create a symbolic link through the Object Manager (spec §11.4).
    pub fn create_symbolic_link(&mut self, link: &NtPath, target: &NtPath) -> Result<(), NtStatus> {
        self.reserve_link_change()?;
        self.volume_names.reserve()?;
        let object = self.port.create_symbolic_link(link, target)?;
        self.volume_names.created(link, target);
        self.link_changes.push(LinkChange::Created {
            link: link.clone(),
            target: target.clone(),
            object,
        });
        Ok(())
    }

    /// Delete a symbolic link through the Object Manager (spec §11.4).
    pub fn delete_symbolic_link(&mut self, link: &NtPath) -> Result<(), NtStatus> {
        self.reserve_link_change()?;
        self.port.delete_symbolic_link(link)?;
        self.volume_names.deleted(link);
        self.link_changes
            .push(LinkChange::Deleted { link: link.clone() });
        Ok(())
    }

    /// A link may not change without its record, so the room comes first.
    fn reserve_link_change(&mut self) -> Result<(), NtStatus> {
        self.link_changes
            .try_reserve(1)
            .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)
    }
}

impl<P> IoManager<P> {
    pub fn has_link_changes(&self) -> bool {
        !self.link_changes.is_empty()
    }

    pub fn take_link_changes(&mut self) -> Vec<LinkChange> {
        core::mem::take(&mut self.link_changes)
    }

    /// Give back what [`Self::take_link_changes`] handed out and could not be applied. No link
    /// may have changed in between: these are the oldest changes.
    pub fn return_link_changes(&mut self, waiting: Vec<LinkChange>) {
        assert!(
            self.link_changes.is_empty(),
            "a link changed while its record was out"
        );
        self.link_changes = waiting;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MockObjectPort;

    fn path(text: &str) -> NtPath {
        NtPath::parse_str(text).unwrap()
    }

    #[test]
    fn changes_are_recorded_in_order_and_a_refusal_leaves_none() {
        let mut io = IoManager::new(MockObjectPort::new());
        assert!(!io.has_link_changes());
        let (link, target) = (path(r"\??\Volume1"), path(r"\Device\HarddiskVolume1"));
        io.create_symbolic_link(&link, &target).unwrap();
        assert_eq!(
            io.create_symbolic_link(&link, &target),
            Err(NtStatus::OBJECT_NAME_COLLISION)
        );
        io.delete_symbolic_link(&link).unwrap();
        assert_eq!(
            io.delete_symbolic_link(&link),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
        let changes = io.take_link_changes();
        let [LinkChange::Created { link: made, target: to, object }, LinkChange::Deleted { link: gone }] =
            changes.as_slice()
        else {
            panic!("{changes:?}")
        };
        assert_eq!((made, to, gone), (&link, &target, &link));
        assert_ne!(*object, ObjectId::NULL);
        assert!(!io.has_link_changes());
    }

    #[test]
    fn a_change_waits_for_its_directory_and_nothing_overtakes_a_lack_of_memory() {
        let change = |name: &str| LinkChange::Deleted { link: path(name) };
        let (a, b, c) = (change(r"\Missing\A"), change(r"\??\B"), change(r"\??\C"));
        let run = |applied: [LinkApplied; 3]| {
            let mut changes = alloc::vec![a.clone(), b.clone(), c.clone()];
            let (mut next, mut asked) = (applied.into_iter(), 0);
            apply_link_changes(&mut changes, |_| {
                asked += 1;
                next.next().unwrap()
            });
            (changes, asked)
        };
        use LinkApplied::{Blocked, Done, NoDirectory};
        assert_eq!(run([Done, Done, Done]), (alloc::vec![], 3));
        assert_eq!(run([NoDirectory, Done, Done]), (alloc::vec![a.clone()], 3));
        assert_eq!(run([Done, Blocked, Done]), (alloc::vec![b.clone(), c.clone()], 2));
    }

    #[test]
    fn returned_changes_stay_before_later_ones() {
        let mut io = IoManager::new(MockObjectPort::new());
        let target = path(r"\Device\X");
        io.create_symbolic_link(&path(r"\Missing\A"), &target).unwrap();
        let waiting = io.take_link_changes();
        io.return_link_changes(waiting.clone());
        io.create_symbolic_link(&path(r"\??\B"), &target).unwrap();
        let all = io.take_link_changes();
        assert_eq!((all.len(), &all[0]), (2, &waiting[0]));
    }
}
