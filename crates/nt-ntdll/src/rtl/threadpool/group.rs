//! Cleanup groups: `TpAllocCleanupGroup`, `TpReleaseCleanupGroup(Members)`.

use alloc::vec::Vec;

use super::{Freed, Group, Host, Kind, Threadpool, STATUS_INVALID_PARAMETER};

impl Threadpool {
    /// `TpAllocCleanupGroup`.
    pub fn alloc_group(&mut self, group: usize) {
        self.groups.insert(
            group,
            Group {
                refcount: 1,
                shutdown: false,
                members: Vec::new(),
            },
        );
    }

    /// `TpReleaseCleanupGroup`: no new members; freed once its members are gone.
    pub fn release_group(&mut self, group: usize, host: &mut impl Host) -> Result<(), u32> {
        let state = self
            .groups
            .get_mut(&group)
            .filter(|state| !state.shutdown)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        state.shutdown = true;
        self.release_group_ref(group, host);
        Ok(())
    }

    /// First step of `TpReleaseCleanupGroupMembers`: detach every member, take a reference to
    /// each, take it out of its timer, wait or I/O queue and, when asked, cancel their pending
    /// callbacks. The caller then waits until each member [`is_finished`](Self::is_finished)
    /// as a group wait, runs any
    /// [`member_cancel_callback`](Self::member_cancel_callback) outside the lock, and ends with
    /// [`finish_member_release`](Self::finish_member_release).
    pub fn begin_release_members(
        &mut self,
        group: usize,
        cancel_pending: bool,
        host: &mut impl Host,
    ) -> Result<Vec<usize>, u32> {
        let state = self
            .groups
            .get_mut(&group)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let members = core::mem::take(&mut state.members);
        for &member in &members {
            let object = self.objects.get_mut(&member).unwrap();
            object.refcount += 1;
            object.is_group_member = false;
            self.prepare_shutdown(member, host);
        }
        if cancel_pending {
            for &member in &members {
                self.cancel(member, host)?;
            }
        }
        Ok(members)
    }

    /// The group cancel callback and the member's context, for a member that was neither
    /// released nor finished (as a simple callback) while the group waited.
    pub fn member_cancel_callback(
        &self,
        object: usize,
        cancel_pending: bool,
    ) -> Option<(usize, usize)> {
        let state = self.objects.get(&object)?;
        (cancel_pending && !state.shutdown && state.group_cancel_callback != 0)
            .then_some((state.group_cancel_callback, state.userdata))
    }

    /// Last step for one member: release the caller's reference on its behalf (unless it
    /// already released itself) and the reference [`begin_release_members`] took.
    ///
    /// [`begin_release_members`]: Self::begin_release_members
    pub fn finish_member_release(&mut self, object: usize, host: &mut impl Host) {
        let state = self.objects.get_mut(&object).unwrap();
        if !state.shutdown && state.kind != Kind::Simple {
            state.shutdown = true;
            self.release_ref(object, host);
        }
        if let Some(state) = self.objects.get_mut(&object) {
            state.shutdown = true;
            self.release_ref(object, host);
        }
    }

    pub(super) fn release_group_ref(&mut self, group: usize, host: &mut impl Host) {
        let state = self.groups.get_mut(&group).unwrap();
        state.refcount -= 1;
        if state.refcount == 0 {
            debug_assert!(state.shutdown && state.members.is_empty());
            self.groups.remove(&group);
            host.free(Freed::Group(group));
        }
    }
}
