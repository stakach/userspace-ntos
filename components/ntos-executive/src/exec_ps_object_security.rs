//! Creator-subject descriptors for Process and Thread objects created by the calling thread.
//!
//! The descriptor is assigned before the object exists, then inserted before any handle or
//! registration publishes the object, so creation rollback needs no descriptor step.

use super::*;
use nt_user_host::ps_object_security::{
    assign_process_object_security, assign_thread_object_security,
};

impl ExecNtHandler {
    /// PspCreateProcess's descriptor for a child of `parent`, and PspCreateThread's for the first
    /// thread the same caller creates in it.
    pub(super) fn assign_created_process_security(
        &mut self,
        parent: nt_process::ProcessId,
    ) -> Result<(Vec<u8>, Vec<u8>), u32> {
        let (creator, creator_process) = self.calling_thread()?;
        let process =
            assign_process_object_security(&self.pm, &mut self.token_store, creator, Some(parent))?;
        let thread =
            assign_thread_object_security(&self.pm, &mut self.token_store, creator_process)?;
        Ok((process, thread))
    }

    /// PspCreateThread's descriptor for a user thread: the subject is the calling process, even
    /// when the thread is created in another process.
    pub(super) fn assign_created_thread_security(&mut self) -> Result<Vec<u8>, u32> {
        let (_, creator_process) = self.calling_thread()?;
        assign_thread_object_security(&self.pm, &mut self.token_store, creator_process)
    }

    /// The service's calling thread and the process it belongs to.
    fn calling_thread(&self) -> Result<(nt_process::ThreadId, nt_process::ProcessId), u32> {
        let thread = nt_process::ThreadId::try_from(self.current_tid)
            .map_err(|_| nt_process::STATUS_INVALID_HANDLE)?;
        let process = self
            .pm
            .thread(thread)
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?
            .process_id;
        if Some(process) != self.current_pm_pid() {
            return Err(nt_process::STATUS_INVALID_HANDLE);
        }
        Ok((thread, process))
    }
}
