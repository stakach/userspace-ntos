//! ObInsertObject's descriptor installation for Process Manager objects, and its read-back for
//! the access check of an open.
//!
//! A new process or thread carries `DEFAULT_KEY_SECURITY_DESCRIPTOR` (what
//! SeQuerySecurityDescriptorInfo reports for an object without security) until its creator's
//! assigned descriptor is inserted. Assignment itself is `nt_security` policy; the native owner
//! builds the descriptor from the creator subject first, so insertion is a validated move.

use super::*;

impl ProcessManager {
    /// Install the creator-assigned descriptor of a process before any handle makes it visible.
    pub fn insert_process_security(
        &mut self,
        pid: ProcessId,
        descriptor: Vec<u8>,
    ) -> Result<(), u32> {
        let process = self.processes.get_mut(&pid).ok_or(STATUS_INVALID_HANDLE)?;
        process.security_descriptor = descriptor;
        Ok(())
    }

    /// Install the creator-assigned descriptor of a thread before any handle makes it visible. An
    /// activation of a dormant or reclaimed ETHREAD is a new NT thread object: insert its
    /// descriptor between `prepare_thread_activation` and the commit, which preserves it.
    pub fn insert_thread_security(
        &mut self,
        tid: ThreadId,
        descriptor: Vec<u8>,
    ) -> Result<(), u32> {
        let thread = self.threads.get_mut(&tid).ok_or(STATUS_INVALID_HANDLE)?;
        thread.security_descriptor = descriptor;
        Ok(())
    }

    /// A process object's stored descriptor, for the access check of an open by identity.
    pub fn process_security(&self, pid: ProcessId) -> Option<&[u8]> {
        Some(&self.processes.get(&pid)?.security_descriptor)
    }

    /// A thread object's stored descriptor, for the access check of an open by identity.
    pub fn thread_security(&self, tid: ThreadId) -> Option<&[u8]> {
        Some(&self.threads.get(&tid)?.security_descriptor)
    }

    /// Install a job's creator-assigned descriptor before any handle or name publishes it.
    pub fn insert_job_security(&mut self, id: job::JobId, descriptor: Vec<u8>) -> Result<(), u32> {
        self.jobs.insert_security(id, descriptor)
    }

    /// A job object's stored descriptor; `None` for a missing job or one never inserted.
    pub fn job_security(&self, id: job::JobId) -> Option<&[u8]> {
        self.jobs.security(id)
    }
}
