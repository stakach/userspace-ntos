//! Job object security for the calling thread (#753 slice 2). Job is a `SecurityRequired` type:
//! NtCreateJobObject's `ObInsertObject` assigns its descriptor before a name or handle publishes
//! it, and an existing job is opened only through `ObCheckObjectAccess` against that descriptor.

use super::*;
use crate::access_denial_trace::DeniedObject;
use nt_user_host::ps_object_security::{assign_job_object_security, authorize_job_object_open};

impl ExecNtHandler {
    /// NtCreateJobObject's `SeAssignSecurity` as the calling thread at `previous_mode`: the
    /// ObjectAttributes descriptor at `creator_address`, the `parent` Directory's descriptor for a
    /// named job, and the caller's defaults.
    pub(super) fn assign_created_job_security(
        &mut self,
        creator_address: u64,
        parent: Option<&[u8]>,
        previous_mode: nt_syscall::ProcessorMode,
    ) -> Result<Vec<u8>, u32> {
        let _durable = allocator::enter_durable();
        let creator = match creator_address {
            0 => None,
            address => Some(self.capture_named_creator_security_descriptor(address)?),
        };
        let caller = self.native_handle_caller(previous_mode)?;
        assign_job_object_security(
            &self.pm,
            &mut self.token_store,
            caller,
            creator.as_deref(),
            parent,
        )
    }

    /// `ObCheckObjectAccess` of existing job `id`, opened by `name`, as the calling thread at
    /// `previous_mode`. Returns the access the handle carries; a refusal is traced first.
    pub(super) fn authorize_job_open(
        &mut self,
        id: nt_process::job::JobId,
        desired_access: u32,
        previous_mode: nt_syscall::ProcessorMode,
        name: &[u8],
    ) -> Result<u32, u32> {
        let caller = self.native_handle_caller(previous_mode)?;
        let result =
            authorize_job_object_open(&self.pm, &mut self.token_store, caller, id, desired_access)?;
        if result.granted() {
            return Ok(result.granted_access);
        }
        self.trace_access_denied(
            DeniedObject::Job,
            name.iter().map(|&byte| u16::from(byte)),
            desired_access,
            result.granted_access,
            result.status,
        );
        Err(result.status)
    }
}
