//! Process and Thread object security for the calling thread: creator-subject descriptors for
//! the objects it creates, and the access check of its opens.
//!
//! The descriptor is assigned before the object exists, then inserted before any handle or
//! registration publishes the object, so creation rollback needs no descriptor step.

use super::*;
use crate::access_denial_trace::DeniedObject;
use nt_user_host::ps_object_security::{
    assign_process_object_security, assign_thread_object_security, authorize_process_object_open,
    authorize_thread_object_open,
};

/// The resolved object of an NtOpenProcess or NtOpenThread.
#[derive(Clone, Copy)]
pub(super) enum PsOpenTarget {
    Process(nt_process::ProcessId),
    Thread(nt_process::ThreadId),
}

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

    /// ObOpenObjectByPointer's ObCheckObjectAccess for the calling thread at `previous_mode`.
    /// Returns the access the handle carries; a refusal is traced before its status returns.
    pub(super) fn authorize_ps_open(
        &mut self,
        target: PsOpenTarget,
        desired_access: u32,
        previous_mode: nt_syscall::ProcessorMode,
    ) -> Result<u32, u32> {
        let result = self.check_ps_open(target, desired_access, previous_mode)?;
        if result.granted() {
            return Ok(result.granted_access);
        }
        let (object, name) = self.ps_open_trace_name(target);
        self.trace_access_denied(
            object,
            name.units(),
            desired_access,
            result.granted_access,
            result.status,
        );
        Err(result.status)
    }

    /// The same check with its full result, for a caller that expects refusals.
    pub(super) fn check_ps_open(
        &mut self,
        target: PsOpenTarget,
        desired_access: u32,
        previous_mode: nt_syscall::ProcessorMode,
    ) -> Result<nt_security::AccessCheckResult, u32> {
        let caller = self.native_handle_caller(previous_mode)?;
        let (pm, tokens) = (&self.pm, &mut self.token_store);
        match target {
            PsOpenTarget::Process(process) => {
                authorize_process_object_open(pm, tokens, caller, process, desired_access)
            }
            PsOpenTarget::Thread(thread) => {
                authorize_thread_object_open(pm, tokens, caller, thread, desired_access)
            }
        }
    }

    /// The denied target as `<image> pid=N`, with ` tid=N` for a thread.
    fn ps_open_trace_name(&self, target: PsOpenTarget) -> (DeniedObject, TraceName) {
        let mut name = TraceName::new();
        let (object, process, thread) = match target {
            PsOpenTarget::Process(process) => (DeniedObject::Process, Some(process), None),
            PsOpenTarget::Thread(thread) => (
                DeniedObject::Thread,
                self.pm.thread(thread).map(|thread| thread.process_id),
                Some(thread),
            ),
        };
        if let Some(process) = process {
            if let Some(image) = self.pm.process(process) {
                name.push(image.image_file_name.as_bytes());
                name.push(b" ");
            }
            name.push(b"pid=");
            name.push_decimal(process);
        }
        if let Some(thread) = thread {
            name.push(b" tid=");
            name.push_decimal(thread);
        }
        (object, name)
    }

    /// The service's calling thread and the process it belongs to.
    pub(super) fn calling_thread(
        &self,
    ) -> Result<(nt_process::ThreadId, nt_process::ProcessId), u32> {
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

/// A bounded, allocation-free trace name; longer text is truncated.
struct TraceName {
    bytes: [u8; 96],
    len: usize,
}

impl TraceName {
    const fn new() -> Self {
        Self {
            bytes: [0; 96],
            len: 0,
        }
    }

    fn push(&mut self, text: &[u8]) {
        for &byte in text {
            if self.len == self.bytes.len() {
                return;
            }
            self.bytes[self.len] = byte;
            self.len += 1;
        }
    }

    fn push_decimal(&mut self, mut value: u32) {
        let mut digits = [0; 10];
        let mut start = digits.len();
        loop {
            start -= 1;
            digits[start] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        self.push(&digits[start..]);
    }

    fn units(&self) -> impl Iterator<Item = u16> + Clone + '_ {
        self.bytes[..self.len].iter().map(|&byte| u16::from(byte))
    }
}
