//! `NtCreateLowBoxToken`: the token an AppContainer runs with, and the handles it keeps (#1105).

use super::*;

/// Handles in the System process that keep objects alive for as long as a token of the package
/// they were given to lives.
#[derive(Default)]
pub(crate) struct LowBoxHandles {
    kept: Vec<(nt_security::LowBoxId, Vec<nt_process::Handle>)>,
    /// Handles of packages that are gone. A File's close may have to wait for its device.
    closing: Vec<nt_process::Handle>,
}

impl ExecNtHandler {
    pub(super) unsafe fn nt_create_low_box_token(
        &mut self,
        args: &[u64],
        previous_mode: nt_syscall::ProcessorMode,
    ) -> u32 {
        self.create_low_box_token(args, previous_mode)
            .err()
            .unwrap_or(0)
    }

    unsafe fn create_low_box_token(
        &mut self,
        args: &[u64],
        previous_mode: nt_syscall::ProcessorMode,
    ) -> Result<(), u32> {
        const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
        const TOKEN_DUPLICATE: u32 = 0x0002;

        let (out, package) = (args[0], args[4]);
        if package == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if out & 7 != 0 {
            return Err(STATUS_DATATYPE_MISALIGNMENT);
        }
        if !self.probe_user_output(out, 8) {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        let package = self.capture_client(|memory| nt_security::capture_sid(memory, package))?;
        nt_security::check_package_sid(&package)?;
        let capabilities = self.capture_capabilities(args[6], nt_ulong_arg(args[5]))?;
        let handles = self.capture_handle_array(args[8], nt_ulong_arg(args[7]))?;
        let source = self.token_id_for_handle(args[1], TOKEN_DUPLICATE)?;
        let creator = match args[3] {
            0 => None,
            attributes => {
                let attributes: [u8; 48] = self.capture_user(attributes)?;
                if u32::from_le_bytes(attributes[..4].try_into().unwrap()) != 48 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                self.capture_token_creator_security(&attributes)?
            }
        };
        let caller = self
            .pm_pid_for_pi(self.pi)
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;

        let (token, id) = self
            .token_store
            .create_low_box(source, package, capabilities)?;
        if let Err(status) = self.keep_low_box_handles(caller, id, &handles) {
            let _ = self.token_store.release(token);
            return Err(status);
        }
        self.insert_service_token_security(token, previous_mode, false, creator.as_deref())?;
        match self.insert_owned_token_handle(caller, token, nt_ulong_arg(args[2]), out) {
            0 => Ok(()),
            status => Err(status),
        }
    }

    unsafe fn capture_capabilities(
        &mut self,
        address: u64,
        count: u32,
    ) -> Result<Vec<nt_security::TokenGroup>, u32> {
        if count == 0 {
            return Ok(Vec::new());
        }
        if address & 3 != 0 {
            return Err(STATUS_DATATYPE_MISALIGNMENT);
        }
        let captured = self.capture_client(|memory| {
            nt_security::capture_sid_and_attributes_array(memory, address, count)
        })?;
        Ok(captured
            .into_iter()
            .map(|(sid, attributes)| {
                nt_security::TokenGroup::from_native_attributes(sid, attributes)
            })
            .collect())
    }

    unsafe fn capture_handle_array(&mut self, address: u64, count: u32) -> Result<Vec<u64>, u32> {
        const HANDLE_SIZE: u32 = 8;
        const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
        if count > u32::MAX / HANDLE_SIZE {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if count != 0 && address & u64::from(HANDLE_SIZE - 1) != 0 {
            return Err(STATUS_DATATYPE_MISALIGNMENT);
        }
        // The count is the caller's claim, so the copy grows only as far as memory really reads.
        let mut handles = Vec::new();
        for index in 0..u64::from(count) {
            let entry = address
                .checked_add(index * u64::from(HANDLE_SIZE))
                .ok_or(STATUS_ACCESS_VIOLATION)?;
            let handle = self.capture_user_u64(entry)?;
            handles
                .try_reserve(1)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            handles.push(handle);
        }
        Ok(handles)
    }

    /// Open each of `caller`'s `handles` again in the System process, with no access. What was
    /// opened before a failure goes when the package's token is released.
    unsafe fn keep_low_box_handles(
        &mut self,
        caller: nt_process::ProcessId,
        id: nt_security::LowBoxId,
        handles: &[u64],
    ) -> Result<(), u32> {
        if handles.is_empty() {
            return Ok(());
        }
        let mut kept = Vec::new();
        kept.try_reserve_exact(handles.len())
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        self.low_box_handles
            .kept
            .try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        let mut result = Ok(());
        for &handle in handles {
            match self.keep_object(caller, handle) {
                Ok(handle) => kept.push(handle),
                Err(status) => {
                    result = Err(status);
                    break;
                }
            }
        }
        self.low_box_handles.kept.push((id, kept));
        result
    }

    unsafe fn keep_object(
        &mut self,
        caller: nt_process::ProcessId,
        handle: u64,
    ) -> Result<nt_process::Handle, u32> {
        let object = nt_process::Handle::try_from(handle)
            .ok()
            .and_then(|handle| self.pm.lookup_handle(caller, handle))
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let system = self.system_process_id()?;
        self.retain_external_handle_reference(object)?;
        self.insert_process_handle(system, object, 0)
            .inspect_err(|_| self.release_external_handle_reference(object))
    }

    fn system_process_id(&self) -> Result<nt_process::ProcessId, u32> {
        self.pm
            .initial_system_identity()
            .map(|system| system.process_id())
            .ok_or(nt_process::STATUS_INVALID_HANDLE)
    }

    /// Close what a package kept once its last token is gone.
    pub(super) fn release_retired_low_box_handles(&mut self) {
        for id in self.token_store.take_retired_low_boxes() {
            let kept = &mut self.low_box_handles.kept;
            if let Some(index) = kept.iter().position(|(owner, _)| *owner == id) {
                let (_, handles) = kept.swap_remove(index);
                self.low_box_handles.closing.extend(handles);
            }
        }
        if self.low_box_handles.closing.is_empty() {
            return;
        }
        let Ok(system) = self.system_process_id() else {
            return;
        };
        let mut closing = core::mem::take(&mut self.low_box_handles.closing);
        closing.retain(|&handle| {
            self.close_process_handle_checked(system, u64::from(handle))
                .is_err()
        });
        self.low_box_handles.closing.append(&mut closing);
    }
}
