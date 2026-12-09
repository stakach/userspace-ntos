//! NtDuplicateObject: resolve the source and target process handles, then duplicate the typed
//! object from the source EPROCESS handle table into the target table.

use super::*;

impl ExecNtHandler {
    /// NtDuplicateObject(SourceProcess, SourceHandle, TargetProcess, *TargetHandle,
    /// DesiredAccess, HandleAttributes, Options). Resolve process handles in the caller's
    /// table and duplicate the typed object into the target EPROCESS table. When a real CSR
    /// API worker is executing a delivered client request, ReactOS BaseSrv can name the
    /// client's handle table as the source process; recover that table from the in-flight LPC
    /// message context instead of fabricating a scalar handle result.
    pub(super) fn nt_duplicate_object(&mut self, args: &[u64]) -> u32 {
        const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
        const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
        const DUPLICATE_CLOSE_SOURCE: u32 = 0x1;
        const DUPLICATE_SAME_ACCESS: u32 = 0x2;

        let source_handle = args[1] as nt_process::Handle;
        let source_pid = self.resolve_process_handle(args[0]);
        let options = nt_ulong_arg(args[6]);
        let mut target_pid_for_peak = None;
        let mut close_source_pid = source_pid;
        let mut recovered_source_from_csr_client = false;
        let result = if args[2] == 0 {
            if args[3] == 0 && options & DUPLICATE_CLOSE_SOURCE != 0 {
                Ok(None)
            } else {
                Err(STATUS_INVALID_HANDLE)
            }
        } else {
            let Some(target_pid) = self.resolve_process_handle(args[2]) else {
                return STATUS_INVALID_HANDLE;
            };
            target_pid_for_peak = Some(target_pid);
            let desired_access =
                (options & DUPLICATE_SAME_ACCESS == 0).then_some(nt_ulong_arg(args[4]));
            match self.duplicate_process_handle_with_request_source(
                source_pid,
                source_handle,
                target_pid,
                desired_access,
            ) {
                Ok((handle, owner_pid, recovered)) => {
                    close_source_pid = Some(owner_pid);
                    recovered_source_from_csr_client = recovered;
                    Ok(Some(handle as u64))
                }
                Err(status) => Err(status),
            }
        };

        if options & DUPLICATE_CLOSE_SOURCE != 0 {
            if close_source_pid.is_none() {
                close_source_pid = self.csr_client_source_pid_for_handle(source_handle);
            }
            if let Some(pid) = close_source_pid {
                let _ = self.close_process_handle(pid, args[1]);
            }
        }
        if self.current_badge == 12 {
            print_str(b"[duplicate-object] source=0x");
            print_hex_u64(args[1]);
            print_str(b" target-out=0x");
            print_hex_u64(args[3]);
            print_str(b" options=0x");
            print_hex(options);
            match result {
                Ok(Some(handle)) => {
                    print_str(b" native=0x");
                    print_hex_u64(handle);
                    print_str(b"\n");
                }
                Ok(None) => print_str(b" close-only\n"),
                Err(status) => {
                    print_str(b" status=0x");
                    print_hex(status);
                    print_str(b"\n");
                }
            }
        }
        if recovered_source_from_csr_client {
            let trace = CSR_DUPLICATE_CLIENT_SOURCE_TRACE_N.fetch_add(1, Ordering::Relaxed);
            if trace < 32 {
                print_str(b"[csr-duplicate] worker_badge=");
                print_u64(self.current_badge);
                print_str(b" source_handle=0x");
                print_hex_u64(args[1]);
                print_str(b" source_process=0x");
                print_hex_u64(args[0]);
                print_str(b" recovered_client_pid=");
                print_u64(close_source_pid.unwrap_or(0) as u64);
                print_str(b" target_pid=");
                print_u64(target_pid_for_peak.unwrap_or(0) as u64);
                print_str(b"\n");
            }
        }
        match result {
            Ok(Some(handle)) => {
                if !unsafe { self.xas_write_u64(args[3], handle) } {
                    let _ = self.close_process_handle(target_pid_for_peak.unwrap(), handle);
                    return STATUS_ACCESS_VIOLATION;
                }
                0
            }
            Ok(None) => 0,
            Err(status) => status,
        }
    }

    fn csr_client_source_pid_for_handle(
        &self,
        handle: nt_process::Handle,
    ) -> Option<nt_process::ProcessId> {
        let client_pid = self.current_server_client_pid;
        if client_pid == 0 {
            return None;
        }
        self.pm
            .lookup_handle(client_pid, handle)
            .is_some()
            .then_some(client_pid)
    }

    pub(crate) fn duplicate_process_handle_with_access(
        &mut self,
        source_pid: nt_process::ProcessId,
        source_handle: nt_process::Handle,
        target_pid: nt_process::ProcessId,
        desired_access: Option<u32>,
    ) -> Result<nt_process::Handle, u32> {
        let object = self
            .pm
            .lookup_handle(source_pid, source_handle)
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let source_access = self
            .pm
            .handle_access(source_pid, source_handle)
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let source_flags = self
            .pm
            .handle_flags(source_pid, source_handle)
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let desired_access = desired_access.map(|access| match object {
            nt_process::HandleObject::TokenObject(_) | nt_process::HandleObject::Token(_) => {
                nt_security::map_token_access(access)
            }
            nt_process::HandleObject::Job(_) => nt_process::job::map_job_access(access),
            _ => access,
        });
        self.retain_external_handle_reference(object)?;
        let handle = match self.insert_process_handle(
            target_pid,
            object,
            desired_access.unwrap_or(source_access),
        ) {
            Ok(handle) => handle,
            Err(status) => {
                self.release_external_handle_reference(object);
                return Err(status);
            }
        };
        if let Err(status) = self.pm.set_handle_flags(target_pid, handle, source_flags) {
            if let Ok(object) = self.pm.take_handle(target_pid, handle) {
                self.release_handle_object(object);
            }
            return Err(status);
        }
        // ★ Record the logon token crossing into winlogon: `LsapLogonUser`'s closing
        // `NtDuplicateObject(NtCurrentProcess(), TokenHandle, ClientProcessHandle, &Reply.Token, …)`
        // (authpackage.c:1712). Only the token the `NtCreateToken` service minted counts.
        if let nt_process::HandleObject::TokenObject(token) = object {
            if token.raw() as u64 == SE_CREATE_TOKEN_ID.load(Ordering::Relaxed)
                && SE_CREATE_TOKEN_ID.load(Ordering::Relaxed) != 0
                && self.pi_for_pid(target_pid) == Some(2)
            {
                WINLOGON_LOGON_TOKEN_HANDLE.store(handle as u64, Ordering::Relaxed);
                WINLOGON_LOGON_TOKEN_DUPLICATES.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(handle)
    }

    fn duplicate_process_handle_with_request_source(
        &mut self,
        source_pid: Option<nt_process::ProcessId>,
        source_handle: nt_process::Handle,
        target_pid: nt_process::ProcessId,
        desired_access: Option<u32>,
    ) -> Result<(nt_process::Handle, nt_process::ProcessId, bool), u32> {
        let mut invalid_status = STATUS_INVALID_HANDLE;
        if let Some(pid) = source_pid {
            match self.duplicate_process_handle_with_access(
                pid,
                source_handle,
                target_pid,
                desired_access,
            ) {
                Ok(handle) => return Ok((handle, pid, false)),
                Err(status) if status != STATUS_INVALID_HANDLE => return Err(status),
                Err(status) => invalid_status = status,
            }
        }

        let Some(client_pid) = self.csr_client_source_pid_for_handle(source_handle) else {
            return Err(invalid_status);
        };
        if Some(client_pid) == source_pid {
            return Err(invalid_status);
        }
        self.duplicate_process_handle_with_access(
            client_pid,
            source_handle,
            target_pid,
            desired_access,
        )
        .map(|handle| (handle, client_pid, true))
    }
}
