//! Native ALPC create ingress binding. No port-service effect occurs here.

use core::sync::atomic::{AtomicU64, Ordering};
use nt_alpc_native_capture::{CreateOwner, RetainedCreate};
use nt_process::native_alpc_port::{AlpcPortIdentity, NativeAlpcPortPublication};

const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
static NEXT_ALPC_CREATE_INVOCATION: AtomicU64 = AtomicU64::new(1);

pub(crate) struct PreparedCreatePort {
    pub(crate) pi: usize,
    pub(crate) badge: u64,
    pub(crate) process_id: u64,
    pub(crate) thread_id: u64,
    pub(crate) process_generation: u64,
    pub(crate) captured: nt_alpc_native_capture::CapturedCreatePort,
}

/// Owns the original Reply, exact service request, and invisible process
/// handle. The service route may move this across waits but may not drop it
/// after submission or expose its table slot before checked copyout.
#[must_use = "retain ALPC create across uncertain service and Reply effects"]
pub(crate) struct PendingCreatePort {
    pi: usize,
    output: u64,
    process_id: u64,
    process_generation: u64,
    retained: RetainedCreate,
    publication: NativeAlpcPortPublication,
    name: alloc::vec::Vec<u16>,
    security_descriptor: Option<alloc::vec::Vec<u8>>,
}

impl PendingCreatePort {
    pub(crate) fn request(&self) -> &[u8] { self.retained.request() }
    pub(crate) fn reply_cap(&self) -> u64 { self.retained.reply_cap() }
    pub(crate) fn token(&self) -> (u64, u64) { self.retained.token() }
    pub(crate) fn thread_id(&self) -> u64 { self.retained.owner().thread_id }
    pub(crate) fn process_handle(&self) -> u64 { self.publication.value() }

    pub(crate) fn begin(&mut self, request_id: u64) -> Result<(), u32> {
        self.retained.begin(request_id).map_err(|_| STATUS_INVALID_PARAMETER)
    }

    /// A rejected SQE is known to have no service effect; retire the table
    /// reservation before the caller can receive its failure status.
    pub(crate) fn no_effect(&mut self, pm: &mut nt_process::ProcessManager,
        status: i32) -> Result<(), u32> {
        self.retained.no_effect(status).map_err(|_| STATUS_INVALID_PARAMETER)?;
        assert!(self.publication.abort(pm)?.is_none(), "unsubmitted ALPC port was bound");
        self.retained.process_handle_aborted(self.process_handle())
            .map_err(|_| STATUS_INVALID_HANDLE)
    }

    /// Bind only an exact terminal CQE. An uncertain result leaves both the
    /// request and invisible process slot owned by this pending operation.
    pub(crate) fn complete(&mut self, pm: &mut nt_process::ProcessManager,
        request_id: u64, status: i32, service_handle: u64) -> Result<(), u32> {
        self.retained.complete(request_id, status, service_handle)
            .map_err(|_| STATUS_INVALID_PARAMETER)?;
        if status == 0 {
            if let Err(error) = self.publication.bind(pm, service_handle) {
                assert!(self.publication.abort(pm)?.is_none(), "failed ALPC bind published a handle");
                self.retained.process_handle_aborted(self.process_handle())
                    .map_err(|_| STATUS_INVALID_HANDLE)?;
                return Err(error);
            }
        } else {
            assert!(self.publication.abort(pm)?.is_none(), "failed ALPC create published a handle");
            self.retained.process_handle_aborted(self.process_handle())
                .map_err(|_| STATUS_INVALID_HANDLE)?;
        }
        Ok(())
    }

    /// Write the process-local handle into the exact captured process address
    /// space, then make its pre-bound slot visible. Failed publication retains
    /// the service handle for exact checked close.
    pub(crate) unsafe fn copyout(&mut self, handler: &mut crate::ExecNtHandler)
        -> Result<(), u32> {
        if handler.pm_pid_for_pi(self.pi).map(u64::from) != Some(self.process_id)
            || handler.hosted_process_generation(self.pi) != Some(self.process_generation)
        {
            self.abort_bound(&mut handler.pm)?;
            return Err(STATUS_INVALID_HANDLE);
        }
        let handle = self.process_handle();
        let written = handler.process_memory_write_status(
            self.pi, self.output, &handle.to_le_bytes()).is_ok();
        self.retained.copyout(handle, written).map_err(|_| STATUS_INVALID_PARAMETER)?;
        if !written {
            self.abort_bound(&mut handler.pm)?;
            return Ok(());
        }
        if let Some(descriptor) = self.security_descriptor.take() {
            let service_handle = self.retained.terminal()
                .filter(|result| result.status == 0)
                .map(|result| result.handle).ok_or(STATUS_INVALID_HANDLE)?;
            if let Err(error) = handler.native_alpc_secured_ports.register(
                core::mem::take(&mut self.name), descriptor, service_handle,
                u32::try_from(self.process_id).map_err(|_| STATUS_INVALID_HANDLE)?,
            ) {
                self.abort_bound(&mut handler.pm)?;
                return Err(error);
            }
        }
        match self.publication.publish(&mut handler.pm) {
            Ok(published) => self.retained.process_handle_published(published)
                .map_err(|_| STATUS_INVALID_HANDLE),
            Err(error) => {
                if let Some(result) = self.retained.terminal() {
                    handler.native_alpc_secured_ports.retire(result.handle);
                }
                self.abort_bound(&mut handler.pm)?;
                Err(error)
            }
        }
    }

    fn abort_bound(&mut self, pm: &mut nt_process::ProcessManager) -> Result<(), u32> {
        let expected = self.retained.terminal().and_then(|result|
            (result.status == 0).then_some(result.handle));
        let identity = self.publication.abort(pm)?;
        if identity.map(|identity| identity.service_handle) != expected {
            return Err(STATUS_INVALID_HANDLE);
        }
        self.retained.process_handle_aborted(self.process_handle())
            .map_err(|_| STATUS_INVALID_HANDLE)
    }

    /// The service close request must carry every checked-create authority
    /// field; a raw numeric handle has no cleanup authority.
    pub(crate) fn cleanup_request(&self) -> Option<nt_alpc_abi::AlpcCloseCreatedPortRequest> {
        let service_handle = self.retained.cleanup_handle()?;
        let token = self.token();
        Some(nt_alpc_abi::AlpcCloseCreatedPortRequest {
            abi_size: core::mem::size_of::<nt_alpc_abi::AlpcCloseCreatedPortRequest>() as u16,
            handle: service_handle,
            owner_process: self.process_id,
            owner_thread: self.retained.owner().thread_id,
            owner_generation: self.process_generation,
            invocation_hi: token.0,
            invocation_lo: token.1,
            ..Default::default()
        })
    }

    pub(crate) fn cleanup_complete(&mut self, identity: AlpcPortIdentity,
        status: i32) -> Result<(), u32> {
        if identity.owner_process as u64 != self.process_id
            || identity.owner_generation != self.process_generation
            || (identity.invocation_hi, identity.invocation_lo) != self.token()
        { return Err(STATUS_INVALID_HANDLE); }
        self.retained.cleanup_complete(identity.service_handle, status)
            .map_err(|_| STATUS_INVALID_HANDLE)
    }

    pub(crate) fn reply_status(&self) -> Option<i32> { self.retained.reply_status() }
    pub(crate) fn begin_reply(&mut self) -> Result<(), u32> {
        self.retained.begin_reply().map_err(|_| STATUS_INVALID_PARAMETER)
    }
    pub(crate) fn finish_after_reply(self, acknowledged: bool) -> Result<(), Self> {
        if acknowledged && self.retained.reply_status().is_some() { Ok(()) } else { Err(self) }
    }
}

impl crate::ExecNtHandler {
    /// Bind copied arguments to the hosted thread and process incarnation
    /// admitted for this native call. RootDirectory and SecurityDescriptor
    /// policy, token ownership, and Reply retention precede any live submission.
    pub(crate) unsafe fn prepare_native_alpc_create_port(
        &mut self,
        args: [u64; 3],
    ) -> Result<PreparedCreatePort, u32> {
        let pi = self.pi;
        let badge = self.current_badge;
        if self.hosted_thread_pi_for_badge(badge) != Some(pi) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let process_id = self.pm_pid_for_pi(pi).ok_or(STATUS_INVALID_PARAMETER)? as u64;
        let thread_id = self.hosted_thread_tid_for_badge(badge)
            .filter(|tid| *tid != 0 && *tid == self.current_tid)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let process_generation = self.hosted_process_generation(pi)
            .filter(|generation| *generation != 0)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let output_valid = self.probe_user_output(args[0], 8);
        let mut captured = self.capture_client(|memory| {
            nt_alpc_native_capture::capture(
                args,
                |address, out| nt_security::ClientMemory::read(memory, address, out),
                |_, _| output_valid,
            )
        })?;
        if let Some(creator) = captured.security_descriptor_bytes.as_deref() {
            let primary = self.pm.process_primary_token(process_id as nt_process::ProcessId)
                .ok_or(STATUS_INVALID_HANDLE)?;
            let client = self.pm.thread_impersonation(thread_id as nt_process::ThreadId)
                .map(|context| nt_security::SubjectClientIdentity {
                    token: context.token, level: context.level,
                });
            let mut subject = nt_security::CapturedSubjectContext::capture(
                &mut self.token_store, primary, client, process_id)?;
            let mut audit = nt_security::SecurityAssignmentAudit::default();
            let assigned = {
                subject.resolve(&self.token_store).and_then(|tokens|
                    nt_security::assign_object_security_with_audit(
                    &nt_security::ObjectSecurityAssignment {
                        primary: tokens.primary,
                        client: tokens.client.as_ref().map(|client|
                            nt_security::SecurityAssignmentClient {
                                token: client.token, level: client.level,
                            }),
                        creator: Some(creator), parent: None,
                        mapping: &nt_security::PORT_GENERIC_MAPPING,
                        is_container: false,
                        mode: nt_security::ProcessorMode::UserMode,
                        object_type: None,
                        inheritance: nt_security::SecurityAssignmentInheritance::Legacy,
                    }, &mut audit))
            };
            subject.release(&mut self.token_store)?;
            static CREATE_SECURITY_TRACE: AtomicU64 = AtomicU64::new(0);
            if CREATE_SECURITY_TRACE.fetch_add(1, Ordering::Relaxed) < 8 {
                crate::print_str(b"[native-alpc-security] create control=0x");
                crate::print_hex(u16::from_le_bytes([creator[2], creator[3]]) as u32);
                crate::print_str(b" status=0x");
                crate::print_hex(assigned.as_ref().err().copied().unwrap_or(0));
                crate::print_str(b" SeSecurityPrivilege=");
                crate::print_u64(match audit.security {
                    Some(nt_security::SecurityAssignmentPrivilegeOutcome::Granted) => 1,
                    Some(nt_security::SecurityAssignmentPrivilegeOutcome::Denied) => 0,
                    None => 2,
                });
                crate::print_str(b"\n");
            }
            captured.security_descriptor_bytes = Some(assigned?);
        }
        Ok(PreparedCreatePort {
            pi,
            badge,
            process_id,
            thread_id,
            process_generation,
            captured,
        })
    }

    /// The exact activation of one live thread of `process`. ALPC sender identities carry it so
    /// a recycled TID is never mistaken for the thread that sent a message.
    pub(crate) fn native_alpc_thread_generation(&self, process: u64, thread: u64)
        -> Result<u64, u32> {
        let lifetime = u32::try_from(thread).ok()
            .and_then(|tid| self.pm.thread_lifetime(tid))
            .ok_or(STATUS_INVALID_HANDLE)?;
        if u64::from(lifetime.process_id()) != process || lifetime.generation() == 0 {
            return Err(STATUS_INVALID_HANDLE);
        }
        Ok(lifetime.generation())
    }

    /// Complete all pre-effect ownership work. The returned object must be
    /// installed into a retained service-loop owner before any ring SQE.
    pub(crate) fn reserve_native_alpc_create_port(
        &mut self,
        prepared: PreparedCreatePort,
        reply_cap: u64,
    ) -> Result<PendingCreatePort, u32> {
        if !self.current_native_call_transport || reply_cap == 0
            || self.pi != prepared.pi || self.current_badge != prepared.badge
        { return Err(STATUS_INVALID_PARAMETER); }
        let caller = self.native_handle_caller(nt_syscall::ProcessorMode::UserMode)?;
        if u64::from(caller.effective_process()) != prepared.process_id {
            return Err(STATUS_INVALID_HANDLE);
        }
        let sequence = NEXT_ALPC_CREATE_INVOCATION.try_update(
            Ordering::Relaxed, Ordering::Relaxed, |next| next.checked_add(1))
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        let token = (prepared.process_generation, sequence);
        let thread_generation = self.native_alpc_thread_generation(
            prepared.process_id, prepared.thread_id)?;
        let owner = CreateOwner { process_id: prepared.process_id,
            thread_id: prepared.thread_id, process_generation: prepared.process_generation,
            thread_generation };
        let request = prepared.captured.checked_wire(owner, token)?;
        if request.len() > crate::REP_DATA_LEN {
            return Err(STATUS_NOT_SUPPORTED);
        }
        let mut publication = self.pm.reserve_native_alpc_port_handle(
            caller, prepared.process_generation, token)?;
        let retained = match RetainedCreate::new(owner, token, reply_cap,
            publication.value(), request) {
            Ok(retained) => retained,
            Err(_) => {
                assert!(publication.abort(&mut self.pm)?.is_none());
                return Err(STATUS_INVALID_PARAMETER);
            }
        };
        Ok(PendingCreatePort { pi: prepared.pi, output: prepared.captured.output,
            process_id: prepared.process_id, process_generation: prepared.process_generation,
            retained, publication, name: prepared.captured.name,
            security_descriptor: prepared.captured.security_descriptor_bytes })
    }
}
