//! The audit alarm services: a protected subsystem checks its client's access to one of its own
//! objects and the use of an object or a privilege is audited when the security policy asks.
//!
//! A due audit goes to the kernel log. The LSA event log does not receive it.

use super::access_check::{GENERIC_MASK, STATUS_GENERIC_NOT_MAPPED, STATUS_NO_IMPERSONATION_TOKEN};
use super::*;
use nt_security::{AuditCategory, SecurityImpersonationLevel, TokenId, TokenType};

const AUDIT_ALLOW_NO_PRIVILEGE: u32 = 1;
/// `PRIVILEGE_SET.PrivilegeCount` and `Control`.
const PRIVILEGE_SET_HEADER: u64 = 8;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum AlarmCheck {
    Object,
    ByType,
    ResultList,
    /// The client's token is an argument, not the caller's impersonation token.
    ResultListByHandle,
}

struct AlarmNames {
    subsystem: Vec<u16>,
    object_type: Vec<u16>,
    object: Vec<u16>,
}

fn boolean(argument: u64) -> bool {
    argument as u8 != 0
}

impl ExecNtHandler {
    /// Nt AccessCheck ... AndAuditAlarm(*Subsystem, HandleId, [ClientToken,] *TypeName, *ObjectName,
    /// *Descriptor, [*PrincipalSelf,] DesiredAccess, [AuditType, Flags, *TypeList, TypeListLength,]
    /// *GenericMapping, ObjectCreation, *GrantedAccess, *AccessStatus, *GenerateOnClose).
    pub(super) unsafe fn nt_access_check_and_audit_alarm(
        &mut self,
        ctx: &NativeCallContext,
        args: &[u64],
        check: AlarmCheck,
    ) -> u32 {
        self.access_check_and_audit(ctx, args, check).err().unwrap_or(0)
    }

    unsafe fn access_check_and_audit(
        &mut self,
        ctx: &NativeCallContext,
        args: &[u64],
        check: AlarmCheck,
    ) -> Result<(), u32> {
        let subsystem = args[0];
        let (token_handle, args) = match check {
            AlarmCheck::ResultListByHandle => (Some(args[2]), &args[3..]),
            _ => (None, &args[2..]),
        };
        let [type_name, object_name, descriptor] = [args[0], args[1], args[2]];
        let (principal_self, desired_access, audit_type, flags, type_list, type_count, args) =
            match check {
                AlarmCheck::Object => (0, args[3], 0, 0, 0, 0, &args[4..]),
                _ => (args[3], args[4], args[5], args[6], args[7], args[8], &args[9..]),
            };
        let [mapping, _creation, granted_access, access_status, generate_on_close] =
            [args[0], args[1], args[2], args[3], args[4]];
        let desired_access = nt_ulong_arg(desired_access);
        let type_count = nt_ulong_arg(type_count);

        let category = match nt_ulong_arg(audit_type) {
            0 => AuditCategory::ObjectAccess,
            1 => AuditCategory::DirectoryServiceAccess,
            _ => return Err(STATUS_INVALID_PARAMETER),
        };
        let impersonated = match token_handle {
            None => Some(self.impersonated_client()?),
            Some(_) => None,
        };
        let use_result_list =
            matches!(check, AlarmCheck::ResultList | AlarmCheck::ResultListByHandle);
        if type_count > nt_security::MAX_CAPTURED_OBJECT_TYPES
            || use_result_list && type_count == 0
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if (granted_access | access_status | mapping) & 3 != 0 {
            return Err(STATUS_DATATYPE_MISALIGNMENT);
        }
        let result_bytes = if use_result_list { type_count as usize * 4 } else { 4 };
        if !self.probe_user_output(access_status, result_bytes)
            || !self.probe_user_output(granted_access, result_bytes)
            || !self.probe_user_output(generate_on_close, 1)
        {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        let mapping = self.capture_user(mapping)?;
        let client = match (impersonated, token_handle) {
            (Some(client), _) => client,
            (None, handle) => self.client_token(handle.unwrap_or(0))?,
        };
        let may_audit = self.holds_audit_privilege();
        if !may_audit && nt_ulong_arg(flags) & AUDIT_ALLOW_NO_PRIVILEGE == 0 {
            return Err(nt_security::STATUS_PRIVILEGE_NOT_HELD);
        }
        if desired_access & GENERIC_MASK != 0 {
            return Err(STATUS_GENERIC_NOT_MAPPED);
        }
        let object = self.capture_access_object(
            descriptor, principal_self, type_list, type_count, mapping,
        )?;
        let names = self.capture_alarm_names(subsystem, type_name, object_name)?;

        let results = self.check_object_access(
            &object, client, desired_access, ctx.previous_mode, use_result_list,
        )?;
        let mut close_is_audited = false;
        for result in results.iter().filter(|_| may_audit) {
            let access = if result.granted() { result.granted_access } else { desired_access };
            if self.object_audit_is_due(&object.descriptor, client, category, access, result.granted()) {
                close_is_audited |= result.granted();
                self.log_audit(b"object-access", &names, access, result.granted());
            }
        }
        self.publish_access_results(&results, granted_access, access_status)?;
        self.publish_boolean(generate_on_close, close_is_audited)
    }

    /// NtOpenObjectAuditAlarm(*Subsystem, *HandleId, *TypeName, *ObjectName, *Descriptor,
    /// ClientToken, DesiredAccess, GrantedAccess, *Privileges, ObjectCreation, AccessGranted,
    /// *GenerateOnClose).
    pub(super) unsafe fn nt_open_object_audit_alarm(&mut self, args: &[u64]) -> u32 {
        self.open_object_audit_alarm(args).err().unwrap_or(0)
    }

    unsafe fn open_object_audit_alarm(&mut self, args: &[u64]) -> Result<(), u32> {
        let client = self.client_token(args[5])?;
        self.require_audit_privilege()?;
        if args[4] == 0 {
            return Ok(());
        }
        let descriptor = self.capture_client(|memory| {
            nt_security::capture_security_descriptor_for_access(memory, args[4])
        })?;
        let privileges = match args[8] {
            0 => 0,
            set => self.capture_privilege_count(set)?,
        };
        if args[1] != 0 {
            self.capture_user_u64(args[1])?;
        }
        if !self.probe_user_output(args[11], 1) {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        let names = self.capture_alarm_names(args[0], args[2], args[3])?;
        let granted = boolean(args[10]);
        let access = nt_ulong_arg(if granted { args[7] } else { args[6] });
        let due = self.object_audit_is_due(
            &descriptor, client, AuditCategory::ObjectAccess, access, granted,
        );
        if due {
            self.log_audit(b"object-open", &names, access, granted);
        } else if privileges != 0 && self.audits(client, AuditCategory::PrivilegeUse, granted) {
            self.log_audit(b"object-privilege", &names, access, granted);
        }
        self.publish_boolean(args[11], due)
    }

    /// Nt{Close,Delete}ObjectAuditAlarm(*Subsystem, HandleId, GenerateOnClose).
    pub(super) unsafe fn nt_end_object_audit_alarm(&mut self, args: &[u64], event: &[u8]) -> u32 {
        if !boolean(args[2]) {
            return 0;
        }
        self.end_object_audit_alarm(args[0], event).err().unwrap_or(0)
    }

    unsafe fn end_object_audit_alarm(&mut self, subsystem: u64, event: &[u8]) -> Result<(), u32> {
        self.require_audit_privilege()?;
        let names = self.capture_alarm_names(subsystem, 0, 0)?;
        let client = self
            .pm
            .effective_token(self.current_tid as nt_process::ThreadId)
            .ok_or(STATUS_INVALID_HANDLE)?;
        if self.audits(client, AuditCategory::ObjectAccess, true) {
            self.log_audit(event, &names, 0, true);
        }
        Ok(())
    }

    /// NtPrivilegeObjectAuditAlarm(*Subsystem, HandleId, ClientToken, DesiredAccess, *Privileges,
    /// AccessGranted).
    pub(super) unsafe fn nt_privilege_object_audit_alarm(&mut self, args: &[u64]) -> u32 {
        let access = nt_ulong_arg(args[3]);
        self.privilege_audit_alarm(
            args[2], [args[0], 0], args[4], access, boolean(args[5]), b"object-privilege",
        )
        .err()
        .unwrap_or(0)
    }

    /// NtPrivilegedServiceAuditAlarm(*Subsystem, *ServiceName, ClientToken, *Privileges,
    /// AccessGranted).
    pub(super) unsafe fn nt_privileged_service_audit_alarm(&mut self, args: &[u64]) -> u32 {
        self.privilege_audit_alarm(
            args[2], [args[0], args[1]], args[3], 0, boolean(args[4]), b"privileged-service",
        )
        .err()
        .unwrap_or(0)
    }

    unsafe fn privilege_audit_alarm(
        &mut self,
        token_handle: u64,
        [subsystem, service]: [u64; 2],
        privileges: u64,
        access: u32,
        granted: bool,
        event: &[u8],
    ) -> Result<(), u32> {
        let client = self.client_token(token_handle)?;
        self.require_audit_privilege()?;
        let names = self.capture_alarm_names(subsystem, 0, service)?;
        self.capture_privilege_count(privileges)?;
        if self.audits(client, AuditCategory::PrivilegeUse, granted) {
            self.log_audit(event, &names, access, granted);
        }
        Ok(())
    }

    /// The token the calling thread impersonates.
    fn impersonated_client(&self) -> Result<TokenId, u32> {
        let context = self
            .pm
            .thread_impersonation(self.current_tid as nt_process::ThreadId)
            .ok_or(STATUS_NO_IMPERSONATION_TOKEN)?;
        if context.level < SecurityImpersonationLevel::Identification {
            return Err(nt_security::STATUS_BAD_IMPERSONATION_LEVEL);
        }
        Ok(context.token)
    }

    fn client_token(&self, handle: u64) -> Result<TokenId, u32> {
        let id = self.token_id_for_handle(handle, nt_security::TOKEN_QUERY)?;
        let token = self.token_store.get(id).ok_or(STATUS_INVALID_HANDLE)?;
        if token.token_type == TokenType::Impersonation
            && token.impersonation_level < SecurityImpersonationLevel::Identification
        {
            return Err(nt_security::STATUS_BAD_IMPERSONATION_LEVEL);
        }
        Ok(id)
    }

    /// Whether the calling process itself, not its client, may generate audits.
    fn holds_audit_privilege(&self) -> bool {
        self.pm_pid_for_pi(self.pi)
            .and_then(|pid| self.pm.process_primary_token(pid))
            .and_then(|token| self.token_store.get(token))
            .is_some_and(|token| token.has_privilege(nt_security::SE_AUDIT))
    }

    fn require_audit_privilege(&self) -> Result<(), u32> {
        self.holds_audit_privilege().then_some(()).ok_or(nt_security::STATUS_PRIVILEGE_NOT_HELD)
    }

    fn audits(&self, client: TokenId, category: AuditCategory, success: bool) -> bool {
        self.token_store.get(client).is_some_and(|token| {
            crate::native_srm_command_work::audit_policy().audits(token, category, success)
        })
    }

    fn object_audit_is_due(
        &self,
        descriptor: &nt_security::SecurityDescriptor,
        client: TokenId,
        category: AuditCategory,
        access: u32,
        success: bool,
    ) -> bool {
        self.audits(client, category, success)
            && self.token_store.get(client).is_some_and(|token| {
                nt_security::sacl_audits_access(descriptor, token, access, success)
            })
    }

    /// Capture the names of an alarm. A null pointer is a name the call does not have.
    unsafe fn capture_alarm_names(
        &mut self,
        subsystem: u64,
        object_type: u64,
        object: u64,
    ) -> Result<AlarmNames, u32> {
        Ok(AlarmNames {
            subsystem: self.capture_alarm_name(subsystem)?,
            object_type: self.capture_alarm_name(object_type)?,
            object: self.capture_alarm_name(object)?,
        })
    }

    unsafe fn capture_alarm_name(&mut self, name: u64) -> Result<Vec<u16>, u32> {
        match name {
            0 => Ok(Vec::new()),
            name => self.capture_process_unicode_string16(self.pi, name, |_| Ok(())),
        }
    }

    /// Capture a whole PRIVILEGE_SET and return how many privileges it names.
    unsafe fn capture_privilege_count(&mut self, set: u64) -> Result<u32, u32> {
        if set & 3 != 0 {
            return Err(STATUS_DATATYPE_MISALIGNMENT);
        }
        let count = self.capture_user_u32(set)?;
        let entries = set.checked_add(PRIVILEGE_SET_HEADER).ok_or(STATUS_ACCESS_VIOLATION)?;
        self.capture_client(|memory| {
            nt_security::capture_luid_and_attributes_array(memory, entries, count)
        })?;
        Ok(count)
    }

    unsafe fn publish_boolean(&mut self, address: u64, value: bool) -> Result<(), u32> {
        self.process_memory_write_status(self.pi, address, &[u8::from(value)])
    }

    fn log_audit(&self, event: &[u8], names: &AlarmNames, access: u32, success: bool) {
        print_str(b"[security-audit] ");
        print_str(event);
        print_str(if success { b" success pi=" } else { b" failure pi=" });
        print_u64(self.pi as u64);
        print_str(b" tid=");
        print_u64(self.current_tid);
        print_str(b" access=");
        print_hex(access);
        for (label, name) in [
            (&b" subsystem=\""[..], &names.subsystem),
            (b"\" type=\"", &names.object_type),
            (b"\" object=\"", &names.object),
        ] {
            print_str(label);
            for unit in name {
                let byte = u8::try_from(*unit).ok().filter(|byte| (b' '..=b'~').contains(byte));
                print_str(&[byte.unwrap_or(b'?')]);
            }
        }
        print_str(b"\"\n");
    }
}
