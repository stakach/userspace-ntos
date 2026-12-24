//! `NtAccessCheck` and its by-type forms, and the check they share with the audit alarms.

use super::*;

pub(super) const STATUS_GENERIC_NOT_MAPPED: u32 = 0xC000_00E6;
pub(super) const STATUS_NO_IMPERSONATION_TOKEN: u32 = 0xC000_005C;
pub(super) const GENERIC_MASK: u32 = nt_security::GENERIC_ALL
    | nt_security::GENERIC_EXECUTE
    | nt_security::GENERIC_READ
    | nt_security::GENERIC_WRITE;

/// The captured object side of an access check.
pub(super) struct AccessObject {
    pub(super) descriptor: nt_security::SecurityDescriptor,
    principal_self: Option<nt_security::Sid>,
    object_types: Vec<nt_security::ObjectTypeEntry>,
    mapping: nt_security::GenericMapping,
}

impl ExecNtHandler {
    unsafe fn write_access_check_privilege_set(
        &mut self,
        privilege_set: u64,
        privilege_set_length: u64,
        captured_length: u32,
        privileges_used: &[&'static str],
    ) -> Result<(), u32> {
        const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
        const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
        const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
        const PRIVILEGE_SET_MIN_SIZE: usize = 20; // sizeof(PRIVILEGE_SET), including ANYSIZE_ARRAY[1].
        const PRIVILEGE_SET_HEADER_SIZE: usize = 8;
        const LUID_AND_ATTRIBUTES_SIZE: usize = 12;
        const SE_PRIVILEGE_USED_FOR_ACCESS: u32 = 0x8000_0000;

        let mut luids = [nt_security::Luid::default(); 4];
        let mut count = 0usize;
        for name in privileges_used {
            let Some(luid) = nt_security::luid_for_privilege_name(name) else {
                continue;
            };
            let Some(slot) = luids.get_mut(count) else {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            };
            *slot = luid;
            count += 1;
        }
        let required = PRIVILEGE_SET_HEADER_SIZE
            .checked_add(
                count
                    .checked_mul(LUID_AND_ATTRIBUTES_SIZE)
                    .ok_or(STATUS_INSUFFICIENT_RESOURCES)?,
            )
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?
            .max(PRIVILEGE_SET_MIN_SIZE);
        if captured_length < required as u32 {
            if !self.xas_write_u32(privilege_set_length, required as u32) {
                return Err(STATUS_ACCESS_VIOLATION);
            }
            return Err(STATUS_BUFFER_TOO_SMALL);
        }

        let mut output = [0u8; 64];
        output[0..4].copy_from_slice(&(count as u32).to_le_bytes());
        for (index, luid) in luids[..count].iter().enumerate() {
            let offset = PRIVILEGE_SET_HEADER_SIZE + index * LUID_AND_ATTRIBUTES_SIZE;
            output[offset..offset + 4].copy_from_slice(&luid.low.to_le_bytes());
            output[offset + 4..offset + 8].copy_from_slice(&luid.high.to_le_bytes());
            output[offset + 8..offset + 12]
                .copy_from_slice(&SE_PRIVILEGE_USED_FOR_ACCESS.to_le_bytes());
        }
        if !self.xas_try_write_buf(privilege_set, &output[..required]) {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        Ok(())
    }

    /// `NtAccessCheck(SecurityDescriptor, ClientToken, DesiredAccess, GenericMapping, PrivilegeSet,
    /// PrivilegeSetLength, GrantedAccess, AccessStatus)` — `ntoskrnl/se/accesschk.c:NtAccessCheck`.
    pub(super) unsafe fn nt_access_check(&mut self, ctx: &NativeCallContext, args: &[u64]) -> u32 {
        if args.len() < 8 {
            return STATUS_INVALID_PARAMETER;
        }
        self.nt_access_check_common(ctx, args, false, false)
    }

    pub(super) unsafe fn nt_access_check_by_type(
        &mut self,
        ctx: &NativeCallContext,
        args: &[u64],
        use_result_list: bool,
    ) -> u32 {
        if args.len() < 11 {
            return STATUS_INVALID_PARAMETER;
        }
        self.nt_access_check_common(ctx, args, true, use_result_list)
    }

    unsafe fn nt_access_check_common(
        &mut self,
        ctx: &NativeCallContext,
        args: &[u64],
        by_type: bool,
        use_result_list: bool,
    ) -> u32 {
        const TOKEN_QUERY: u32 = nt_security::TOKEN_QUERY;

        let (
            security_descriptor,
            principal_self,
            token_handle,
            desired_access,
            object_type_list,
            object_type_count,
            mapping_pointer,
            privilege_set,
            privilege_set_length,
            granted_access,
            access_status,
        ) = if by_type {
            (
                args[0],
                args[1],
                args[2],
                nt_ulong_arg(args[3]),
                args[4],
                nt_ulong_arg(args[5]),
                args[6],
                args[7],
                args[8],
                args[9],
                args[10],
            )
        } else {
            (
                args[0],
                0,
                args[1],
                nt_ulong_arg(args[2]),
                0,
                0,
                args[3],
                args[4],
                args[5],
                args[6],
                args[7],
            )
        };

        if mapping_pointer & 3 != 0
            || privilege_set_length & 3 != 0
            || granted_access & 3 != 0
            || access_status & 3 != 0
        {
            return STATUS_DATATYPE_MISALIGNMENT;
        }

        if mapping_pointer == 0 || privilege_set_length == 0 {
            return STATUS_ACCESS_VIOLATION;
        }
        let mapping_bytes: [u8; 16] = match self.capture_user(mapping_pointer) {
            Ok(bytes) => bytes,
            Err(status) => return status,
        };
        let captured_privilege_set_length = match self.capture_user_u32(privilege_set_length) {
            Ok(length) => length,
            Err(status) => return status,
        };
        if captured_privilege_set_length != 0 {
            if privilege_set & 3 != 0 {
                return STATUS_DATATYPE_MISALIGNMENT;
            }
            if !self.probe_user_output(privilege_set, captured_privilege_set_length as usize) {
                return STATUS_ACCESS_VIOLATION;
            }
        }
        if use_result_list && object_type_count == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        if object_type_count > nt_security::MAX_CAPTURED_OBJECT_TYPES {
            return STATUS_INVALID_PARAMETER;
        }
        let result_count = if use_result_list {
            object_type_count as usize
        } else {
            1
        };
        let result_bytes = match result_count.checked_mul(4) {
            Some(bytes) => bytes,
            None => return STATUS_INVALID_PARAMETER,
        };
        if !self.probe_user_output(granted_access, result_bytes)
            || !self.probe_user_output(access_status, result_bytes)
        {
            return STATUS_ACCESS_VIOLATION;
        }
        if desired_access & GENERIC_MASK != 0 {
            return STATUS_GENERIC_NOT_MAPPED;
        }

        let token_id = match self.token_id_for_handle(token_handle, TOKEN_QUERY) {
            Ok(token) => token,
            Err(status) => return status,
        };
        let token = match self.token_store.get(token_id) {
            Some(token) => token,
            None => return STATUS_INVALID_HANDLE,
        };
        if token.token_type != nt_security::TokenType::Impersonation {
            return STATUS_NO_IMPERSONATION_TOKEN;
        }
        if token.impersonation_level < nt_security::SecurityImpersonationLevel::Identification {
            return nt_security::STATUS_BAD_IMPERSONATION_LEVEL;
        }

        let object = match self.capture_access_object(
            security_descriptor, principal_self, object_type_list, object_type_count, mapping_bytes,
        ) {
            Ok(object) => object,
            Err(status) => return status,
        };
        let results = match self.check_object_access(
            &object, token_id, desired_access, ctx.previous_mode, use_result_list,
        ) {
            Ok(results) => results,
            Err(status) => return status,
        };
        let Some(first_result) = results.first() else {
            return STATUS_INVALID_PARAMETER;
        };
        if let Err(status) = self.write_access_check_privilege_set(
            privilege_set,
            privilege_set_length,
            captured_privilege_set_length,
            &first_result.privileges_used,
        ) {
            return status;
        }
        self.publish_access_results(&results, granted_access, access_status).err().unwrap_or(0)
    }

    /// Capture everything an access check needs to know about the object.
    pub(super) unsafe fn capture_access_object(
        &mut self,
        security_descriptor: u64,
        principal_self: u64,
        object_type_list: u64,
        object_type_count: u32,
        mapping: [u8; 16],
    ) -> Result<AccessObject, u32> {
        let object_types = self.capture_client(|memory| {
            nt_security::capture_object_type_list(memory, object_type_list, object_type_count)
        })?;
        let descriptor = self.capture_client(|memory| {
            nt_security::capture_security_descriptor_for_access(memory, security_descriptor)
        })?;
        if descriptor.owner.is_none() || descriptor.group.is_none() {
            return Err(nt_security::STATUS_INVALID_SECURITY_DESCR);
        }
        let principal_self = match principal_self {
            0 => None,
            sid => Some(self.capture_client(|memory| nt_security::capture_sid(memory, sid))?),
        };
        let right = |index: usize| {
            u32::from_le_bytes(mapping[index * 4..index * 4 + 4].try_into().unwrap())
        };
        Ok(AccessObject {
            descriptor,
            principal_self,
            object_types,
            mapping: nt_security::GenericMapping {
                generic_read: right(0),
                generic_write: right(1),
                generic_execute: right(2),
                generic_all: right(3),
            },
        })
    }

    /// One result, or with a result list one for each object type.
    pub(super) fn check_object_access(
        &self,
        object: &AccessObject,
        token: nt_security::TokenId,
        desired_access: u32,
        previous_mode: nt_syscall::ProcessorMode,
        use_result_list: bool,
    ) -> Result<Vec<nt_security::AccessCheckResult>, u32> {
        let mode = if previous_mode == nt_syscall::ProcessorMode::KernelMode {
            nt_security::ProcessorMode::KernelMode
        } else {
            nt_security::ProcessorMode::UserMode
        };
        nt_security::access_check_by_type(
            &object.descriptor,
            self.token_store.get(token).ok_or(STATUS_INVALID_HANDLE)?,
            object.principal_self.as_ref(),
            desired_access,
            &object.object_types,
            &object.mapping,
            mode,
            use_result_list,
        )
    }

    pub(super) unsafe fn publish_access_results(
        &mut self,
        results: &[nt_security::AccessCheckResult],
        granted_access: u64,
        access_status: u64,
    ) -> Result<(), u32> {
        for (index, result) in results.iter().enumerate() {
            let offset = (index * 4) as u64;
            if !self.xas_write_u32(granted_access + offset, result.granted_access)
                || !self.xas_write_u32(access_status + offset, result.status)
            {
                return Err(STATUS_ACCESS_VIOLATION);
            }
        }
        Ok(())
    }
}
