//! Token object descriptors for the tokens the executive inserts (#753). Token is a
//! `SecurityRequired` type: each `ObInsertObject` of a token assigns its descriptor, before any
//! handle or process publishes the token. Tokens never inserted (the boot SYSTEM token, client
//! copies, `SeFastFilterToken` results) keep none.

use super::*;
use crate::access_denial_trace::DeniedObject;
use nt_user_host::token_object_security::{
    assign_inserted_token_security_with_parent, assign_sub_process_token_security,
    authorize_token_object_open_with_check_mode, prepare_token_creation_handle_grant,
};

impl ExecNtHandler {
    pub(super) fn grant_created_token_handle(
        &mut self,
        desired_access: u32,
        previous_mode: nt_syscall::ProcessorMode,
        force_access_check: bool,
    ) -> Result<u32, u32> {
        let caller = self.native_handle_caller(previous_mode)?;
        prepare_token_creation_handle_grant(
            &self.pm, &mut self.token_store, caller, desired_access, force_access_check,
        )
    }

    /// A token service's `ObInsertObject` as the calling thread at `previous_mode`. The service
    /// owns `token`; on failure it is released, so the service returns the status directly.
    pub(super) fn insert_service_token_security(
        &mut self,
        token: nt_security::TokenId,
        previous_mode: nt_syscall::ProcessorMode,
        as_self: bool,
        creator: Option<&[u8]>,
    ) -> Result<(), u32> {
        self.insert_service_token_security_with_parent(
            token, previous_mode, as_self, creator, None, false,
        )
    }

    /// Named `NtCreateToken` additionally inherits from its exact parent Directory descriptor.
    pub(super) fn insert_service_token_security_with_parent(
        &mut self,
        token: nt_security::TokenId,
        previous_mode: nt_syscall::ProcessorMode,
        as_self: bool,
        creator: Option<&[u8]>,
        parent: Option<&[u8]>,
        force_access_check: bool,
    ) -> Result<(), u32> {
        let result = self.native_handle_caller(previous_mode).and_then(|caller| {
            assign_inserted_token_security_with_parent(
                &self.pm,
                &mut self.token_store,
                caller,
                as_self,
                token,
                creator,
                parent,
                force_access_check,
            )
        });
        if result.is_err() {
            let _ = self.token_store.release(token);
        }
        result
    }

    /// `SeSubProcessToken`'s `ObInsertObject` of a new primary token as the calling thread. The
    /// caller keeps ownership of `token`, including on failure.
    pub(super) fn insert_sub_process_token_security(
        &mut self,
        token: nt_security::TokenId,
    ) -> Result<(), u32> {
        let (creator, _) = self.calling_thread()?;
        assign_sub_process_token_security(&self.pm, &mut self.token_store, creator, token)
    }

    /// `ObOpenObjectByPointer`'s `ObCheckObjectAccess` of `token` as the calling thread at
    /// `previous_mode`; `as_self` is `OpenAsSelf`. Returns the access the handle carries; a
    /// refusal is traced before its status returns.
    pub(super) fn authorize_token_open(
        &mut self,
        token: nt_security::TokenId,
        desired_access: u32,
        previous_mode: nt_syscall::ProcessorMode,
        as_self: bool,
    ) -> Result<u32, u32> {
        self.authorize_token_open_with_check_mode(
            token, desired_access, previous_mode, as_self, false,
        )
    }

    pub(super) fn authorize_token_open_with_check_mode(
        &mut self,
        token: nt_security::TokenId,
        desired_access: u32,
        previous_mode: nt_syscall::ProcessorMode,
        as_self: bool,
        force_access_check: bool,
    ) -> Result<u32, u32> {
        let caller = self.native_handle_caller(previous_mode)?;
        let result = authorize_token_object_open_with_check_mode(
            &self.pm,
            &mut self.token_store,
            caller,
            as_self,
            token,
            desired_access,
            force_access_check,
        )?;
        if result.granted() {
            return Ok(result.granted_access);
        }
        let mut name = [0u8; 16];
        let length = token_trace_name(token, &mut name);
        self.trace_access_denied(
            DeniedObject::Token,
            name[..length].iter().map(|&byte| u16::from(byte)),
            desired_access,
            result.granted_access,
            result.status,
        );
        Err(result.status)
    }

    /// The `ObjectAttributes->SecurityDescriptor` of a token service, captured as the explicit
    /// creator descriptor its `ObInsertObject` assigns.
    pub(super) fn capture_token_creator_security(
        &mut self,
        object_attributes: &[u8; 48],
    ) -> Result<Option<Vec<u8>>, u32> {
        match u64::from_le_bytes(object_attributes[32..40].try_into().unwrap()) {
            0 => Ok(None),
            address => self
                .capture_named_creator_security_descriptor(address)
                .map(Some),
        }
    }
}

/// `id=N` for a denied token: tokens have no name of their own.
fn token_trace_name(token: nt_security::TokenId, out: &mut [u8; 16]) -> usize {
    out[..3].copy_from_slice(b"id=");
    let mut digits = [0u8; 10];
    let mut value = token.raw();
    let mut count = 0;
    loop {
        digits[count] = b'0' + (value % 10) as u8;
        count += 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    for (slot, digit) in out[3..3 + count]
        .iter_mut()
        .zip(digits[..count].iter().rev())
    {
        *slot = *digit;
    }
    3 + count
}
