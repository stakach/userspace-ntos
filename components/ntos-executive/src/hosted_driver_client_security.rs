//! Client impersonation by a driver in its own domain: `SeCreateClientSecurity`,
//! `SeImpersonateClientEx`, `SeTokenType`, the release of a client token,
//! `SeSinglePrivilegeCheck` of the calling thread,
//! `SePrivilegeCheck` of a captured subject, `SeFilterToken`, and what a token holds.
//!
//! Root creates and keeps the token. The driver's `SECURITY_CLIENT_CONTEXT` holds a provider-local
//! projection of it, which is one counted reference and names nothing outside this domain.

use super::driver_hosted_token_projection::SubjectTokenRole;
use super::*;
use nt_kernel_abi::security_create_x64::SecuritySubjectContext;
use nt_security::token_filter_block::{CapturedTokenFilter, Counts, Writer, HEADER_LEN};
use nt_security::{
    client_qos_word, ClientSecurityContext, EffectiveClientTokenSource, SecurityContextTrackingMode,
    SecurityImpersonationLevel, SecurityQualityOfService, TokenType,
};

pub(super) const LABEL: u64 = 0x7E0;
const CREATE: u64 = 1;
const IMPERSONATE: u64 = 2;
const TOKEN_TYPE: u64 = 3;
const PRIVILEGE: u64 = 4;
/// Of the calling thread, or of the CREATE whose subject context is named.
pub(super) const SUBJECT_CLIENT: u64 = 5;
pub(super) const SUBJECT_PRIMARY: u64 = 6;
const FILTER: u64 = 7;
const TOKEN_PRIVILEGE: u64 = 8;
/// Of the CREATE whose subject context is named.
const SUBJECT_PRIVILEGE: u64 = 9;
pub(super) const TOKEN_INFORMATION: u64 = 10;

const EFFECTIVE_ONLY: u64 = 0x100;
const STATUS_INVALID_HANDLE_LOCAL: i32 = nt_process::STATUS_INVALID_HANDLE as i32;

// ---- Driver side ----

pub(super) fn ask(op: u64, value: u64, options: u64) -> (i32, u64, u64) {
    let (words, status, result, detail, reserved) =
        unsafe { call_on4_raw((LABEL << 12) | 4, op, value, options, 0) };
    if words != 4 || reserved != 0 {
        unsafe { crate::provider_bugcheck::report(0xc4, [LABEL, op, words, status]) };
    }
    (status as u32 as i32, result, detail)
}

/// `NTSTATUS SeCreateClientSecurity(PETHREAD, PSECURITY_QUALITY_OF_SERVICE, BOOLEAN RemoteSession,
/// PSECURITY_CLIENT_CONTEXT)`.
pub(super) extern "win64" fn se_create_client_security(
    client_thread: u64,
    client_qos: u64,
    remote_session: u8,
    client_context: u64,
) -> i32 {
    if client_qos == 0 || client_context == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let native = unsafe { read_unaligned(client_qos as *const [u8; 12]) };
    let qos = match SecurityQualityOfService::from_native_bytes(&native) {
        Ok(qos) => qos,
        Err(status) => return status as i32,
    };
    let dynamic = qos.tracking_mode == SecurityContextTrackingMode::Dynamic;
    if remote_session != 0 && dynamic {
        // This needs the token's TOKEN_CONTROL, which no driver has asked for yet.
        return STATUS_NOT_SUPPORTED;
    }
    let (status, token, direct_effective_only) =
        ask(CREATE, client_thread, u64::from(client_qos_word::encode(Some(qos))));
    if status != STATUS_SUCCESS {
        return status;
    }
    use nt_kernel_abi::security_client_x64::{
        encode_client_context, ClientContextFields, SECURITY_CLIENT_CONTEXT_SIZE,
    };
    let mut context = [0u8; SECURITY_CLIENT_CONTEXT_SIZE];
    let encoded = encode_client_context(
        ClientContextFields {
            impersonation_level: qos.impersonation_level as u32,
            dynamic_tracking: dynamic,
            effective_only: qos.effective_only,
            client_token: nt_kernel_abi::GuestAddr(token),
            direct_access_effective_only: direct_effective_only != 0,
            server_is_remote: remote_session != 0,
            token_control: None,
        },
        &mut context,
    );
    if encoded.is_err() {
        unsafe { crate::provider_bugcheck::report(0xc4, [LABEL, CREATE, token, 0]) };
    }
    unsafe { write_unaligned(client_context as *mut [u8; SECURITY_CLIENT_CONTEXT_SIZE], context) };
    STATUS_SUCCESS
}

/// `NTSTATUS SeImpersonateClientEx(PSECURITY_CLIENT_CONTEXT, PETHREAD ServerThread)`.
pub(super) extern "win64" fn se_impersonate_client_ex(
    client_context: u64,
    server_thread: u64,
) -> i32 {
    if client_context == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let context = unsafe {
        read_unaligned(
            client_context as *const nt_kernel_abi::security_client_x64::SecurityClientContext,
        )
    };
    let thread = if server_thread == 0 { s_current_thread() } else { server_thread };
    if thread != s_current_thread() {
        // Root installs a client only on the thread that is making this call.
        return STATUS_NOT_SUPPORTED;
    }
    let effective_only = if context.directly_access_client_token != 0 {
        context.direct_access_effective_only
    } else {
        context.security_qos.effective_only
    } != 0;
    let options = u64::from(context.security_qos.impersonation_level)
        | if effective_only { EFFECTIVE_ONLY } else { 0 };
    ask(IMPERSONATE, context.client_token.0, options).0
}

/// `TOKEN_TYPE SeTokenType(PACCESS_TOKEN)`.
pub(super) extern "win64" fn se_token_type(token: u64) -> u32 {
    let (status, token_type, _) = ask(TOKEN_TYPE, token, 0);
    if status != STATUS_SUCCESS {
        unsafe {
            crate::provider_bugcheck::report(0xc4, [LABEL, TOKEN_TYPE, token, status as u32 as u64])
        };
    }
    token_type as u32
}

/// `BOOLEAN SeSinglePrivilegeCheck(LUID, KPROCESSOR_MODE)`. The kernel itself needs no privilege.
pub(super) extern "win64" fn se_single_privilege_check(privilege: u64, mode: u8) -> u8 {
    if mode == 0 {
        return 1;
    }
    let (status, held, _) = ask(PRIVILEGE, privilege, 0);
    u8::from(status == STATUS_SUCCESS && held == 1)
}

/// `BOOLEAN SePrivilegeCheck(PPRIVILEGE_SET, PSECURITY_SUBJECT_CONTEXT, KPROCESSOR_MODE)`. The
/// client counts if the subject has one, and it lends nothing below `SecurityImpersonation`.
pub(super) unsafe extern "win64" fn se_privilege_check(
    set: *mut u8, subject: *const SecuritySubjectContext, mode: u8,
) -> u8 {
    let address = subject as u64;
    let subject = subject.read_unaligned();
    let client = subject.client_token.0;
    if client != 0
        && subject.impersonation_level < SecurityImpersonationLevel::Impersonation as u32
    {
        return 0;
    }
    if mode == 0 {
        return 1;
    }
    let token = if client != 0 { client } else { subject.primary_token.0 };
    u8::from(nt_security::privilege_set::check(set, |luid| {
        let luid = u64::from(luid.low) | u64::from(luid.high as u32) << 32;
        let (status, held, _) = if token == 0 {
            ask(SUBJECT_PRIVILEGE, address, luid)
        } else {
            ask(TOKEN_PRIVILEGE, token, luid)
        };
        status == STATUS_SUCCESS && held == 1
    }))
}

/// `NTSTATUS SeFilterToken(PACCESS_TOKEN, ULONG Flags, PTOKEN_GROUPS SidsToDisable,
/// PTOKEN_PRIVILEGES PrivilegesToDelete, PTOKEN_GROUPS RestrictedSids, PACCESS_TOKEN *)`. The
/// caller releases the new token with `ObDereferenceObject`.
pub(super) unsafe extern "win64" fn se_filter_token(
    token: u64, flags: u32, disabled: u64, privileges: u64, restricted: u64, filtered: *mut u64,
) -> i32 {
    // TOKEN_GROUPS and TOKEN_PRIVILEGES begin with their count.
    let count = |list: u64| if list == 0 { 0 } else { read_unaligned(list as *const u32) };
    let counts = Counts {
        disabled: count(disabled),
        privileges: count(privileges),
        restricted: count(restricted),
    };
    let length = match counts.block_len() {
        Ok(length) => length,
        Err(status) => return status as i32,
    };
    let block = pool_alloc(length as u64);
    if block == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let bytes = core::slice::from_raw_parts_mut(block as *mut u8, length);
    let mut writer = Writer::new(bytes, flags, counts);
    write_groups(&mut writer, disabled, counts.disabled);
    for index in 0..u64::from(counts.privileges) {
        writer.privilege(&read_unaligned((privileges + 4 + index * 12) as *const [u8; 12]));
    }
    write_groups(&mut writer, restricted, counts.restricted);
    let (status, result, _) = ask(FILTER, token, block);
    s_ex_free_pool(block);
    if status == STATUS_SUCCESS {
        filtered.write_unaligned(result);
    }
    status
}

/// `NTSTATUS SeQueryInformationToken(PACCESS_TOKEN, TOKEN_INFORMATION_CLASS, PVOID *)`.
pub(super) unsafe extern "win64" fn se_query_information_token(
    token: u64, class: u32, information: *mut u64,
) -> i32 {
    hosted_driver_token_query::query(token, class, information)
}

/// The `SID_AND_ATTRIBUTES` of a `TOKEN_GROUPS`. A SID that is none is sent as an empty one, which
/// root refuses.
unsafe fn write_groups(writer: &mut Writer, groups: u64, count: u32) {
    for index in 0..u64::from(count) {
        let entry = groups + 8 + index * 16;
        let sid = read_unaligned(entry as *const u64);
        let length = sid_len_from_ptr(sid).unwrap_or(0);
        let bytes = if length == 0 {
            &[][..]
        } else {
            core::slice::from_raw_parts(sid as *const u8, length)
        };
        writer.sid(bytes, read_unaligned((entry + 8) as *const u32));
    }
}

/// `ObDereferenceObject` of a token. The marker only picks the service: root releases a reference
/// it recorded for this address and refuses anything else.
pub(super) unsafe fn dereference_if_token(object: u64) -> bool {
    let token = component_pool_allocation_capacity(object)
        .is_some_and(|capacity| capacity >= driver_hosted_token_projection::TOKEN_PROJECTION_BYTES)
        && read_unaligned(object as *const u64)
            == driver_hosted_token_projection::TOKEN_PROJECTION_MAGIC;
    if token {
        s_ps_dereference_primary_token(object);
    }
    token
}

// ---- Root side ----

pub(super) fn service(
    channel: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    caller_badge: u64,
    op: u64,
    value: u64,
    options: u64,
) -> (i32, u64, u64) {
    let answer = (|| {
        let (index, provider) = instance_for_pump_channel(channel, reply_cap)
            .ok_or(STATUS_INVALID_HANDLE_LOCAL)?;
        hosted_driver_pump_caller_tcb(channel, reply_cap, caller_badge)
            .ok_or(STATUS_INVALID_HANDLE_LOCAL)?;
        let caller = unsafe { crate::provider_registry_caller::resolve(channel) }
            .map_err(|status| status as i32)?;
        match op {
            CREATE => create(provider, caller, value, options),
            IMPERSONATE => impersonate(provider, caller, value, options).map(|()| (0, 0)),
            TOKEN_TYPE if options == 0 => token_type(provider, value).map(|kind| (kind, 0)),
            TOKEN_PRIVILEGE => {
                token_holds_privilege(provider, value, options).map(|held| (held, 0))
            }
            SUBJECT_PRIVILEGE => {
                subject_holds_privilege(provider, value, options).map(|held| (u64::from(held), 0))
            }
            FILTER => filter(index, provider, caller, value, options).map(|token| (token, 0)),
            TOKEN_INFORMATION => token_information(index, provider, value, options),
            SUBJECT_CLIENT if value == 0 && options == 0 => subject_client(provider, caller),
            SUBJECT_PRIMARY if value == 0 && options == 0 => subject_primary(provider, caller),
            SUBJECT_CLIENT if options == 0 => {
                hosted_create_subject_tokens::project(provider, value, SubjectTokenRole::Client)
            }
            SUBJECT_PRIMARY if options == 0 => {
                hosted_create_subject_tokens::project(provider, value, SubjectTokenRole::Primary)
            }
            PRIVILEGE if options == 0 => holds_privilege(caller, value).map(|held| (held, 0)),
            _ => Err(STATUS_INVALID_PARAMETER),
        }
    })();
    match answer {
        Ok((result, detail)) => (STATUS_SUCCESS, result, detail),
        Err(status) => {
            trace_refusal(op, status);
            (status, 0, 0)
        }
    }
}

/// Capture the effective token of the thread that sent the request being served.
fn create(
    provider: DriverInstance,
    caller: nt_process::native_handle::NativeHandleCaller,
    client_thread: u64,
    options: u64,
) -> Result<(u64, u64), i32> {
    let qos = u32::try_from(options)
        .ok()
        .and_then(|word| client_qos_word::decode(word).ok().flatten())
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let mut context: Option<ClientSecurityContext> = None;
    let projected = hosted_primary_token::project(provider, |pm, tokens| {
        pm.validate_native_handle_caller(caller)?;
        let thread = caller.original_thread();
        if pm.thread_kernel_object(thread.thread_id()) != Some(client_thread) {
            return Err(nt_process::STATUS_INVALID_HANDLE);
        }
        let source = match pm.thread_impersonation(thread.thread_id()) {
            Some(client) => EffectiveClientTokenSource::Impersonating {
                token: client.token,
                level: client.level,
                effective_only: client.effective_only,
            },
            None => EffectiveClientTokenSource::Primary {
                token: pm
                    .process_primary_token(thread.process_id())
                    .ok_or(nt_process::STATUS_INVALID_HANDLE)?,
            },
        };
        let created = context.insert(ClientSecurityContext::create(tokens, source, qos, false)?);
        token_of_process(pm, thread.process_id(), created.token_id())
    });
    let effective_only =
        context.as_ref().is_some_and(ClientSecurityContext::direct_access_effective_only);
    if let Some(mut context) = context {
        // The projection holds its own reference.
        unsafe { crate::with_provider_security_managers(|_, tokens| context.release(tokens)) }
            .map_err(|status| status as i32)?;
    }
    projected.map(|address| (address, u64::from(effective_only)))
}

/// A new token with less than `token`, as `block` in the driver's pool says.
fn filter(
    index: usize,
    provider: DriverInstance,
    caller: nt_process::native_handle::NativeHandleCaller,
    token: u64,
    block: u64,
) -> Result<u64, i32> {
    let copied = |bytes: usize| {
        component_to_exec_va_for_instance(index, provider, block, bytes as u64)
            .ok_or(STATUS_INVALID_PARAMETER)
    };
    let header = unsafe { read_unaligned(copied(HEADER_LEN)? as *const [u8; HEADER_LEN]) };
    let length = Counts::of_header(&header).block_len().map_err(|status| status as i32)?;
    let source = copied(length)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    // Copied first, because the driver can still write to its block.
    bytes.extend_from_slice(unsafe { core::slice::from_raw_parts(source as *const u8, length) });
    let captured = CapturedTokenFilter::parse(&bytes).map_err(|status| status as i32)?;
    let mut filtered = None;
    let projected = hosted_primary_token::project(provider, |pm, tokens| {
        pm.validate_native_handle_caller(caller)?;
        let source = unsafe { driver_hosted_token_projection::token_id(provider, token, tokens) }
            .map_err(|status| status as u32)?;
        let filtered = *filtered.insert(tokens.filter(source, captured.request())?);
        token_of_process(pm, caller.original_thread().process_id(), filtered)
    });
    if let Some(filtered) = filtered {
        // The projection holds its own reference.
        unsafe { crate::with_provider_security_managers(|_, tokens| tokens.release(filtered)) }
            .map_err(|status| status as i32)?;
    }
    projected
}

/// Write what `token` holds into `block` in the driver's pool, which names the class and its own
/// length first. The answer is the length that is needed and whether it was written.
fn token_information(
    index: usize,
    provider: DriverInstance,
    token: u64,
    block: u64,
) -> Result<(u64, u64), i32> {
    let view = |bytes: usize| {
        component_to_exec_va_for_instance(index, provider, block, bytes as u64)
            .ok_or(STATUS_INVALID_PARAMETER)
    };
    let [class, length] = unsafe { read_unaligned(view(8)? as *const [u32; 2]) };
    let place = view(length as usize)?;
    unsafe {
        crate::with_provider_security_managers(|_, tokens| {
            let id = driver_hosted_token_projection::token_id(provider, token, tokens)
                .map_err(|status| status as u32)?;
            let output = core::slice::from_raw_parts_mut(place as *mut u8, length as usize);
            tokens.encode_information(id, class, block, output)
        })
    }
    .map(|encoded| (encoded.required_length as u64, u64::from(encoded.written)))
    .map_err(|status| status as i32)
}

fn token_of_process(
    pm: &nt_process::ProcessManager,
    process: nt_process::ProcessId,
    token: nt_security::TokenId,
) -> Result<hosted_primary_token::ReferencedToken, u32> {
    let process_body =
        pm.process_kernel_object(process).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let process_sequence = pm.process_sequence_for_kernel_process_object(process_body)?;
    Ok(hosted_primary_token::ReferencedToken { token, process_body, process_sequence })
}

/// The client the calling thread impersonates and its level, or no token.
fn subject_client(
    provider: DriverInstance,
    caller: nt_process::native_handle::NativeHandleCaller,
) -> Result<(u64, u64), i32> {
    let thread = caller.original_thread();
    let client = unsafe {
        crate::with_provider_security_managers(|pm, _| {
            pm.validate_native_handle_caller(caller)?;
            Ok(pm.thread_impersonation(thread.thread_id()).map(|client| (client.token, client.level)))
        })
    }
    .map_err(|status| status as i32)?;
    let Some((token, level)) = client else { return Ok((0, 0)) };
    hosted_primary_token::project(provider, |pm, _| {
        token_of_process(pm, thread.process_id(), token)
    })
    .map(|address| (address, level as u64))
}

/// The primary token of the calling thread's process, and the process id audits name.
fn subject_primary(
    provider: DriverInstance,
    caller: nt_process::native_handle::NativeHandleCaller,
) -> Result<(u64, u64), i32> {
    let process = caller.original_thread().process_id();
    hosted_primary_token::project(provider, |pm, _| {
        pm.validate_native_handle_caller(caller)?;
        let token = pm.process_primary_token(process).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        token_of_process(pm, process, token)
    })
    .map(|address| (address, u64::from(process)))
}

/// `PsImpersonateClient` on the thread that sent the request being served.
fn impersonate(
    provider: DriverInstance,
    caller: nt_process::native_handle::NativeHandleCaller,
    client_token: u64,
    options: u64,
) -> Result<(), i32> {
    if options & !(EFFECTIVE_ONLY | 3) != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let level = SecurityImpersonationLevel::try_from(options as u32 & 3)
        .map_err(|status| status as i32)?;
    let token = unsafe {
        crate::with_provider_security_managers(|pm, tokens| {
            pm.validate_native_handle_caller(caller)?;
            let token = driver_hosted_token_projection::token_id(provider, client_token, tokens)
                .map_err(|status| status as u32)?;
            tokens.retain(token)?;
            Ok(token)
        })
    }
    .map_err(|status| status as i32)?;
    let handler = match crate::service_sec_image::registry_live_handler_pointer() {
        Ok(handler) => handler,
        Err(status) => {
            let _ = unsafe {
                crate::with_provider_security_managers(|_, tokens| tokens.release(token))
            };
            return Err(status as i32);
        }
    };
    let status = unsafe {
        (*handler).install_client_impersonation(
            caller.original_thread().thread_id(),
            token,
            options & EFFECTIVE_ONLY != 0,
            level,
        )
    };
    if status == 0 { Ok(()) } else { Err(status as i32) }
}

/// Whether the calling thread's effective token has this privilege enabled. A client that may only
/// be identified lends no privilege.
fn holds_privilege(
    caller: nt_process::native_handle::NativeHandleCaller,
    privilege: u64,
) -> Result<u64, i32> {
    let luid = nt_security::Luid { low: privilege as u32, high: (privilege >> 32) as i32 };
    unsafe {
        crate::with_provider_security_managers(|pm, tokens| {
            pm.validate_native_handle_caller(caller)?;
            let thread = caller.original_thread().thread_id();
            let level = pm.thread_impersonation(thread).map(|client| client.level);
            let token = pm.effective_token(thread).and_then(|token| tokens.get(token));
            let token = token.ok_or(nt_process::STATUS_INVALID_HANDLE)?;
            Ok(u64::from(nt_security::holds_single_privilege(token, level, luid)))
        })
    }
    .map_err(|status| status as i32)
}

/// Whether a token of this driver has the privilege enabled.
fn token_holds_privilege(
    provider: DriverInstance,
    token: u64,
    privilege: u64,
) -> Result<u64, i32> {
    let luid = nt_security::Luid { low: privilege as u32, high: (privilege >> 32) as i32 };
    unsafe {
        crate::with_provider_security_managers(|_, tokens| {
            driver_hosted_token_projection::token(provider, token, tokens)
                .map(|token| u64::from(nt_security::holds_single_privilege(token, None, luid)))
                .map_err(|status| status as u32)
        })
    }
    .map_err(|status| status as i32)
}

/// Whether the subject that a CREATE brought to this driver has the privilege enabled. `None` when
/// the context is not of a CREATE: the driver captured it, and its tokens are projections.
fn subject_holds_privilege(
    provider: DriverInstance,
    subject_context: u64,
    privilege: u64,
) -> Result<bool, i32> {
    let luid = nt_security::Luid { low: privilege as u32, high: (privilege >> 32) as i32 };
    unsafe {
        let identity =
            hosted_source_create_security::lookup_subject_context(provider, subject_context)
                .ok_or(STATUS_INVALID_HANDLE_LOCAL)?;
        crate::with_provider_security_managers(|_, tokens| {
            let subject = hosted_source_create_security::resolve(provider, identity, tokens)?;
            let (token, level) = subject.effective_token();
            Ok(nt_security::holds_single_privilege(token, level, luid))
        })
    }
    .map_err(|status: u32| status as i32)
}

fn token_type(provider: DriverInstance, token: u64) -> Result<u64, i32> {
    unsafe {
        crate::with_provider_security_managers(|_, tokens| {
            driver_hosted_token_projection::token(provider, token, tokens)
                .map(|token| match token.token_type {
                    TokenType::Primary => 1,
                    TokenType::Impersonation => 2,
                })
                .map_err(|status| status as u32)
        })
    }
    .map_err(|status| status as i32)
}

fn trace_refusal(op: u64, status: i32) {
    static REFUSALS: AtomicU64 = AtomicU64::new(0);
    if REFUSALS.fetch_add(1, Ordering::Relaxed) >= 32 {
        return;
    }
    print_str(b"[driver-client-security-refused] op=");
    print_u64(op);
    print_str(b" status=0x");
    print_hex(status as u32);
    print_str(b"\n");
}
