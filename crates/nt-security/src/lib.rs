//! # `nt-security` — Security Reference Monitor (tokens + access check)
//!
//! The NT Security Reference Monitor (spec: NT Security Reference Monitor + Tokens + Object
//! Access): [`Sid`]s (+ well-known SIDs), [`AccessToken`]s (users/groups/privileges, with default
//! [`AccessToken::system`]/[`AccessToken::admin`]/[`AccessToken::user`] tokens), [`SecurityDescriptor`]s
//! with [`Acl`]/[`Ace`], the access-mask + [`GenericMapping`] model, and the NT [`access_check`]
//! algorithm — deny-before-allow ACE evaluation, `MAXIMUM_ALLOWED`, null/empty DACL, owner rights,
//! privilege overrides, and `KernelMode` bypass. `no_std` + `alloc`.

#![no_std]

extern crate alloc;

mod access;
mod access_denial_ledger;
pub mod client_qos_word;
mod client_security;
pub mod create_token;
mod job_token;
mod logon_session;
mod native_acl;
pub mod native_acl_inheritance;
mod native_sd;
mod object_audit;
mod object_security;
mod object_creation_grant;
mod permanent_object_creation;
mod directory_security;
mod file_object_security;
mod port;
mod ps_security;
mod named_object_security;
mod job_object_security;
mod keyed_event_object_security;
mod duplicate_access;
pub mod descriptor_memory;
pub mod raw_rtl;
mod section_security;
mod debug_object_security;
pub mod se_exports;
mod sid;
pub mod driver_security_request;
pub mod subject_context;
pub mod source_create_security;
pub mod hosted_token_projection;
mod token;
mod token_compare;
mod token_filter;
pub mod token_filter_block;
pub mod privilege_set;
mod token_info;
mod token_query;
mod token_low_box;
#[cfg(test)]
mod token_low_box_tests;
mod boundary_membership;
mod token_set;

pub use access_denial_ledger::{AccessDenialKey, AccessDenialLedger, AccessDenialReport};
pub use permanent_object_creation::authorize_permanent_object_creation;
pub use file_object_security::{
    file_query_security_answer, file_set_security_status, FileSecurityAnswer,
};
pub use access::{
    access_check, access_check_by_type, check_token_privileges, holds_single_privilege,
    map_token_access, privilege_check,
    validate_object_type_list, AccessCheckResult, AccessMask, Ace, AceType, Acl, GenericMapping,
    ObjectTypeEntry, ObjectTypeGuid, ProcessorMode, SecurityDescriptor, ACCESS_MAX_LEVEL,
    ACCESS_SYSTEM_SECURITY, DELETE, GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE,
    MAXIMUM_ALLOWED, READ_CONTROL, STATUS_ACCESS_DENIED, STATUS_PRIVILEGE_NOT_HELD, STATUS_SUCCESS,
    SYNCHRONIZE, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_GROUPS, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ADJUST_SESSIONID, TOKEN_ALL_ACCESS, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_EXECUTE,
    TOKEN_IMPERSONATE, TOKEN_QUERY, TOKEN_QUERY_SOURCE, TOKEN_READ, TOKEN_WRITE, WRITE_DAC,
    WRITE_OWNER,
};
pub use create_token::{
    capture_acl, capture_luid_and_attributes_array, capture_sid, capture_sid_and_attributes_array,
    capture_token, luid_for_privilege_name, CapturedToken, ClientMemory, CreateTokenArgs,
    MAX_CAPTURED_GROUPS, MAX_CAPTURED_PRIVILEGES, TOKEN_GROUPS_ARRAY_OFFSET,
    TOKEN_PRIVILEGES_ARRAY_OFFSET,
};
pub use client_security::{
    ClientImpersonationReference, ClientSecurityContext, ClientTokenControl,
    EffectiveClientTokenSource,
};
pub use job_token::{
    encode_job_security_limit_information, JobTokenFilter, JobTokenPolicyStore,
    JobTokenPolicyUpdate, JOB_OBJECT_SECURITY_FILTER_TOKENS, JOB_OBJECT_SECURITY_NO_ADMIN,
    JOB_OBJECT_SECURITY_ONLY_TOKEN, JOB_OBJECT_SECURITY_RESTRICTED_TOKEN,
    JOB_OBJECT_SECURITY_VALID_FLAGS, JOB_SECURITY_LIMIT_INFORMATION_SIZE,
};
pub use logon_session::{
    LogonSessionRegistry, STATUS_BAD_LOGON_SESSION_STATE, STATUS_LOGON_SESSION_EXISTS,
    STATUS_NO_SUCH_LOGON_SESSION,
};
pub use native_acl::{NativeAcl, NativeAclError, STATUS_INVALID_ACL};
mod key_creation;
mod key_open;
pub use key_open::{authorize_key_open, authorize_key_backup_restore, prepare_key_backup_restore_creation_security, KeyBackupRestoreAudit, KeyBackupRestoreCreationAudit};
pub use key_creation::{prepare_key_creation_security, KeyCreationAudit, KeyHandleSecurityAudit, PreparedKeyCreationSecurity};
pub use native_acl_inheritance::{inherit_native_acl, NativeAclInheritance};
pub use native_sd::{
    assign_descriptor, convert_to_auto_inherit, descriptor_names_server,
    map_descriptor_generic_rights, AssignmentChecks, AssignmentDefaults, DescriptorAssignment,
    set_security_descriptor_bytes_ex,
    public_default_security_descriptor, public_default_unrestricted_security_descriptor,
    query_object_security, set_object_security,
    assign_registry_root_security, assign_object_directory_root_security, assign_security_directory_security,
    assign_dos_devices_directory_security, dos_devices_security_descriptor, mounted_hive_root_security, KEY_GENERIC_MAPPING,
    assign_token_security, assign_token_security_with_parent, authorize_token_open, impersonation_token_descriptor,
    TOKEN_GENERIC_MAPPING,
    assign_object_security, assign_object_security_with_audit, capture_object_type_list,
    capture_security_descriptor_bytes, capture_security_descriptor_for_access,
    security_descriptor_bytes_for_access,
    validate_security_descriptor_bytes,
    native_acl_to_access_acl,
    query_security_descriptor_bytes, set_security_descriptor_bytes, ObjectSecurityAssignment,
    prepare_device_parameters_security,
    assign_device_security, authorize_device_open, default_device_security_descriptor,
    device_security_descriptor_from_sddl, DeviceOpenTarget, kernel_file_access, SYSTEM_VOLUME_FOLDER_DESCRIPTOR,
    SecurityAssignmentAudit, SecurityAssignmentClient, SecurityAssignmentInheritance,
    SecurityAssignmentPrivilegeOutcome, DACL_SECURITY_INFORMATION, DEFAULT_KEY_SECURITY_DESCRIPTOR,
    GROUP_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION, MAX_CAPTURED_OBJECT_TYPES, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PROTECTED_SACL_SECURITY_INFORMATION,
    SACL_SECURITY_INFORMATION, SEF_AVOID_OWNER_CHECK, SEF_AVOID_PRIVILEGE_CHECK,
    SEF_DACL_AUTO_INHERIT, SEF_DEFAULT_DESCRIPTOR_FOR_OBJECT, SEF_DEFAULT_GROUP_FROM_PARENT,
    SEF_DEFAULT_OWNER_FROM_PARENT, SEF_SACL_AUTO_INHERIT, STATUS_DATATYPE_MISALIGNMENT,
    STATUS_INVALID_SECURITY_DESCR, STATUS_UNKNOWN_REVISION, UNPROTECTED_DACL_SECURITY_INFORMATION,
    UNPROTECTED_SACL_SECURITY_INFORMATION,
};
pub use port::{
    authorize_port_connect, validate_secure_port_connect, SecurePortConnectSecurity,
    PORT_CONNECT, PORT_GENERIC_MAPPING, STATUS_SERVER_SID_MISMATCH,
};
pub use duplicate_access::{
    authorize_duplicate_widening, duplicate_access, duplicate_widening_without_subject,
    DuplicateAccess, DuplicateSecurity, FILE_GENERIC_MAPPING,
};
pub use named_object_security::{
    assign_named_object_security, authorize_named_object_open, NamedObjectType,
};
pub use job_object_security::{assign_job_security, authorize_job_open, JOB_GENERIC_MAPPING};
pub use keyed_event_object_security::{assign_keyed_event_security, authorize_keyed_event_open,
    KEYED_EVENT_GENERIC_MAPPING};
pub use ps_security::{
    assign_process_security, assign_thread_security, authorize_process_open, authorize_thread_open,
    PROCESS_GENERIC_MAPPING, THREAD_GENERIC_MAPPING,
};
pub use debug_object_security::{
    assign_debug_object_security, authorize_debug_object_open, DEBUG_OBJECT_GENERIC_MAPPING,
};
pub use section_security::{
    assign_section_security, authorize_section_open, SECTION_GENERIC_MAPPING,
};
pub use directory_security::{
    assign_directory_security, authorize_directory_open, DIRECTORY_GENERIC_MAPPING,
};
pub use object_audit::{has_sacl, sacl_audits_access, AuditCategory, SystemAuditPolicy, AUDIT_CATEGORY_COUNT};
pub use object_creation_grant::{prepare_object_creation_grant, ObjectCreationPrivilegeAudit};
pub use sid::{write_native_sid_sddl_utf16, Luid, Sid, STATUS_INVALID_SID};
pub use subject_context::{
    CapturedClientToken, CapturedSubjectContext, CapturedSubjectTokens, SubjectClientIdentity,
};
pub use hosted_token_projection::{
    HostedTokenProjection, HostedTokenProjectionDomain, HostedTokenProjectionError,
    HostedTokenProjectionRegistry,
};
pub use token::{
    plan_client_impersonation, token_can_impersonate, AccessToken, AnonymousLogonTokenIds,
    ClientImpersonationPlan, GroupAdjustment, GroupAdjustmentPlan, GroupAdjustmentSummary,
    PrivilegeAdjustment, PrivilegeAdjustmentSummary, SecurityContextTrackingMode,
    SecurityImpersonationLevel, SecurityQualityOfService, TokenAuditPolicy, TokenGroup, TokenId,
    TokenPrivilege, TokenSource, TokenStatistics, TokenStore, TokenType, SE_ASSIGN_PRIMARY_TOKEN,
    SE_AUDIT, SE_BACKUP, SE_CHANGE_NOTIFY, SE_CREATE_GLOBAL, SE_CREATE_PAGEFILE,
    SE_CREATE_PERMANENT, SE_CREATE_TOKEN, SE_DEBUG, SE_IMPERSONATE, SE_INCREASE_BASE_PRIORITY,
    SE_INCREASE_QUOTA, SE_LOAD_DRIVER, SE_LOCK_MEMORY, SE_MANAGE_VOLUME, SE_PRIVILEGE_ENABLED,
    SE_PRIVILEGE_ENABLED_BY_DEFAULT, SE_PRIVILEGE_REMOVED, SE_PRIVILEGE_USED_FOR_ACCESS,
    SE_PROFILE_SINGLE_PROCESS, SE_RESTORE, SE_SECURITY, SE_SHUTDOWN, SE_SYSTEM_ENVIRONMENT,
    SE_SYSTEM_TIME, SE_TAKE_OWNERSHIP, SE_TCB, SE_UNDOCK, STATUS_ALLOTTED_SPACE_EXCEEDED,
    STATUS_BAD_IMPERSONATION_LEVEL, STATUS_BAD_TOKEN_TYPE, STATUS_CANT_DISABLE_MANDATORY,
    STATUS_CANT_ENABLE_DENY_ONLY, STATUS_INVALID_HANDLE, STATUS_INVALID_OWNER,
    STATUS_INVALID_PARAMETER, STATUS_INVALID_PRIMARY_GROUP, TOKEN_AUDIT_CATEGORY_COUNT,
};
pub use token_filter::{
    filter_access_token, TokenFilterRequest, DISABLE_MAX_PRIVILEGE, SANDBOX_INERT,
    TOKEN_FILTER_VALID_FLAGS,
};
pub use token_low_box::{
    check_package_sid, LowBox, LowBoxId, STATUS_INVALID_PACKAGE_SID_LENGTH,
};
pub use token_info::{
    encode_token_app_container_sid, encode_token_capabilities,
    encode_token_default_dacl, encode_token_group_entries, encode_token_groups,
    encode_token_groups_and_privileges, encode_token_owner, encode_token_restricted_sids,
    encode_token_statistics, token_information_class_is_queryable, InvalidTokenSid,
    TokenInformationEncoding, SID_AND_ATTRIBUTES_LENGTH,
    TOKEN_GROUPS_AND_PRIVILEGES_LENGTH, TOKEN_STATISTICS_LENGTH,
};
pub use token_set::{
    plan_token_information_set, TokenSetInformationClass, TokenSetInformationPlan,
};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod native_access_conversion_tests;
#[cfg(test)]
mod access_admission_tests;
