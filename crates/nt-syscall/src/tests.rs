use super::*;
use alloc::string::String;
use alloc::vec;
use nt_config_manager::{ConfigManager, RegistryKeyId, RegistryValueType};
use nt_process::ProcessManager;

const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
const STATUS_NOT_IMPLEMENTED: u32 = 0xC000_0002;

/// A kernel-services layer wiring the real subsystems the dispatcher routes to (spec §9.3).
struct KernelServices {
    cm: ConfigManager,
    pm: ProcessManager,
    paths: Vec<String>, // simulated OBJECT_ATTRIBUTES targets (arg = index)
    key_handles: Vec<RegistryKeyId>, // handle = index into this table
    last_mode: Option<ProcessorMode>,
}

impl NativeSyscallHandler for KernelServices {
    fn handle(&mut self, ctx: &NativeCallContext, args: &[u64], out: &mut Vec<u8>) -> u32 {
        self.last_mode = Some(ctx.previous_mode);
        match ctx.service {
            NativeService::NtOpenKey => {
                // NtOpenKey(KeyHandle*, DesiredAccess, ObjectAttributes*): args[2] models the
                // OBJECT_ATTRIBUTES path (indexed into our simulated user namespace).
                let path = match self.paths.get(args[2] as usize) {
                    Some(p) => p,
                    None => return STATUS_INVALID_PARAMETER,
                };
                match self.cm.registry().open_key(path) {
                    Some(k) => {
                        self.key_handles.push(k);
                        out.extend_from_slice(&((self.key_handles.len() - 1) as u64).to_le_bytes());
                        STATUS_SUCCESS
                    }
                    None => STATUS_OBJECT_NAME_NOT_FOUND,
                }
            }
            NativeService::NtQueryValueKey => {
                let key = match self.key_handles.get(args[0] as usize) {
                    Some(k) => *k,
                    None => return STATUS_INVALID_HANDLE,
                };
                match self.cm.registry().query_dword(key, "Answer") {
                    Some(v) => {
                        out.extend_from_slice(&v.to_le_bytes());
                        STATUS_SUCCESS
                    }
                    None => STATUS_OBJECT_NAME_NOT_FOUND,
                }
            }
            NativeService::NtTerminateProcess => self
                .pm
                .terminate_process(args[0] as u32, args[1] as u32)
                .map(|_| STATUS_SUCCESS)
                .unwrap_or(STATUS_INVALID_HANDLE),
            NativeService::NtClose => STATUS_SUCCESS,
            _ => STATUS_NOT_IMPLEMENTED, // never silently succeed (spec §9.2)
        }
    }
}

fn services() -> KernelServices {
    let mut cm = ConfigManager::new();
    cm.register_service("Svc", "svc.sys", None, None, 3, 1);
    cm.set_service_parameter(
        "Svc",
        "Answer",
        RegistryValueType::Dword,
        42u32.to_le_bytes().to_vec(),
    );
    // The authoritative path of the Parameters key (however the config manager laid it out).
    let params_key = cm.service_parameters_key("Svc").unwrap();
    let params_path = cm.registry().key_path(params_key).unwrap();
    KernelServices {
        cm,
        pm: ProcessManager::new(),
        paths: vec![params_path, String::from(r"\Registry\Machine\DoesNotExist")],
        key_handles: Vec::new(),
        last_mode: None,
    }
}

fn dispatcher() -> NativeSyscallDispatcher {
    NativeSyscallDispatcher::new(NativeServiceTable::test_profile())
}

fn origin(mode: ProcessorMode) -> SyscallOrigin {
    SyscallOrigin::new(4, 4, mode)
}

#[test]
fn service_table_numbering() {
    let t = NativeServiceTable::test_profile();
    assert_eq!(t.len(), NativeService::ALL.len());
    // Round-trip number <-> service.
    let n = t.number_of(NativeService::NtOpenKey).unwrap();
    assert_eq!(t.lookup(n).unwrap().service, NativeService::NtOpenKey);
    assert_eq!(NativeService::NtOpenKey.name(), "NtOpenKey");
    assert_eq!(t.lookup(0).unwrap().service, NativeService::NtClose); // first in ALL
}

#[test]
fn extended_key_open_routes_the_released_kernelbase_syscall() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtOpenKeyEx, 0x457)],
    );
    assert_eq!(nt_syscall_abi::ssn_of("NtOpenKeyEx"), Some(0x457));
    assert_eq!(NativeService::NtOpenKeyEx.arg_count(), (4, 4));
    assert_eq!(table.lookup(0x457).unwrap().service, NativeService::NtOpenKeyEx);
    assert_eq!(table.number_of(NativeService::NtOpenKeyEx), Some(0x457));
}

#[test]
fn create_named_pipe_keeps_native_fourteen_argument_contract() {
    let expected = nt_syscall_abi::argc_of("NtCreateNamedPipeFile");
    assert_eq!(expected, 14);
    assert_eq!(
        NativeService::NtCreateNamedPipeFile.arg_count(),
        (expected, expected)
    );
}

#[test]
fn every_native_service_uses_the_canonical_exact_arity() {
    for &service in NativeService::ALL {
        let expected = nt_syscall_abi::exact_argc_of(service.name())
            .unwrap_or_else(|| panic!("missing canonical arity for {}", service.name()));
        assert_eq!(
            service.arg_count(),
            (expected, expected),
            "{}",
            service.name()
        );
    }
}

#[test]
fn filter_token_keeps_native_six_argument_contract() {
    assert_eq!(NativeService::NtFilterToken.name(), "NtFilterToken");
    assert_eq!(NativeService::NtFilterToken.arg_count(), (6, 6));
    assert_eq!(nt_syscall_abi::ssn_of("NtFilterToken"), Some(79));
    assert!(NativeServiceTable::test_profile()
        .number_of(NativeService::NtFilterToken)
        .is_some());
}

#[test]
fn virtual_memory_lock_services_keep_native_identity() {
    assert_eq!(NativeService::NtLockVirtualMemory.arg_count(), (4, 4));
    assert_eq!(NativeService::NtUnlockVirtualMemory.arg_count(), (4, 4));
    assert_eq!(nt_syscall_abi::ssn_of("NtLockVirtualMemory"), Some(108));
    assert_eq!(nt_syscall_abi::ssn_of("NtUnlockVirtualMemory"), Some(276));
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[
            (NativeService::NtLockVirtualMemory, 108),
            (NativeService::NtUnlockVirtualMemory, 276),
        ],
    );
    assert_eq!(
        table.lookup(108).map(|entry| entry.service),
        Some(NativeService::NtLockVirtualMemory)
    );
    assert_eq!(
        table.lookup(276).map(|entry| entry.service),
        Some(NativeService::NtUnlockVirtualMemory)
    );
}

#[test]
fn callback_return_keeps_native_service_identity() {
    assert_eq!(NativeService::NtCallbackReturn.name(), "NtCallbackReturn");
    assert_eq!(NativeService::NtCallbackReturn.arg_count(), (3, 3));
    assert_eq!(nt_syscall_abi::ssn_of("NtCallbackReturn"), Some(22));
    assert_eq!(STATUS_NO_CALLBACK_ACTIVE, 0xC000_0258);

    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtCallbackReturn, 22)],
    );
    assert_eq!(
        table.lookup(22).map(|entry| entry.service),
        Some(NativeService::NtCallbackReturn)
    );
    assert_eq!(table.number_of(NativeService::NtCallbackReturn), Some(22));
}

#[test]
fn impersonate_anonymous_token_keeps_native_service_identity() {
    assert_eq!(
        NativeService::NtImpersonateAnonymousToken.name(),
        "NtImpersonateAnonymousToken"
    );
    assert_eq!(
        NativeService::NtImpersonateAnonymousToken.arg_count(),
        (1, 1)
    );
    assert_eq!(
        nt_syscall_abi::ssn_of("NtImpersonateAnonymousToken"),
        Some(93)
    );

    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtImpersonateAnonymousToken, 93)],
    );
    assert_eq!(
        table.lookup(93).map(|entry| entry.service),
        Some(NativeService::NtImpersonateAnonymousToken)
    );
    assert_eq!(
        table.number_of(NativeService::NtImpersonateAnonymousToken),
        Some(93)
    );
}

#[test]
fn impersonate_client_of_port_keeps_native_service_identity() {
    assert_eq!(
        NativeService::NtImpersonateClientOfPort.name(),
        "NtImpersonateClientOfPort"
    );
    assert_eq!(NativeService::NtImpersonateClientOfPort.arg_count(), (2, 2));
    assert_eq!(
        nt_syscall_abi::ssn_of("NtImpersonateClientOfPort"),
        Some(94)
    );
    assert_eq!(
        nt_syscall_abi::ssn_of("ZwImpersonateClientOfPort"),
        Some(94)
    );

    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtImpersonateClientOfPort, 94)],
    );
    assert_eq!(
        table.lookup(94).map(|entry| entry.service),
        Some(NativeService::NtImpersonateClientOfPort)
    );
}

#[test]
fn access_check_by_type_services_keep_native_identities() {
    for (service, name, ssn) in [
        (NativeService::NtAccessCheckByType, "NtAccessCheckByType", 3),
        (
            NativeService::NtAccessCheckByTypeResultList,
            "NtAccessCheckByTypeResultList",
            5,
        ),
    ] {
        assert_eq!(service.name(), name);
        assert_eq!(service.arg_count(), (11, 11));
        assert_eq!(nt_syscall_abi::ssn_of(name), Some(ssn));
        let table =
            NativeServiceTable::from_numbers(UserlandAbiProfile::Windows7, &[(service, ssn)]);
        assert_eq!(table.lookup(ssn).map(|entry| entry.service), Some(service));
        assert_eq!(table.number_of(service), Some(ssn));
    }
}

#[test]
fn wide_audit_services_reject_short_vectors_without_truncating_argument_seventeen() {
    struct Capture(Vec<u64>);
    impl NativeSyscallHandler for Capture {
        fn handle(&mut self, _: &NativeCallContext, args: &[u64], _: &mut Vec<u8>) -> u32 {
            self.0.extend_from_slice(args);
            STATUS_SUCCESS
        }
    }
    for (service, ssn, argc) in [
        (NativeService::NtAccessCheckByTypeAndAuditAlarm, 4, 16),
        (NativeService::NtAccessCheckByTypeResultListAndAuditAlarm, 6, 16),
        (NativeService::NtAccessCheckByTypeResultListAndAuditAlarmByHandle, 7, 17),
    ] {
        assert_eq!(service.arg_count(), (argc, argc));
        let table = NativeServiceTable::from_numbers(UserlandAbiProfile::Windows7, &[(service, ssn)]);
        let dispatcher = NativeSyscallDispatcher::new(table);
        let args: Vec<u64> = (0..argc as u64).map(|i| 0x100 + i).collect();
        let mut capture = Capture(Vec::new());
        let result = dispatcher.dispatch(ssn, &args, &origin(ProcessorMode::UserMode), &mut capture);
        assert_eq!(result.status, STATUS_SUCCESS);
        assert_eq!(capture.0, args);
        let mut capture = Capture(Vec::new());
        let short = dispatcher.dispatch(ssn, &args[..args.len() - 1], &origin(ProcessorMode::UserMode), &mut capture);
        assert_eq!(short.status, STATUS_INVALID_PARAMETER);
        assert!(capture.0.is_empty());
    }
}

#[test]
fn flush_key_is_a_single_handle_registry_service() {
    // `NtFlushKey(IN HANDLE KeyHandle)` — ReactOS `ntoskrnl/config/ntapi.c:1085`, one argument,
    // SSN 83 (`sysfuncs.lst` line 84). rpcrt4's ncacn_np server handoff reaches it through
    // kernel32's `SetActiveComputerNameToRegistry` (`compname.c:203`), so it must be a REAL
    // serviced entry: an unserviced SSN parks the calling thread instead of answering it.
    assert_eq!(NativeService::NtFlushKey.name(), "NtFlushKey");
    assert_eq!(NativeService::NtFlushKey.arg_count(), (1, 1));
    assert_eq!(nt_syscall_abi::ssn_of("NtFlushKey"), Some(83));
    assert!(NativeServiceTable::test_profile()
        .number_of(NativeService::NtFlushKey)
        .is_some());
}

#[test]
fn hive_load_variants_keep_native_argument_contracts() {
    let cases = [
        (NativeService::NtLoadKey, "NtLoadKey", 102, 2),
        (NativeService::NtLoadKey2, "NtLoadKey2", 103, 3),
        (NativeService::NtLoadKeyEx, "NtLoadKeyEx", 104, 4),
        (NativeService::NtUnloadKey, "NtUnloadKey", 272, 1),
        (NativeService::NtUnloadKey2, "NtUnloadKey2", 273, 2),
        (NativeService::NtUnloadKeyEx, "NtUnloadKeyEx", 274, 2),
    ];
    let table = NativeServiceTable::test_profile();
    for (service, name, ssn, argc) in cases {
        assert_eq!(service.name(), name);
        assert_eq!(service.arg_count(), (argc, argc));
        assert_eq!(nt_syscall_abi::ssn_of(name), Some(ssn));
        assert!(
            table.number_of(service).is_some(),
            "{name} missing from test table"
        );
    }
}

#[test]
fn save_key_keeps_native_argument_contract() {
    assert_eq!(NativeService::NtSaveKey.name(), "NtSaveKey");
    assert_eq!(NativeService::NtSaveKey.arg_count(), (2, 2));
    assert_eq!(nt_syscall_abi::ssn_of("NtSaveKey"), Some(215));
    assert!(NativeServiceTable::test_profile()
        .number_of(NativeService::NtSaveKey)
        .is_some());
    assert_eq!(NativeService::NtSaveKeyEx.name(), "NtSaveKeyEx");
    assert_eq!(NativeService::NtSaveKeyEx.arg_count(), (3, 3));
    assert_eq!(nt_syscall_abi::ssn_of("NtSaveKeyEx"), Some(216));
    assert!(NativeServiceTable::test_profile()
        .number_of(NativeService::NtSaveKeyEx)
        .is_some());
}

#[test]
fn driver_load_variants_keep_native_argument_contracts() {
    let cases = [
        (NativeService::NtLoadDriver, "NtLoadDriver", 101),
        (NativeService::NtUnloadDriver, "NtUnloadDriver", 271),
    ];
    let table = NativeServiceTable::test_profile();
    for (service, name, ssn) in cases {
        assert_eq!(service.name(), name);
        assert_eq!(service.arg_count(), (1, 1));
        assert_eq!(nt_syscall_abi::ssn_of(name), Some(ssn));
        assert!(
            table.number_of(service).is_some(),
            "{name} missing from test table"
        );
    }
}

#[test]
fn timer_and_lpc_receive_services_keep_native_contracts() {
    let cases = [
        (NativeService::NtCancelTimer, "NtCancelTimer", 25, 2),
        (NativeService::NtCreateTimer, "NtCreateTimer", 56, 4),
        (NativeService::NtListenPort, "NtListenPort", 100, 2),
        (NativeService::NtOpenTimer, "NtOpenTimer", 137, 3),
        (
            NativeService::NtReplyWaitReceivePort,
            "NtReplyWaitReceivePort",
            203,
            4,
        ),
        (NativeService::NtSetTimer, "NtSetTimer", 253, 7),
    ];
    let table = NativeServiceTable::test_profile();
    for (service, name, ssn, argc) in cases {
        assert_eq!(service.name(), name);
        assert_eq!(service.arg_count(), (argc, argc));
        assert_eq!(nt_syscall_abi::ssn_of(name), Some(ssn));
        assert!(
            table.number_of(service).is_some(),
            "{name} missing from test table"
        );
    }
}

#[test]
fn query_directory_file_keeps_native_eleven_argument_contract() {
    assert_eq!(
        NativeService::NtQueryDirectoryFile.name(),
        "NtQueryDirectoryFile"
    );
    assert_eq!(NativeService::NtQueryDirectoryFile.arg_count(), (11, 11));
    assert!(NativeServiceTable::test_profile()
        .number_of(NativeService::NtQueryDirectoryFile)
        .is_some());
}

#[test]
fn notify_change_directory_file_keeps_native_contract() {
    assert_eq!(
        NativeService::NtNotifyChangeDirectoryFile.name(),
        "NtNotifyChangeDirectoryFile"
    );
    assert_eq!(
        NativeService::NtNotifyChangeDirectoryFile.arg_count(),
        (9, 9)
    );
    assert_eq!(
        nt_syscall_abi::ssn_of("NtNotifyChangeDirectoryFile"),
        Some(116)
    );
    assert!(NativeServiceTable::test_profile()
        .number_of(NativeService::NtNotifyChangeDirectoryFile)
        .is_some());
}

#[test]
fn quota_services_register_with_native_numbers_and_argument_contracts() {
    let cases = [
        (
            NativeService::NtQueryQuotaInformationFile,
            "NtQueryQuotaInformationFile",
            174,
            9,
        ),
        (
            NativeService::NtSetQuotaInformationFile,
            "NtSetQuotaInformationFile",
            245,
            4,
        ),
    ];
    let table = NativeServiceTable::test_profile();
    for (service, name, ssn, argc) in cases {
        assert_eq!(service.name(), name);
        assert_eq!(service.arg_count(), (argc, argc));
        assert_eq!(nt_syscall_abi::ssn_of(name), Some(ssn));
        assert!(table.number_of(service).is_some());
    }
}

#[test]
fn ea_services_register_with_native_numbers_and_argument_contracts() {
    let cases = [
        (NativeService::NtQueryEaFile, "NtQueryEaFile", 154, 9),
        (NativeService::NtSetEaFile, "NtSetEaFile", 227, 4),
    ];
    let table = NativeServiceTable::test_profile();
    for (service, name, ssn, argc) in cases {
        assert_eq!(service.name(), name);
        assert_eq!(service.arg_count(), (argc, argc));
        assert_eq!(nt_syscall_abi::ssn_of(name), Some(ssn));
        assert!(table.number_of(service).is_some());
    }
}

#[test]
fn byte_range_lock_services_register_with_native_contracts() {
    let cases = [
        (NativeService::NtLockFile, "NtLockFile", 105, 10),
        (NativeService::NtUnlockFile, "NtUnlockFile", 275, 5),
    ];
    let table = NativeServiceTable::test_profile();
    for (service, name, ssn, argc) in cases {
        assert_eq!(service.name(), name);
        assert_eq!(service.arg_count(), (argc, argc));
        assert_eq!(nt_syscall_abi::ssn_of(name), Some(ssn));
        assert!(table.number_of(service).is_some());
    }
}

#[test]
fn query_full_attributes_file_registers_with_native_contract() {
    assert_eq!(
        NativeService::NtQueryFullAttributesFile.name(),
        "NtQueryFullAttributesFile"
    );
    assert_eq!(NativeService::NtQueryFullAttributesFile.arg_count(), (2, 2));
    assert_eq!(
        nt_syscall_abi::ssn_of("NtQueryFullAttributesFile"),
        Some(156)
    );
    assert!(NativeServiceTable::test_profile()
        .number_of(NativeService::NtQueryFullAttributesFile)
        .is_some());
}

#[test]
fn unknown_service_rejected() {
    let d = dispatcher();
    let mut ks = services();
    // A number past the table → INVALID_SYSTEM_SERVICE, handler not invoked.
    let r = d.dispatch(9999, &[], &origin(ProcessorMode::UserMode), &mut ks);
    assert_eq!(r.status, STATUS_INVALID_SYSTEM_SERVICE);
    assert!(ks.last_mode.is_none()); // handler never ran
}

#[test]
fn argument_count_validated() {
    let d = dispatcher();
    let mut ks = services();
    // NtClose requires exactly 1 arg.
    let r = d.dispatch_service(
        NativeService::NtClose,
        &[],
        &origin(ProcessorMode::UserMode),
        &mut ks,
    );
    assert_eq!(r.status, STATUS_INVALID_PARAMETER);
    let r = d.dispatch_service(
        NativeService::NtClose,
        &[0x10],
        &origin(ProcessorMode::UserMode),
        &mut ks,
    );
    assert_eq!(r.status, STATUS_SUCCESS);
}

#[test]
fn nt_vs_zw_previous_mode() {
    let d = dispatcher();
    let mut ks = services();
    // Nt* from user mode → PreviousMode = UserMode.
    d.dispatch_service(
        NativeService::NtClose,
        &[1],
        &origin(ProcessorMode::UserMode),
        &mut ks,
    );
    assert_eq!(ks.last_mode, Some(ProcessorMode::UserMode));
    // Zw* from the kernel → PreviousMode = KernelMode (same service, spec §8.4).
    d.dispatch_service(
        NativeService::NtClose,
        &[1],
        &origin(ProcessorMode::KernelMode),
        &mut ks,
    );
    assert_eq!(ks.last_mode, Some(ProcessorMode::KernelMode));
}

#[test]
fn end_to_end_registry_query() {
    // NtOpenKey (path 0 = the Svc Parameters key) → NtQueryValueKey Answer == 42.
    let d = dispatcher();
    let mut ks = services();
    let open = d.dispatch_service(
        NativeService::NtOpenKey,
        &[0, 0, 0],
        &origin(ProcessorMode::UserMode),
        &mut ks,
    );
    assert_eq!(open.status, STATUS_SUCCESS);
    let handle = u64::from_le_bytes(open.output[..8].try_into().unwrap());
    let q = d.dispatch_service(
        NativeService::NtQueryValueKey,
        &[handle, 0, 0, 0, 0, 0],
        &origin(ProcessorMode::UserMode),
        &mut ks,
    );
    assert_eq!(q.status, STATUS_SUCCESS);
    assert_eq!(u32::from_le_bytes(q.output[..4].try_into().unwrap()), 42);
    // Opening a missing key → OBJECT_NAME_NOT_FOUND.
    let miss = d.dispatch_service(
        NativeService::NtOpenKey,
        &[0, 0, 1],
        &origin(ProcessorMode::UserMode),
        &mut ks,
    );
    assert_eq!(miss.status, STATUS_OBJECT_NAME_NOT_FOUND);
}

#[test]
fn end_to_end_process_terminate() {
    let d = dispatcher();
    let mut ks = services();
    let pid = ks.pm.create_process("p.exe", None, None);
    ks.pm.create_thread(pid, 0x1000, 0, false).unwrap();
    let r = d.dispatch_service(
        NativeService::NtTerminateProcess,
        &[pid as u64, 3],
        &origin(ProcessorMode::UserMode),
        &mut ks,
    );
    assert_eq!(r.status, STATUS_SUCCESS);
    assert!(ks.pm.is_process_signaled(pid));
    assert_eq!(ks.pm.wait_process(pid), Some(3));
}

#[test]
fn unimplemented_service_does_not_silently_succeed() {
    let d = dispatcher();
    let mut ks = services();
    let r = d.dispatch_service(
        NativeService::NtCreateThreadEx,
        &[0; 11],
        &origin(ProcessorMode::UserMode),
        &mut ks,
    );
    assert_eq!(r.status, STATUS_NOT_IMPLEMENTED);
}

#[test]
fn win7_table_registers_migrated_services() {
    // Workstream A: the executive migrates hand-wired ladder cases onto a real-SSN table built
    // via `from_numbers`. Verify the newly-catalogued services register + round-trip by number,
    // exactly as the executive's `build_nt_table` wires them (real Win7-SP1 SSNs).
    let pairs = [
        (NativeService::NtQuerySystemInformation, 0xb5u32),
        (NativeService::NtQueryInformationProcess, 161),
        (NativeService::NtProtectVirtualMemory, 143),
        (NativeService::NtDisplayString, 70),
        (NativeService::NtQueryDebugFilterState, 148),
        (NativeService::NtSetDebugFilterState, 222),
        (NativeService::NtOpenThreadToken, 135),
        (NativeService::NtOpenThreadTokenEx, 136),
        (NativeService::NtOpenProcess, 128),
        (NativeService::NtOpenThread, 134),
        (NativeService::NtGetContextThread, 89),
        (NativeService::NtSetContextThread, 221),
        (NativeService::NtQueryInformationThread, 162),
        (NativeService::NtOpenProcessTokenEx, 130),
        (NativeService::NtDuplicateToken, 72),
        (NativeService::NtCancelIoFile, 24),
    ];
    let t = NativeServiceTable::from_numbers(UserlandAbiProfile::Windows7, &pairs);
    assert_eq!(t.len(), pairs.len());
    for (svc, num) in pairs {
        assert_eq!(t.lookup(num).unwrap().service, svc);
        assert_eq!(t.number_of(svc), Some(num));
    }
    // A number NOT registered → miss (the dispatcher would fall back to the ladder / reject).
    assert!(t.lookup(0xdead).is_none());
    // The new variants carry canonical names + tight arg-count bounds.
    assert_eq!(NativeService::NtDisplayString.name(), "NtDisplayString");
    assert_eq!(NativeService::NtDisplayString.arg_count(), (1, 1));
    assert_eq!(NativeService::NtProtectVirtualMemory.arg_count(), (5, 5));
    assert_eq!(NativeService::NtQueryInformationProcess.arg_count(), (5, 5));
    assert_eq!(NativeService::NtOpenThreadToken.arg_count(), (4, 4));
    assert_eq!(NativeService::NtOpenThreadTokenEx.arg_count(), (5, 5));
    assert_eq!(NativeService::NtOpenProcess.name(), "NtOpenProcess");
    assert_eq!(NativeService::NtOpenProcess.arg_count(), (4, 4));
    assert_eq!(NativeService::NtOpenThread.name(), "NtOpenThread");
    assert_eq!(
        NativeService::NtGetContextThread.name(),
        "NtGetContextThread"
    );
    assert_eq!(NativeService::NtGetContextThread.arg_count(), (2, 2));
    assert_eq!(
        NativeService::NtSetContextThread.name(),
        "NtSetContextThread"
    );
    assert_eq!(NativeService::NtSetContextThread.arg_count(), (2, 2));
    assert_eq!(NativeService::NtCancelIoFile.name(), "NtCancelIoFile");
    assert_eq!(NativeService::NtCancelIoFile.arg_count(), (2, 2));
    assert_eq!(NativeService::NtOpenThread.arg_count(), (4, 4));
    assert_eq!(
        NativeService::NtQueryInformationThread.name(),
        "NtQueryInformationThread"
    );
    assert_eq!(NativeService::NtQueryInformationThread.arg_count(), (5, 5));
    assert_eq!(NativeService::NtOpenProcessTokenEx.arg_count(), (4, 4));
    assert_eq!(NativeService::NtDuplicateToken.arg_count(), (6, 6));
    assert_eq!(NativeService::NtSetInformationThread.arg_count(), (4, 4));
    assert_eq!(NativeService::NtQueryDebugFilterState.arg_count(), (2, 2));
    assert_eq!(NativeService::NtSetDebugFilterState.arg_count(), (3, 3));
}

#[test]
fn duplicate_token_dispatch_preserves_all_six_arguments() {
    struct Capture(Vec<u64>);

    impl NativeSyscallHandler for Capture {
        fn handle(&mut self, _: &NativeCallContext, args: &[u64], _: &mut Vec<u8>) -> u32 {
            self.0.extend_from_slice(args);
            STATUS_SUCCESS
        }
    }

    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtDuplicateToken, 72)],
    );
    let dispatcher = NativeSyscallDispatcher::new(table);
    let args = [1, 2, 3, 4, 5, 6];
    let mut capture = Capture(Vec::new());
    let result = dispatcher.dispatch(72, &args, &origin(ProcessorMode::UserMode), &mut capture);
    assert_eq!(result.status, STATUS_SUCCESS);
    assert_eq!(capture.0, args);
}

#[test]
fn group_c_first_cut_services_register() {
    // Group C first cut (demand-fill/alloc subset reached via ExecLoopCtx): NtAllocateVirtualMemory
    // (reads Type at stack arg5 → 6-arg) + NtOpenSection register at their real Win7 SSNs.
    let pairs = [
        (NativeService::NtAllocateVirtualMemory, 0x12u32),
        (NativeService::NtOpenSection, 131),
    ];
    let t = NativeServiceTable::from_numbers(UserlandAbiProfile::Windows7, &pairs);
    assert_eq!(t.len(), pairs.len());
    for (svc, num) in pairs {
        assert_eq!(t.lookup(num).unwrap().service, svc);
    }
    assert_eq!(NativeService::NtAllocateVirtualMemory.arg_count(), (6, 6));
    assert_eq!(NativeService::NtOpenSection.arg_count(), (3, 3));
}

#[test]
fn group_c_ladder_migrations_register() {
    // Remaining group-C ladder cases migrated onto the table (name-scoped file fakes, section
    // queries, locale/UI-language demand-fill, and the csrss spawn). They register at their real
    // Win7 SSNs and expose their canonical exact contracts even while handlers still read some tail
    // args from SP.
    let pairs = [
        (NativeService::NtQueryAttributesFile, 145u32),
        (NativeService::NtOpenFile, 122),
        (NativeService::NtQuerySection, 175),
        (NativeService::NtQueryDefaultLocale, 149),
        (NativeService::NtQueryDefaultUILanguage, 150),
        (NativeService::NtQueryInstallUILanguage, 164),
        (NativeService::NtSetDefaultUILanguage, 225),
        (NativeService::NtCreateSection, 52),
        (NativeService::NtMapViewOfSection, 113),
        (NativeService::NtCreateProcess, 49),
        (NativeService::NtCreateProcessEx, 50),
    ];
    let t = NativeServiceTable::from_numbers(UserlandAbiProfile::Windows7, &pairs);
    assert_eq!(t.len(), pairs.len());
    for (svc, num) in pairs {
        let e = t.lookup(num).unwrap();
        assert_eq!(e.service, svc);
        let expected = nt_syscall_abi::exact_argc_of(svc.name()).unwrap();
        assert_eq!(
            (e.min_args, e.max_args),
            (expected, expected),
            "{} should use its canonical arity",
            svc.name()
        );
    }
}

#[test]
fn hard_error_registers_with_exact_contract() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtRaiseHardError, 190)],
    );
    let entry = table.lookup(190).unwrap();
    assert_eq!(entry.service, NativeService::NtRaiseHardError);
    assert_eq!((entry.min_args, entry.max_args), (6, 6));
    assert_eq!(entry.service.name(), "NtRaiseHardError");
}

#[test]
fn reply_port_registers_with_exact_contract() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtReplyPort, 202)],
    );
    let entry = table.lookup(202).unwrap();
    assert_eq!(entry.service, NativeService::NtReplyPort);
    assert_eq!((entry.min_args, entry.max_args), (2, 2));
    assert_eq!(entry.service.name(), "NtReplyPort");
}

#[test]
fn register_thread_terminate_port_registers_with_exact_contract() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtRegisterThreadTerminatePort, 195)],
    );
    let entry = table.lookup(195).unwrap();
    assert_eq!(entry.service, NativeService::NtRegisterThreadTerminatePort);
    assert_eq!((entry.min_args, entry.max_args), (1, 1));
    assert_eq!(entry.service.name(), "NtRegisterThreadTerminatePort");
}

#[test]
fn reactos_global_atom_family_registers_with_exact_contracts() {
    let pairs = [
        (NativeService::NtAddAtom, 8u32),
        (NativeService::NtDeleteAtom, 62),
        (NativeService::NtFindAtom, 80),
        (NativeService::NtQueryInformationAtom, 157),
    ];
    let table = NativeServiceTable::from_numbers(UserlandAbiProfile::Windows7, &pairs);
    for (service, ssn) in pairs {
        assert_eq!(table.lookup(ssn).unwrap().service, service);
        assert_eq!(table.number_of(service), Some(ssn));
    }
    assert_eq!(NativeService::NtAddAtom.arg_count(), (3, 3));
    assert_eq!(NativeService::NtDeleteAtom.arg_count(), (1, 1));
    assert_eq!(NativeService::NtFindAtom.arg_count(), (3, 3));
    assert_eq!(NativeService::NtQueryInformationAtom.arg_count(), (5, 5));
}

#[test]
fn group_a_services_register_with_exact_bounds() {
    // Group A (create-handle + no-op) services register at their real Win7 SSNs and publish the
    // same exact contracts as the shared ntdll marshalling table.
    let pairs = [
        (NativeService::NtCreatePort, 48u32),
        (NativeService::NtCreateThread, 55),
        (NativeService::NtOpenProcessToken, 129),
        (NativeService::NtMakePermanentObject, 109),
        (NativeService::NtMakeTemporaryObject, 110),
        (NativeService::NtFreeVirtualMemory, 87),
        (NativeService::NtQuerySecurityObject, 176),
        (NativeService::NtResumeThread, 214),
        (NativeService::NtSuspendThread, 263),
        (NativeService::NtSetInformationObject, 236),
        (NativeService::NtSetSecurityObject, 246),
        (NativeService::NtPrivilegeCheck, 140),
        (NativeService::NtImpersonateThread, 95),
        (NativeService::NtAdjustGroupsToken, 11),
        (NativeService::NtSetInformationToken, 239),
    ];
    let t = NativeServiceTable::from_numbers(UserlandAbiProfile::Windows7, &pairs);
    assert_eq!(t.len(), pairs.len());
    for (svc, num) in pairs {
        let e = t.lookup(num).unwrap();
        assert_eq!(e.service, svc);
        let expected = nt_syscall_abi::exact_argc_of(svc.name()).unwrap();
        assert_eq!(
            (e.min_args, e.max_args),
            (expected, expected),
            "{} should use its canonical arity",
            svc.name()
        );
    }
    let sem = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtCreateSemaphore, 53)],
    );
    let e = sem.lookup(53).unwrap();
    assert_eq!(e.service, NativeService::NtCreateSemaphore);
    assert_eq!((e.min_args, e.max_args), (5, 5));
}

#[test]
fn flush_virtual_memory_keeps_its_native_four_argument_contract() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtFlushVirtualMemory, 84)],
    );
    let entry = table.lookup(84).unwrap();
    assert_eq!(entry.service, NativeService::NtFlushVirtualMemory);
    assert_eq!((entry.min_args, entry.max_args), (4, 4));
    assert_eq!(
        table.number_of(NativeService::NtFlushVirtualMemory),
        Some(84)
    );
}

#[test]
fn section_extension_and_paging_file_services_use_their_native_arity() {
    let pairs = [
        (NativeService::NtExtendSection, 2u8),
        (NativeService::NtCreatePagingFile, 4),
    ];
    for (service, arguments) in pairs {
        assert_eq!(service.arg_count(), (arguments, arguments), "{}", service.name());
    }
}

#[test]
fn virtual_memory_copy_services_use_exact_native_contracts() {
    let pairs = [
        (NativeService::NtFreeVirtualMemory, 87u32, 4u8),
        (NativeService::NtReadVirtualMemory, 194, 5),
        (NativeService::NtWriteVirtualMemory, 287, 5),
    ];
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &pairs.map(|(service, number, _)| (service, number)),
    );
    for (service, number, arguments) in pairs {
        let entry = table.lookup(number).unwrap();
        assert_eq!(entry.service, service);
        assert_eq!((entry.min_args, entry.max_args), (arguments, arguments));
        assert_eq!(table.number_of(service), Some(number));
    }
    assert_eq!(
        NativeService::NtReadVirtualMemory.name(),
        "NtReadVirtualMemory"
    );
    assert_eq!(
        NativeService::NtWriteVirtualMemory.name(),
        "NtWriteVirtualMemory"
    );
}

#[test]
fn event_family_uses_native_numbers_and_argument_contracts() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[
            (NativeService::NtClearEvent, 26),
            (NativeService::NtCreateEvent, 37),
            (NativeService::NtOpenEvent, 120),
            (NativeService::NtPulseEvent, 144),
            (NativeService::NtQueryEvent, 155),
            (NativeService::NtResetEvent, 210),
            (NativeService::NtSetEvent, 228),
        ],
    );
    for (service, ssn) in [
        (NativeService::NtClearEvent, 26),
        (NativeService::NtCreateEvent, 37),
        (NativeService::NtOpenEvent, 120),
        (NativeService::NtPulseEvent, 144),
        (NativeService::NtQueryEvent, 155),
        (NativeService::NtResetEvent, 210),
        (NativeService::NtSetEvent, 228),
    ] {
        assert_eq!(table.lookup(ssn).unwrap().service, service);
    }
    assert_eq!(NativeService::NtClearEvent.arg_count(), (1, 1));
    assert_eq!(NativeService::NtPulseEvent.arg_count(), (2, 2));
    assert_eq!(NativeService::NtQueryEvent.arg_count(), (5, 5));
    assert_eq!(NativeService::NtResetEvent.arg_count(), (2, 2));
    assert_eq!(NativeService::NtSetEvent.arg_count(), (2, 2));
    assert_eq!(NativeService::NtCreateEvent.arg_count(), (5, 5));
    assert_eq!(NativeService::NtOpenEvent.arg_count(), (3, 3));
    assert_eq!(NativeService::NtClearEvent.name(), "NtClearEvent");
    assert_eq!(NativeService::NtQueryEvent.name(), "NtQueryEvent");
}

#[test]
fn query_information_file_uses_native_number_and_argument_contract() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtQueryInformationFile, 158)],
    );
    assert_eq!(
        table.lookup(158).map(|entry| entry.service),
        Some(NativeService::NtQueryInformationFile)
    );
    assert_eq!(NativeService::NtQueryInformationFile.arg_count(), (5, 5));
}

#[test]
fn semaphore_family_uses_native_numbers_and_argument_contracts() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[
            (NativeService::NtCreateSemaphore, 53),
            (NativeService::NtOpenSemaphore, 132),
            (NativeService::NtQuerySemaphore, 177),
            (NativeService::NtReleaseSemaphore, 197),
        ],
    );
    for (service, ssn, argc) in [
        (NativeService::NtCreateSemaphore, 53, (5, 5)),
        (NativeService::NtOpenSemaphore, 132, (3, 3)),
        (NativeService::NtQuerySemaphore, 177, (5, 5)),
        (NativeService::NtReleaseSemaphore, 197, (3, 3)),
    ] {
        assert_eq!(table.lookup(ssn).unwrap().service, service);
        assert_eq!(service.arg_count(), argc);
    }
}

#[test]
fn mutant_family_uses_native_numbers_and_argument_contracts() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[
            (NativeService::NtCreateMutant, 45),
            (NativeService::NtOpenMutant, 126),
            (NativeService::NtQueryMutant, 169),
            (NativeService::NtReleaseMutant, 196),
        ],
    );
    for (service, ssn, argc) in [
        (NativeService::NtCreateMutant, 45, (4, 4)),
        (NativeService::NtOpenMutant, 126, (3, 3)),
        (NativeService::NtQueryMutant, 169, (5, 5)),
        (NativeService::NtReleaseMutant, 196, (2, 2)),
    ] {
        assert_eq!(table.lookup(ssn).unwrap().service, service);
        assert_eq!(service.arg_count(), argc);
    }
}

#[test]
fn timer_query_uses_native_number_and_argument_contract() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtQueryTimer, 183)],
    );
    assert_eq!(
        table.lookup(183).map(|entry| entry.service),
        Some(NativeService::NtQueryTimer)
    );
    assert_eq!(NativeService::NtQueryTimer.arg_count(), (5, 5));
}

#[test]
fn io_completion_family_registers_at_reactos_numbers() {
    let pairs = [
        (NativeService::NtCreateIoCompletion, 40u32),
        (NativeService::NtOpenIoCompletion, 123),
        (NativeService::NtQueryIoCompletion, 166),
        (NativeService::NtRemoveIoCompletion, 198),
        (NativeService::NtSetIoCompletion, 241),
    ];
    let table = NativeServiceTable::from_numbers(UserlandAbiProfile::Windows7, &pairs);
    for (service, ssn) in pairs {
        assert_eq!(table.lookup(ssn).unwrap().service, service);
    }
    assert_eq!(NativeService::NtCreateIoCompletion.arg_count(), (4, 4));
    assert_eq!(NativeService::NtOpenIoCompletion.arg_count(), (3, 3));
    assert_eq!(NativeService::NtQueryIoCompletion.arg_count(), (5, 5));
    assert_eq!(NativeService::NtRemoveIoCompletion.arg_count(), (5, 5));
    assert_eq!(NativeService::NtSetIoCompletion.arg_count(), (5, 5));
}

#[test]
fn group_b2_out_writing_query_services_register() {
    // Group B2: out-writing query services register at their real Win7 SSNs; the executive drains
    // their queued out-writes after dispatch. QueryVolumeInformationFile reads a stack arg5.
    let pairs = [
        (NativeService::NtQuerySystemTime, 182u32),
        (NativeService::NtSetSystemTime, 251),
        (NativeService::NtQueryPerformanceCounter, 173),
        (NativeService::NtQueryVolumeInformationFile, 187),
    ];
    let t = NativeServiceTable::from_numbers(UserlandAbiProfile::Windows7, &pairs);
    assert_eq!(t.len(), pairs.len());
    for (svc, num) in pairs {
        assert_eq!(t.lookup(num).unwrap().service, svc);
    }
    assert_eq!(NativeService::NtQuerySystemTime.arg_count(), (1, 1));
    assert_eq!(NativeService::NtSetSystemTime.arg_count(), (2, 2));
    assert_eq!(NativeService::NtQueryPerformanceCounter.arg_count(), (2, 2));
    assert_eq!(
        NativeService::NtQueryVolumeInformationFile.arg_count(),
        (5, 5)
    );
}

#[test]
fn set_information_debug_object_uses_its_canonical_service_contract() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtSetInformationDebugObject, 232)],
    );
    let entry = table.lookup(232).unwrap();
    assert_eq!(entry.service, NativeService::NtSetInformationDebugObject);
    assert_eq!((entry.min_args, entry.max_args), (5, 5));
    assert_eq!(
        table.number_of(NativeService::NtSetInformationDebugObject),
        Some(232)
    );
}

#[test]
fn get_device_power_state_uses_its_canonical_service_contract() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtGetDevicePowerState, 90)],
    );
    let entry = table.lookup(90).unwrap();
    assert_eq!(entry.service, NativeService::NtGetDevicePowerState);
    assert_eq!((entry.min_args, entry.max_args), (2, 2));
    assert_eq!(
        table.number_of(NativeService::NtGetDevicePowerState),
        Some(90)
    );
}

#[test]
fn set_thread_execution_state_uses_its_canonical_service_contract() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtSetThreadExecutionState, 252)],
    );
    let entry = table.lookup(252).unwrap();
    assert_eq!(entry.service, NativeService::NtSetThreadExecutionState);
    assert_eq!((entry.min_args, entry.max_args), (2, 2));
    assert_eq!(
        table.number_of(NativeService::NtSetThreadExecutionState),
        Some(252)
    );
    assert!(NativeService::ALL.contains(&NativeService::NtQueryKey));
}

#[test]
fn request_wakeup_latency_uses_its_canonical_service_contract() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtRequestWakeupLatency, 209)],
    );
    let entry = table.lookup(209).unwrap();
    assert_eq!(entry.service, NativeService::NtRequestWakeupLatency);
    assert_eq!((entry.min_args, entry.max_args), (1, 1));
    assert_eq!(
        table.number_of(NativeService::NtRequestWakeupLatency),
        Some(209)
    );
}

#[test]
fn job_object_family_uses_its_canonical_service_contracts() {
    let services = [
        (NativeService::NtAssignProcessToJobObject, 21, 2),
        (NativeService::NtCreateJobObject, 41, 3),
        (NativeService::NtCreateJobSet, 42, 3),
        (NativeService::NtIsProcessInJob, 98, 2),
        (NativeService::NtOpenJobObject, 124, 3),
        (NativeService::NtQueryInformationJobObject, 159, 5),
        (NativeService::NtSetInformationJobObject, 234, 4),
        (NativeService::NtTerminateJobObject, 265, 2),
    ];
    let numbered: alloc::vec::Vec<_> = services
        .iter()
        .map(|(service, number, _)| (*service, *number))
        .collect();
    let table = NativeServiceTable::from_numbers(UserlandAbiProfile::Windows7, &numbered);
    for (service, number, arguments) in services {
        let entry = table.lookup(number).unwrap();
        assert_eq!(entry.service, service);
        assert_eq!((entry.min_args, entry.max_args), (arguments, arguments));
        assert_eq!(table.number_of(service), Some(number));
    }
}

#[test]
fn set_default_hard_error_port_uses_its_canonical_service_contract() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtSetDefaultHardErrorPort, 223)],
    );
    let entry = table.lookup(223).unwrap();
    assert_eq!(entry.service, NativeService::NtSetDefaultHardErrorPort);
    assert_eq!((entry.min_args, entry.max_args), (1, 1));
    assert_eq!(
        table.number_of(NativeService::NtSetDefaultHardErrorPort),
        Some(223)
    );
}

#[test]
fn delay_execution_registers_with_native_abi() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtDelayExecution, 61)],
    );
    assert_eq!(
        table.lookup(61).unwrap().service,
        NativeService::NtDelayExecution
    );
    assert_eq!(NativeService::NtDelayExecution.arg_count(), (2, 2));
}

#[test]
fn remaining_direct_ntdll_import_services_register() {
    // These are the remaining direct native imports in the hosted ReactOS image set after the
    // non-syscall ntdll exports are resolved. Registering them makes the export stubs route through
    // the executive with explicit backend policy instead of import-time failure.
    let pairs = [
        (NativeService::NtGetPlugPlayEvent, 91u32),
        (NativeService::NtOpenEventPair, 121),
        (NativeService::NtPlugPlayControl, 138),
        (NativeService::NtResumeProcess, 213),
        (NativeService::NtSetSystemPowerState, 250),
        (NativeService::NtInitiatePowerAction, 97),
        (NativeService::NtShutdownSystem, 258),
        (NativeService::NtSetUuidSeed, 255),
        (NativeService::NtSuspendProcess, 262),
    ];
    let table = NativeServiceTable::from_numbers(UserlandAbiProfile::Windows7, &pairs);
    assert_eq!(table.len(), pairs.len());
    for (service, ssn) in pairs {
        assert_eq!(table.lookup(ssn).unwrap().service, service);
        assert_eq!(table.number_of(service), Some(ssn));
    }
    assert_eq!(NativeService::NtGetPlugPlayEvent.arg_count(), (4, 4));
    assert_eq!(NativeService::NtOpenEventPair.arg_count(), (3, 3));
    assert_eq!(NativeService::NtPlugPlayControl.arg_count(), (3, 3));
    assert_eq!(NativeService::NtResumeProcess.arg_count(), (1, 1));
    assert_eq!(NativeService::NtSetSystemPowerState.arg_count(), (3, 3));
    assert_eq!(NativeService::NtInitiatePowerAction.arg_count(), (4, 4));
    assert_eq!(NativeService::NtShutdownSystem.arg_count(), (1, 1));
    assert_eq!(NativeService::NtSetUuidSeed.arg_count(), (1, 1));
    assert_eq!(NativeService::NtSuspendProcess.arg_count(), (1, 1));
}

#[test]
fn group_b_query_and_namespace_services_register() {
    // Group B1: query + object-namespace services register at their real Win7 SSNs with the
    // arg bounds the executive's table dispatch relies on (QueryVirtualMemory reads a stack arg6).
    let pairs = [
        (NativeService::NtQueryVirtualMemory, 186u32),
        (NativeService::NtQueryInformationToken, 163),
        (NativeService::NtQueryObject, 170),
        (NativeService::NtWaitForSingleObject, 281),
        (NativeService::NtOpenDirectoryObject, 119),
        (NativeService::NtCreateDirectoryObject, 36),
        (NativeService::NtCreateSymbolicLinkObject, 54),
        (NativeService::NtOpenSymbolicLinkObject, 133),
        (NativeService::NtQuerySymbolicLinkObject, 178),
    ];
    let t = NativeServiceTable::from_numbers(UserlandAbiProfile::Windows7, &pairs);
    assert_eq!(t.len(), pairs.len());
    for (svc, num) in pairs {
        assert_eq!(t.lookup(num).unwrap().service, svc);
    }
    assert_eq!(NativeService::NtQueryVirtualMemory.arg_count(), (6, 6));
    assert_eq!(NativeService::NtQueryInformationToken.arg_count(), (5, 5));
    assert_eq!(NativeService::NtQueryObject.arg_count(), (5, 5));
    assert_eq!(NativeService::NtWaitForSingleObject.arg_count(), (3, 3));
    assert_eq!(NativeService::NtOpenDirectoryObject.arg_count(), (3, 3));
}

#[test]
fn signal_and_wait_uses_its_canonical_service_contract() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtSignalAndWaitForSingleObject, 259)],
    );
    let entry = table.lookup(259).unwrap();
    assert_eq!(entry.service, NativeService::NtSignalAndWaitForSingleObject);
    assert_eq!(entry.min_args, 4);
    assert_eq!(entry.max_args, 4);
    assert_eq!(
        NativeService::NtSignalAndWaitForSingleObject.name(),
        "NtSignalAndWaitForSingleObject"
    );
}

#[test]
fn device_io_control_uses_its_canonical_service_contract() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtDeviceIoControlFile, 69)],
    );
    let entry = table.lookup(69).unwrap();
    assert_eq!(entry.service, NativeService::NtDeviceIoControlFile);
    assert_eq!(entry.min_args, 10);
    assert_eq!(entry.max_args, 10);
}

#[test]
fn wait_for_multiple_objects_uses_its_canonical_service_contract() {
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtWaitForMultipleObjects, 280)],
    );
    let entry = table.lookup(280).unwrap();
    assert_eq!(entry.service, NativeService::NtWaitForMultipleObjects);
    assert_eq!(entry.min_args, 5);
    assert_eq!(entry.max_args, 5);
    assert_eq!(
        NativeService::NtWaitForMultipleObjects.name(),
        "NtWaitForMultipleObjects"
    );
}

#[test]
fn migrated_services_dispatch_and_validate() {
    // Register on a test dispatcher and prove: (a) a bad arg count is rejected before the handler,
    // (b) a good call reaches the handler with the previous mode set.
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtDisplayString, 70)],
    );
    let d = NativeSyscallDispatcher::new(table);
    let mut ks = services();
    // NtDisplayString needs exactly 1 arg.
    let bad = d.dispatch(70, &[], &origin(ProcessorMode::UserMode), &mut ks);
    assert_eq!(bad.status, STATUS_INVALID_PARAMETER);
    assert!(ks.last_mode.is_none()); // handler never ran
    let ok = d.dispatch(70, &[0x1234], &origin(ProcessorMode::UserMode), &mut ks);
    // KernelServices' catch-all returns NOT_IMPLEMENTED — the point is it REACHED the handler
    // (mode captured) after passing validation, i.e. dispatch is table-driven, not a ladder.
    assert_eq!(ok.status, STATUS_NOT_IMPLEMENTED);
    assert_eq!(ks.last_mode, Some(ProcessorMode::UserMode));
}

#[test]
fn terminate_thread_uses_two_argument_native_abi() {
    assert_eq!(NativeService::NtTerminateThread.arg_count(), (2, 2));
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtTerminateThread, 267)],
    );
    let entry = table.lookup(267).unwrap();
    assert_eq!((entry.min_args, entry.max_args), (2, 2));
}

#[test]
fn queue_apc_thread_registers_with_native_abi() {
    assert_eq!(NativeService::NtQueueApcThread.name(), "NtQueueApcThread");
    assert_eq!(NativeService::NtQueueApcThread.arg_count(), (5, 5));
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtQueueApcThread, 188)],
    );
    let entry = table.lookup(188).unwrap();
    assert_eq!(entry.service, NativeService::NtQueueApcThread);
    assert_eq!(table.number_of(NativeService::NtQueueApcThread), Some(188));
    assert_eq!((entry.min_args, entry.max_args), (5, 5));
}

#[test]
fn user_probe_copyin_ranges() {
    let mut p = UserProbe::new();
    p.add_range(0x1_0000, 0x1000, false); // read-only
    p.add_range(0x2_0000, 0x1000, true); // read-write
    assert!(p.probe_for_read(0x1_0000, 0x800).is_ok());
    assert_eq!(
        p.probe_for_write(0x1_0000, 0x10),
        Err(STATUS_ACCESS_VIOLATION)
    ); // ro range
    assert!(p.probe_for_write(0x2_0000, 0x1000).is_ok());
    assert_eq!(
        p.probe_for_read(0x1_0FF0, 0x100),
        Err(STATUS_ACCESS_VIOLATION)
    ); // crosses end
    assert_eq!(p.probe_for_read(0x9_0000, 1), Err(STATUS_ACCESS_VIOLATION)); // unmapped
}

#[test]
fn create_token_is_the_thirteen_argument_service_and_dispatch_preserves_every_slot() {
    // The ABI table's arity IS what the executive's marshaller uses to decide how many slots to
    // read off the CALLER'S STACK ([rsp+0x28 + 8*i] for i >= 4). A wrong arity here is a silently
    // truncated `NtCreateToken`: args 5..13 are exactly the six structure pointers plus the LUID,
    // the expiration time and the token source.
    assert_eq!(NativeService::NtCreateToken.name(), "NtCreateToken");
    assert_eq!(NativeService::NtCreateToken.arg_count(), (13, 13));
    assert_eq!(nt_syscall_abi::exact_argc_of("NtCreateToken"), Some(13));
    assert_eq!(nt_syscall_abi::ssn_of("NtCreateToken"), Some(57));

    struct Capture(Vec<u64>);
    impl NativeSyscallHandler for Capture {
        fn handle(&mut self, _: &NativeCallContext, args: &[u64], _: &mut Vec<u8>) -> u32 {
            self.0.extend_from_slice(args);
            STATUS_SUCCESS
        }
    }

    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(NativeService::NtCreateToken, 57)],
    );
    let dispatcher = NativeSyscallDispatcher::new(table);
    let args: [u64; 13] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
    let mut capture = Capture(Vec::new());
    let result = dispatcher.dispatch(57, &args, &origin(ProcessorMode::UserMode), &mut capture);
    assert_eq!(result.status, STATUS_SUCCESS);
    assert_eq!(capture.0, args);

    // A SHORT argument vector (a failed client-stack copy-in) never reaches the handler: the
    // dispatcher rejects it on the arity bound.
    let mut capture = Capture(Vec::new());
    let short = dispatcher.dispatch(
        57,
        &args[..9],
        &origin(ProcessorMode::UserMode),
        &mut capture,
    );
    assert_eq!(short.status, STATUS_INVALID_PARAMETER);
    assert!(capture.0.is_empty());
}
