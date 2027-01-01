//! Services ntdll numbers past its shared table are native contracts at the numbers ntdll issues.

use nt_syscall::{NativeService, NativeServiceTable, UserlandAbiProfile};

#[test]
fn extended_services_route_at_the_numbers_ntdll_issues() {
    let services = [
        (NativeService::NtAlertMultipleThreadByThreadId, 0x403, 4),
        (NativeService::NtAlertResumeThread, 0x404, 2),
        (NativeService::NtAlertThread, 0x405, 1),
        (NativeService::NtAllocateReserveObject, 0x407, 3),
        (NativeService::NtCreatePrivateNamespace, 0x303, 4),
        (NativeService::NtDeletePrivateNamespace, 0x305, 1),
        (NativeService::NtOpenPrivateNamespace, 0x307, 4),
        (NativeService::NtContinueEx, 0x427, 2),
        (NativeService::NtQueueApcThreadEx, 0x47a, 6),
        (NativeService::NtQueueApcThreadEx2, 0x47b, 7),
        (NativeService::NtSetIoCompletionEx, 0x49b, 6),
        (NativeService::NtAccessCheckAndAuditAlarm, 2, 11),
        (NativeService::NtCloseObjectAuditAlarm, 28, 3),
        (NativeService::NtDeleteObjectAuditAlarm, 67, 3),
        (NativeService::NtOpenObjectAuditAlarm, 127, 12),
        (NativeService::NtPrivilegeObjectAuditAlarm, 141, 6),
        (NativeService::NtPrivilegedServiceAuditAlarm, 142, 5),
        (NativeService::NtReadRequestData, 0x47d, 6),
        (NativeService::NtReplyWaitReceivePortEx, 0x486, 5),
        (NativeService::NtWriteRequestData, 0x4b3, 6),
        (
            NativeService::NtConvertBetweenAuxiliaryCounterAndPerformanceCounter,
            0x428,
            4,
        ),
        (NativeService::NtQueryIntervalProfile, 0x470, 2),
        (NativeService::NtQueryLicenseValue, 0x471, 5),
        (NativeService::NtApphelpCacheControl, 19, 2),
        (NativeService::NtSystemDebugControl, 0x4a5, 6),
        (NativeService::NtQuerySystemEnvironmentValue, 0x476, 4),
        (NativeService::NtSetSystemEnvironmentValue, 0x49f, 2),
        (NativeService::NtSetLdtEntries, 0x49c, 4),
        (NativeService::NtCreateLowBoxToken, 0x302, 9),
        (NativeService::NtSetEventBoostPriority, 0x491, 1),
        (NativeService::NtSetIntervalProfile, 0x49a, 2),
        (NativeService::NtAreMappedFilesTheSame, 0x41d, 2),
        (NativeService::NtCompareTokens, 0x425, 3),
        (NativeService::NtQueryDirectoryFileEx, 0x467, 10),
        (NativeService::NtNotifyChangeDirectoryFileEx, 0x454, 10),
        (NativeService::NtQueryMultipleValueKey, 0x472, 6),
        (NativeService::NtSetInformationKey, 0x495, 4),
        (NativeService::NtCreateSectionEx, 0x42e, 9),
        (NativeService::NtMapViewOfSectionEx, 0x451, 9),
        (NativeService::NtUnmapViewOfSectionEx, 0x4a9, 3),
        (NativeService::NtFlushBuffersFileEx, 0x440, 5),
        (NativeService::NtFlushProcessWriteBuffers, 0x442, 0),
        (NativeService::NtWaitForMultipleObjects32, 0x4ae, 5),
        (NativeService::NtGetWriteWatch, 92, 7),
        (NativeService::NtResetWriteWatch, 211, 3),
        (NativeService::NtReadFileScatter, 192, 9),
        (NativeService::NtWriteFileGather, 285, 9),
    ];
    let pairs = services.map(|(service, number, _)| (service, number));
    let table = NativeServiceTable::from_numbers(UserlandAbiProfile::Windows7, &pairs);
    for (service, number, arguments) in services {
        assert_eq!(nt_syscall_abi::ssn_of(service.name()), Some(number));
        assert_eq!(table.lookup(number).unwrap().service, service);
        assert_eq!(service.arg_count(), (arguments, arguments));
        assert!(NativeService::ALL.contains(&service));
    }
}
