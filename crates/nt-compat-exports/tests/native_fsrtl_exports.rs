//! #1300: file system filters import these exports. A missing one keeps the driver from loading.

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const ECP: &str = include_str!("../../../components/ntos-executive/src/hosted_driver_fsrtl_ecp.rs");
const STACK: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_device_stack.rs");
const CONTEXT: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_fsrtl_context.rs");

/// The modules that bind these groups, each through its own `bind`.
const MODULES: &[(&str, &str)] = &[
    ("hosted_driver_fsrtl_ecp", ECP),
    ("hosted_driver_fsrtl_context", CONTEXT),
    (
        "hosted_driver_volume_guid",
        include_str!("../../../components/ntos-executive/src/hosted_driver_volume_guid.rs"),
    ),
    (
        "hosted_driver_disk_accounting",
        include_str!("../../../components/ntos-executive/src/hosted_driver_disk_accounting.rs"),
    ),
    (
        "hosted_driver_stack_overflow",
        include_str!("../../../components/ntos-executive/src/hosted_driver_stack_overflow.rs"),
    ),
    (
        "hosted_driver_rtl_bitmap",
        include_str!("../../../components/ntos-executive/src/hosted_driver_rtl_bitmap.rs"),
    ),
    (
        "hosted_driver_rtl_strings",
        include_str!("../../../components/ntos-executive/src/hosted_driver_rtl_strings.rs"),
    ),
    (
        "hosted_driver_oem_exports",
        include_str!("../../../components/ntos-executive/src/hosted_driver_oem_exports.rs"),
    ),
    ("hosted_driver_device_stack", STACK),
    (
        "hosted_driver_file_lock",
        include_str!("../../../components/ntos-executive/src/hosted_driver_file_lock.rs"),
    ),
    (
        "hosted_driver_associated_irp",
        include_str!("../../../components/ntos-executive/src/hosted_driver_associated_irp.rs"),
    ),
    (
        "hosted_driver_removable_media",
        include_str!("../../../components/ntos-executive/src/hosted_driver_removable_media.rs"),
    ),
    (
        "hosted_driver_oplock",
        include_str!("../../../components/ntos-executive/src/hosted_driver_oplock.rs"),
    ),
    (
        "hosted_driver_fs_support",
        include_str!("../../../components/ntos-executive/src/hosted_driver_fs_support.rs"),
    ),
    (
        "hosted_driver_section_use",
        include_str!("../../../components/ntos-executive/src/hosted_driver_section_use.rs"),
    ),
    (
        "hosted_driver_cache",
        include_str!("../../../components/ntos-executive/src/hosted_driver_cache.rs"),
    ),
    (
        "hosted_driver_cache_map",
        include_str!("../../../components/ntos-executive/src/hosted_driver_cache_map.rs"),
    ),
    (
        "hosted_driver_cache_control",
        include_str!("../../../components/ntos-executive/src/hosted_driver_cache_control.rs"),
    ),
    (
        "hosted_driver_cache_mdl",
        include_str!("../../../components/ntos-executive/src/hosted_driver_cache_mdl.rs"),
    ),
    (
        "hosted_driver_fast_io",
        include_str!("../../../components/ntos-executive/src/hosted_driver_fast_io.rs"),
    ),
    (
        "hosted_driver_extent_map",
        include_str!("../../../components/ntos-executive/src/hosted_driver_extent_map.rs"),
    ),
    (
        "hosted_driver_fsrtl_name",
        include_str!("../../../components/ntos-executive/src/hosted_driver_fsrtl_name.rs"),
    ),
    (
        "hosted_driver_fsrtl_notify",
        include_str!("../../../components/ntos-executive/src/hosted_driver_fsrtl_notify.rs"),
    ),
    (
        "hosted_driver_fsrtl_tunnel",
        include_str!("../../../components/ntos-executive/src/hosted_driver_fsrtl_tunnel.rs"),
    ),
    (
        "hosted_driver_top_level_irp",
        include_str!("../../../components/ntos-executive/src/hosted_driver_top_level_irp.rs"),
    ),
    (
        "hosted_driver_transactions",
        include_str!("../../../components/ntos-executive/src/hosted_driver_transactions.rs"),
    ),
    (
        "hosted_driver_object_handle",
        include_str!("../../../components/ntos-executive/src/hosted_driver_object_handle.rs"),
    ),
    (
        "hosted_driver_fsrtl_filter",
        include_str!("../../../components/ntos-executive/src/hosted_driver_fsrtl_filter.rs"),
    ),
    (
        "hosted_driver_fs_change",
        include_str!("../../../components/ntos-executive/src/hosted_driver_fs_change.rs"),
    ),
    (
        "hosted_driver_requestor_session",
        include_str!("../../../components/ntos-executive/src/hosted_driver_requestor_session.rs"),
    ),
    (
        "hosted_driver_named_objects",
        include_str!("../../../components/ntos-executive/src/hosted_driver_named_objects.rs"),
    ),
];

/// What the shipped `fltmgr.sys` imports from these groups, and what file systems do.
const IMPORTED: &[&str] = &[
    "RtlEqualSid",
    "RtlFindFirstRunClear",
    "RtlRandomEx",
    "RtlSelfRelativeToAbsoluteSD",
    "RtlValidRelativeSecurityDescriptor",
    "SeQueryInformationToken",
    "ExInitializeZone",
    "IoAttachDeviceByPointer",
    "IoGetAttachedDevice",
    "MmIsNonPagedSystemAddressValid",
    "MmIsThisAnNtAsSystem",
    "RtlSecondsSince1970ToTime",
    "RtlTimeToSecondsSince1970",
    "IoVolumeDeviceToGuid",
    "IoVolumeDeviceToGuidPath",
    "SeFilterToken",
    "ZwDeviceIoControlFile",
    "SePrivilegeCheck",
    "PsGetThreadProcess",
    "FsRtlAllocatePoolWithQuotaTag",
    "FsRtlAreVolumeStartupApplicationsComplete",
    "FsRtlBalanceReads",
    "FsRtlPostPagingFileStackOverflow",
    "FsRtlPostStackOverflow",
    "FsRtlUpdateDiskCounters",
    "IoIsSystemThread",
    "IoRaiseInformationalHardError",
    "IoRetrievePriorityInfo",
    "KeExpandKernelStackAndCalloutEx",
    "PsIsDiskCountersEnabled",
    "PsUpdateDiskCounters",
    "RtlAreBitsSet",
    "RtlDowncaseUnicodeString",
    "RtlEqualString",
    "RtlFindLongestRunClear",
    "RtlFindNextForwardRunClear",
    "RtlOemStringToUnicodeString",
    "RtlUpcaseUnicodeStringToCountedOemString",
    "RtlUpperString",
    "RtlxOemStringToUnicodeSize",
    "RtlxUnicodeStringToOemSize",
    "FsRtlDismountComplete",
    "FsRtlGetSectorSizeInformation",
    "IoGetDeviceToVerify",
    "IoGetStackLimits",
    "IoMakeAssociatedIrp",
    "IoRaiseHardError",
    "IoSetDeviceToVerify",
    "IoVerifyVolume",
    "MmQuerySystemSize",
    "CcCoherencyFlushAndPurgeCache",
    "CcCopyReadEx",
    "CcCopyWriteEx",
    "CcDeferWrite",
    "CcGetFileObjectFromBcb",
    "CcIsThereDirtyData",
    "CcPinMappedData",
    "CcPinRead",
    "CcPreparePinWrite",
    "CcRepinBcb",
    "CcSetBcbOwnerPointer",
    "CcSetAdditionalCacheAttributes",
    "CcSetAdditionalCacheAttributesEx",
    "CcSetDirtyPinnedData",
    "CcUnpinData",
    "CcUnpinDataForThread",
    "CcUnpinRepinnedBcb",
    "CcWaitForCurrentLazyWriterActivity",
    "FsRtlCheckOplock",
    "FsRtlCheckOplockEx",
    "FsRtlCurrentOplockH",
    "FsRtlOplockBreakH",
    "FsRtlOplockIsSharedRequest",
    "FsRtlCurrentBatchOplock",
    "FsRtlInitializeOplock",
    "FsRtlOplockFsctrl",
    "FsRtlOplockIsFastIoPossible",
    "FsRtlUninitializeOplock",
    "CcCanIWrite",
    "CcFlushCache",
    "CcMdlReadComplete",
    "CcMdlWriteAbort",
    "CcPurgeCacheSection",
    "CcSetFileSizes",
    "CcSetReadAheadGranularity",
    "CcUninitializeCacheMap",
    "ExInitializePushLock",
    "ExLocalTimeToSystemTime",
    "ExSystemTimeToLocalTime",
    "MmSizeOfMdl",
    "RtlFindLeastSignificantBit",
    "RtlTimeFieldsToTime",
    "FsRtlAcknowledgeEcp",
    "FsRtlAddLargeMcbEntry",
    "FsRtlAddToTunnelCache",
    "FsRtlAllocateExtraCreateParameter",
    "FsRtlAllocateExtraCreateParameterFromLookasideList",
    "FsRtlAllocateExtraCreateParameterList",
    "FsRtlAllocateFileLock",
    "FsRtlAreNamesEqual",
    "FsRtlAreThereCurrentOrInProgressFileLocks",
    "FsRtlAreThereWaitingFileLocks",
    "FsRtlCancellableWaitForMultipleObjects",
    "FsRtlCheckLockForOplockRequest",
    "FsRtlCheckLockForReadAccess",
    "FsRtlCheckLockForWriteAccess",
    "FsRtlCopyRead",
    "FsRtlCopyWrite",
    "FsRtlCreateSectionForDataScan",
    "FsRtlDeleteExtraCreateParameterLookasideList",
    "FsRtlDeleteKeyFromTunnelCache",
    "FsRtlDeleteTunnelCache",
    "FsRtlDissectName",
    "FsRtlDoesNameContainWildCards",
    "FsRtlFastCheckLockForRead",
    "FsRtlFastCheckLockForWrite",
    "FsRtlFastUnlockAll",
    "FsRtlFastUnlockAllByKey",
    "FsRtlFastUnlockSingle",
    "FsRtlFindExtraCreateParameter",
    "FsRtlFindInTunnelCache",
    "FsRtlFreeExtraCreateParameter",
    "FsRtlFreeExtraCreateParameterList",
    "FsRtlFreeFileLock",
    "FsRtlGetEcpListFromIrp",
    "FsRtlGetNextExtraCreateParameter",
    "FsRtlGetNextFileLock",
    "FsRtlGetNextLargeMcbEntry",
    "FsRtlInitExtraCreateParameterLookasideList",
    "FsRtlInitializeFileLock",
    "FsRtlInitializeLargeMcb",
    "FsRtlInitializeTunnelCache",
    "FsRtlInsertExtraCreateParameter",
    "FsRtlInsertPerFileContext",
    "FsRtlInsertPerFileObjectContext",
    "FsRtlInsertPerStreamContext",
    "FsRtlIsEcpAcknowledged",
    "FsRtlIsEcpFromUserMode",
    "FsRtlIsFatDbcsLegal",
    "FsRtlIsDbcsInExpression",
    "FsRtlIsNameInExpression",
    "FsRtlIsNtstatusExpected",
    "FsRtlIsTotalDeviceFailure",
    "FsRtlLegalAnsiCharacterArray",
    "FsRtlLookupLargeMcbEntry",
    "FsRtlLookupLastLargeMcbEntryAndIndex",
    "FsRtlLookupPerFileContext",
    "FsRtlLookupPerFileObjectContext",
    "FsRtlLookupPerStreamContextInternal",
    "FsRtlMdlReadCompleteDev",
    "FsRtlMdlReadDev",
    "FsRtlMdlWriteCompleteDev",
    "FsRtlNormalizeNtstatus",
    "FsRtlNotifyCleanup",
    "FsRtlNotifyCleanupAll",
    "FsRtlNotifyFilterChangeDirectory",
    "FsRtlNotifyFilterReportChange",
    "FsRtlNotifyFullChangeDirectory",
    "FsRtlNotifyFullReportChange",
    "FsRtlNotifyInitializeSync",
    "FsRtlNotifyUninitializeSync",
    "FsRtlNotifyVolumeEvent",
    "FsRtlNumberOfRunsInLargeMcb",
    "FsRtlPrepareMdlWriteDev",
    "FsRtlPrepareToReuseEcp",
    "FsRtlPrivateLock",
    "FsRtlProcessFileLock",
    "FsRtlRegisterFileSystemFilterCallbacks",
    "FsRtlRemoveExtraCreateParameter",
    "FsRtlRemoveLargeMcbEntry",
    "FsRtlRemovePerFileObjectContext",
    "FsRtlSetEcpListIntoIrp",
    "FsRtlTruncateLargeMcb",
    "FsRtlUninitializeFileLock",
    "FsRtlUninitializeLargeMcb",
    "IoAcquireVpbSpinLock",
    "IoBuildAsynchronousFsdRequest",
    "IoCheckEaBufferValidity",
    "IoCreateFileEx",
    "IoGetBaseFileSystemDeviceObject",
    "IoGetDeviceAttachmentBaseRef",
    "IoGetDiskDeviceObject",
    "IoGetLowerDeviceObject",
    "IoGetRequestorSessionId",
    "IoGetTopLevelIrp",
    "IoIsOperationSynchronous",
    "IoRegisterFsRegistrationChange",
    "IoReleaseVpbSpinLock",
    "IoUnregisterFsRegistrationChange",
    "MmCanFileBeTruncated",
    "MmFlushImageSection",
    "MmGetSystemRoutineAddress",
    "MmHighestUserAddress",
    "MmPrefetchPages",
    "ObCloseHandle",
    "ObDereferenceObjectDeferDelete",
    "ObGetObjectSecurity",
    "ObReferenceObjectByName",
    "ObReleaseObjectSecurity",
    "RtlDecompressBuffer",
    "RtlGenerate8dot3Name",
    "RtlGetDaclSecurityDescriptor",
    "RtlGetGroupSecurityDescriptor",
    "RtlGetOwnerSecurityDescriptor",
    "RtlGetSaclSecurityDescriptor",
    "RtlLengthSecurityDescriptor",
    "RtlNumberOfClearBits",
    "SeAssignSecurityEx",
    "SeCaptureSubjectContext",
    "SeDeassignSecurity",
    "SeReleaseSubjectContext",
    "SeSinglePrivilegeCheck",
    "TmCommitComplete",
    "TmCreateEnlistment",
    "TmEnableCallbacks",
    "TmEnlistmentObjectType",
    "TmPrePrepareComplete",
    "TmPrepareComplete",
    "TmResourceManagerObjectType",
    "TmRollbackComplete",
    "TmRollbackEnlistment",
    "ZwCreateResourceManager",
    "ZwCreateTransactionManager",
];

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| panic!("{signature} exists"));
    let body = &source[start..];
    &body[..body.find("\n}\n").expect("function ends at column zero")]
}

#[test]
fn each_import_is_bound_once() {
    for (module, _) in MODULES {
        assert_eq!(LAUNCH.matches(&format!("{module}::bind(reg);")).count(), 1, "{module}");
    }
    for name in IMPORTED {
        let quoted = format!("\"{name}\"");
        let bound = LAUNCH.matches(&quoted).count()
            + MODULES.iter().map(|(_, source)| source.matches(&quoted).count()).sum::<usize>();
        assert_eq!(bound, 1, "{name}");
    }
}

/// A raise is an entry of the support image, where a walk can begin.
#[test]
fn a_driver_raises_its_own_record_through_the_support_image() {
    assert!(nt_unwind::seh_linkage_image::KERNEL_EXPORTS.contains(&"RtlRaiseException"));
    assert!(!LAUNCH.contains("\"RtlRaiseException\""));
}

/// A create that cannot honour the driver's context must not open anything.
#[test]
fn a_create_context_is_refused_before_the_open() {
    let source =
        include_str!("../../../components/ntos-executive/src/hosted_io_create_file_adapter.rs");
    let create = body(source, "unsafe extern \"win64\" fn s_io_create_file_ex(");
    assert!(create.find("return STATUS_NOT_SUPPORTED").unwrap()
        < create.find("s_io_create_file(\n").unwrap());
}

/// The free callbacks belong to the driver and may take the same lock again.
#[test]
fn a_drivers_callback_runs_after_its_context_left_the_list() {
    let free_all = body(CONTEXT, "unsafe fn free_all(");
    assert!(free_all.contains("while let Some(context) = take()"));
    assert!(!free_all.contains("locked("));
    let free = body(ECP, "unsafe extern \"win64\" fn free(");
    assert!(free.find("ecp::release(context)").unwrap() < free.find("call_hosted_pe(").unwrap());
}

#[test]
fn only_a_create_irp_takes_a_parameter_list_and_only_one() {
    let set = body(ECP, "unsafe extern \"win64\" fn list_into_irp(");
    assert!(set.contains("!is_create(irp) || !ecp::is_list(list) || read_unaligned(slot) != 0"));
    assert!(body(ECP, "unsafe fn is_create(").contains("major::IRP_MJ_CREATE"));
}

/// A transaction call must not look as if it worked.
#[test]
fn no_transaction_call_succeeds() {
    let transactions = MODULES.iter().find(|(name, _)| name.ends_with("transactions")).unwrap().1;
    assert!(!transactions.contains("STATUS_SUCCESS"));
    assert_eq!(transactions.matches("    STATUS_NOT_SUPPORTED\n").count(), 2);
}

/// Offsets of the x64 structures in wdm.h and in the NDK's `EXTENDED_DEVOBJ_EXTENSION`.
#[test]
fn a_volumes_disk_comes_from_the_device_object_extension() {
    for offset in ["DEVICE_OBJECT_EXTENSION: u64 = 0x138", "DEVOBJ_EXTENSION_VPB: u64 = 0x48"] {
        assert!(STACK.contains(offset), "{offset}");
    }
    let disk = body(STACK, "unsafe extern \"win64\" fn disk(");
    let dismounted = disk.find("return STATUS_VOLUME_DISMOUNTED").unwrap();
    assert!(dismounted < disk.find("s_obf_reference_object(real)").unwrap());
}
