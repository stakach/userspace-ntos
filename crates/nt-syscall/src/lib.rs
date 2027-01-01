//! # `nt-syscall` — native syscall dispatcher + userland ABI
//!
//! The kernel entry the official `ntdll.dll` reaches through (spec: NT Native Syscall + Official
//! Userland ABI): a per-[`UserlandAbiProfile`] [`NativeServiceTable`] mapping syscall numbers to
//! `Nt*` [`NativeService`]s, a [`NativeCallContext`], the [`SyscallRegisterAbi`] descriptor, a
//! [`NativeSyscallHandler`] trait the kernel-services layer implements, and a
//! [`NativeSyscallDispatcher`] that validates the service number + argument count, sets
//! `PreviousMode` (`Nt*` = `UserMode` / `Zw*` = `KernelMode`, spec §8.4), routes to the handler,
//! and rejects unknown services with `STATUS_INVALID_SYSTEM_SERVICE` (never silently succeeds,
//! spec §9.2) — plus user-buffer copyin/copyout helpers (spec §10). `no_std` + `alloc`.

#![no_std]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

pub mod hard_error;
pub mod copy_preflight;
pub mod input_pagein;
pub mod status_block_argument;
pub mod supported_architectures;
pub mod system_debug_control;
pub mod system_information;

// NTSTATUS (spec §18)
pub const STATUS_SUCCESS: u32 = 0x0000_0000;
pub const STATUS_INVALID_SYSTEM_SERVICE: u32 = 0xC000_001C;
pub const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
pub const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
pub const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
pub const STATUS_INVALID_INFO_CLASS: u32 = 0xC000_0003;
pub const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;
pub const STATUS_NO_CALLBACK_ACTIVE: u32 = 0xC000_0258;

/// The processor mode a service runs on behalf of (spec §8.4).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProcessorMode {
    KernelMode,
    UserMode,
}

/// A userland ABI compatibility profile (spec §6). v0.1 ships a deterministic `Test` profile.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UserlandAbiProfile {
    /// A stable, deterministic profile for tests (sequential service numbers).
    Test,
    /// Windows 7 SP1 (NT 6.1) — the v0.1 pinned target, numbers captured from its `ntdll`.
    Windows7,
    /// A Windows-11-shaped profile (numbers TBD from a captured ntdll).
    Windows11,
}

/// The required `Nt*` native services (spec §16). v0.1 covers the object/file/registry/memory/
/// process families the official userland needs early.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NativeService {
    // Object / handle (§16.1)
    NtClose,
    NtDuplicateObject,
    NtWaitForSingleObject,
    NtWaitForMultipleObjects,
    /// The same wait over an array of `LONG` handles.
    NtWaitForMultipleObjects32,
    NtSignalAndWaitForSingleObject,
    NtQueryObject,
    // Global atom table
    NtAddAtom,
    NtDeleteAtom,
    NtFindAtom,
    NtQueryInformationAtom,
    // File / I/O (§16.2)
    NtCreateFile,
    NtOpenFile,
    NtCancelIoFile,
    NtLockFile,
    NtUnlockFile,
    NtReadFile,
    NtWriteFile,
    NtReadFileScatter,
    NtWriteFileGather,
    NtDeviceIoControlFile,
    NtCreateNamedPipeFile,
    NtCreateMailslotFile,
    NtFsControlFile,
    NtQueryDirectoryFile,
    NtQueryDirectoryFileEx,
    NtNotifyChangeDirectoryFile,
    NtNotifyChangeDirectoryFileEx,
    NtQueryEaFile,
    NtQueryInformationFile,
    NtSetInformationFile,
    NtSetEaFile,
    NtQueryQuotaInformationFile,
    NtSetQuotaInformationFile,
    NtSetVolumeInformationFile,
    NtFlushBuffersFile,
    NtFlushBuffersFileEx,
    NtFlushProcessWriteBuffers,
    NtCreateIoCompletion,
    NtOpenIoCompletion,
    NtQueryIoCompletion,
    NtRemoveIoCompletion,
    NtSetIoCompletion,
    // Registry (§16.3)
    NtOpenKey,
    NtOpenKeyEx,
    NtCreateKey,
    NtQueryValueKey,
    NtQueryMultipleValueKey,
    NtSetValueKey,
    NtEnumerateKey,
    NtEnumerateValueKey,
    NtQueryKey,
    NtFlushKey,
    NtSaveKey,
    NtSaveKeyEx,
    // `NtLoadKey` / `NtUnloadKey` — mount and detach a `regf` hive file at a key in the registry
    // namespace (`ntoskrnl/config/ntapi.c:1129` / `:1789`). Both require `SeRestorePrivilege`.
    NtLoadKey,
    NtLoadKey2,
    NtLoadKeyEx,
    NtUnloadKey,
    NtUnloadKey2,
    NtUnloadKeyEx,
    // Driver load/unload (§16.3): SCM calls these with
    // `\Registry\Machine\System\CurrentControlSet\Services\<Name>`.
    NtLoadDriver,
    NtUnloadDriver,
    // Memory / section (§16.4)
    NtAllocateVirtualMemory,
    NtFreeVirtualMemory,
    NtReadVirtualMemory,
    NtWriteVirtualMemory,
    NtCreateSection,
    NtCreateSectionEx,
    NtMapViewOfSection,
    NtMapViewOfSectionEx,
    NtUnmapViewOfSection,
    NtUnmapViewOfSectionEx,
    NtFlushVirtualMemory,
    NtExtendSection,
    NtCreatePagingFile,
    NtLockVirtualMemory,
    NtUnlockVirtualMemory,
    NtGetWriteWatch,
    NtResetWriteWatch,
    // Process / thread (§16.5)
    NtCreateThreadEx,
    NtTerminateProcess,
    NtTerminateThread,
    NtQueryInformationProcess,
    NtResumeProcess,
    NtSuspendProcess,
    NtOpenProcess,
    NtOpenThread,
    NtGetContextThread,
    NtSetContextThread,
    NtQueryInformationThread,
    NtIsProcessInJob,
    NtCreateJobObject,
    NtCreateJobSet,
    NtOpenJobObject,
    NtAssignProcessToJobObject,
    NtQueryInformationJobObject,
    NtSetInformationJobObject,
    NtTerminateJobObject,
    NtQueueApcThread,
    NtRegisterThreadTerminatePort,
    // Security / token (§16.7)
    NtOpenProcessToken,
    NtOpenProcessTokenEx,
    NtDuplicateToken,
    NtFilterToken,
    NtCompareTokens,
    NtAreMappedFilesTheSame,
    /// `NtCreateToken` — the 13-argument service lsass' `LsapLogonUser` mints a logon token with.
    NtCreateToken,
    NtAccessCheck,
    NtAccessCheckByType,
    NtAccessCheckByTypeAndAuditAlarm,
    NtAccessCheckByTypeResultList,
    NtAccessCheckByTypeResultListAndAuditAlarm,
    NtAccessCheckByTypeResultListAndAuditAlarmByHandle,
    // System information (§16.5, §7.1)
    NtQuerySystemInformation,
    NtQuerySystemTime,
    NtSetSystemTime,
    NtDelayExecution,
    NtYieldExecution,
    NtGetPlugPlayEvent,
    NtPlugPlayControl,
    NtSetSystemPowerState,
    NtInitiatePowerAction,
    NtShutdownSystem,
    NtRaiseHardError,
    // Structured exception handling (§16.6)
    NtContinue,
    NtRaiseException,
    // Kernel-to-user callback return. The active-callback path resumes a parked kernel
    // continuation before ordinary handler dispatch; a call without an active callback reaches the
    // handler and returns STATUS_NO_CALLBACK_ACTIVE.
    NtCallbackReturn,
    // Additional services the executive hosts for real binaries (smss/csrss). These are real
    // Win7-SP1 native services migrated off the executive's hand-wired dispatch ladder into this
    // registered table (Workstream A: converge all native dispatch onto the `NativeServiceTable`).
    NtProtectVirtualMemory,
    NtDisplayString,
    NtQueryDebugFilterState,
    NtSetDebugFilterState,
    NtOpenThreadToken,
    NtOpenThreadTokenEx,
    // Object-creation services the executive hands a fake handle for (SmpInit's \SmApiPort, the
    // SM/CSR worker threads, events/semaphores) — real LPC/thread objects are later work.
    NtCreatePort,
    NtCreateThread,
    NtCreateEvent,
    NtClearEvent,
    NtPulseEvent,
    NtQueryEvent,
    NtResetEvent,
    NtSetEvent,
    // NtOpenEvent — open an existing named event in \BaseNamedObjects (CreateEventW's
    // ERROR_ALREADY_EXISTS fallback + OpenEventW). Resolved against the executive object namespace.
    NtOpenEvent,
    // NtOpenEventPair — obsolete event-pair objects. Exported so legacy shell/debug imports resolve;
    // the executive currently returns an object-open failure because no event-pair type is modelled.
    NtOpenEventPair,
    NtCreateTimer,
    NtOpenTimer,
    NtCancelTimer,
    NtQueryTimer,
    NtSetTimer,
    NtCreateSemaphore,
    NtOpenSemaphore,
    NtQuerySemaphore,
    NtReleaseSemaphore,
    NtCreateMutant,
    NtOpenMutant,
    NtQueryMutant,
    NtReleaseMutant,
    // NT LPC connection rendezvous (control plane) — routed to the isolated nt-lpc-server over
    // SURT. The message data plane (request/reply/receive) is served directly by the executive
    // against its cached connection, so those ops are NOT in this table (they never round-trip to
    // the server).
    NtConnectPort,
    NtSecureConnectPort,
    NtAcceptConnectPort,
    NtCompleteConnectPort,
    // The LPC message data plane (request/reply). Registered so the executive can service the CSR
    // API message exchange (kernel32's CsrClientCallServer → \Windows\ApiPort) via DIRECT cross-
    // badge delivery against the cached connection — it does NOT round-trip to the isolated broker.
    NtRequestWaitReplyPort,
    NtListenPort,
    NtReplyPort,
    NtReplyWaitReceivePort,
    NtImpersonateClientOfPort,
    NtMakeTemporaryObject,
    NtMakePermanentObject,
    // No-op-success services (the executive doesn't model these yet: bump allocator never frees,
    // no per-thread/process attribute sets, no per-object security).
    NtSetInformationThread,
    NtSetInformationProcess,
    NtTestAlert,
    NtAlertThread,
    NtAllocateReserveObject,
    NtCreatePrivateNamespace,
    NtDeletePrivateNamespace,
    NtOpenPrivateNamespace,
    NtContinueEx,
    NtAccessCheckAndAuditAlarm,
    NtCloseObjectAuditAlarm,
    NtDeleteObjectAuditAlarm,
    NtOpenObjectAuditAlarm,
    NtPrivilegeObjectAuditAlarm,
    NtPrivilegedServiceAuditAlarm,
    NtReadRequestData,
    NtReplyWaitReceivePortEx,
    NtWriteRequestData,
    NtConvertBetweenAuxiliaryCounterAndPerformanceCounter,
    NtQueryIntervalProfile,
    NtQueryLicenseValue,
    NtSystemDebugControl,
    NtApphelpCacheControl,
    NtQuerySystemEnvironmentValue,
    NtSetSystemEnvironmentValue,
    NtSetLdtEntries,
    NtCreateLowBoxToken,
    NtSetEventBoostPriority,
    NtSetIntervalProfile,
    NtQueueApcThreadEx,
    NtQueueApcThreadEx2,
    NtSetIoCompletionEx,
    NtAlertResumeThread,
    NtAlertMultipleThreadByThreadId,
    NtAlertThreadByThreadId,
    NtWaitForAlertByThreadId,
    NtFlushInstructionCache,
    NtCreateKeyedEvent,
    NtOpenKeyedEvent,
    NtReleaseKeyedEvent,
    NtWaitForKeyedEvent,
    NtAdjustGroupsToken,
    NtAdjustPrivilegesToken,
    NtPrivilegeCheck,
    NtImpersonateAnonymousToken,
    NtImpersonateThread,
    NtDeleteKey,
    NtDeleteValueKey,
    NtInitializeRegistry,
    NtSetSystemInformation,
    NtQuerySecurityObject,
    NtSetSecurityObject,
    NtResumeThread,
    NtSuspendThread,
    NtSetInformationObject,
    NtSetUuidSeed,
    // Group B: query + object-namespace services (executive out-writes / obj_ns lookups).
    NtQueryVirtualMemory,
    NtQueryInformationToken,
    NtOpenDirectoryObject,
    NtCreateDirectoryObject,
    // NtQueryDirectoryObject — enumerate a directory object's entries (ntdll's named-object path
    // walks \BaseNamedObjects). Served from the executive object namespace.
    NtQueryDirectoryObject,
    NtCreateSymbolicLinkObject,
    NtOpenSymbolicLinkObject,
    NtQuerySymbolicLinkObject,
    /// `NtSetInformationToken` mutates token-owned default, session, audit, and origin state.
    NtSetInformationToken,
    // Group B2: out-writing query services whose out-ptr may be an arbitrary hosted VA (demand-
    // filled by the executive after dispatch via a queued-write side-channel).
    NtQueryPerformanceCounter,
    NtQueryVolumeInformationFile,
    // Group C: section/registry/spawn services entangled with the executive's fault-loop state.
    NtOpenSection,
    NtQueryAttributesFile,
    NtQueryFullAttributesFile,
    NtQuerySection,
    NtQueryDefaultLocale,
    NtSetDefaultLocale,
    NtQueryDefaultUILanguage,
    NtQueryInstallUILanguage,
    NtSetDefaultUILanguage,
    NtCreateProcess,
    /// Extended process creation carries the canonical ninth `JobMemberLevel` argument. It is a
    /// distinct service-table identity even when it shares the same executive implementation as
    /// `NtCreateProcess`.
    NtCreateProcessEx,
    NtCreateProcessExWithHandleList,
    // Dbgk — the user-mode debugging plane (`ntoskrnl/dbgk`). Backed by the real DEBUG_OBJECT in
    // `nt_process::dbgk`: create/attach/wait/continue/detach.
    NtCreateDebugObject,
    NtDebugActiveProcess,
    NtDebugContinue,
    NtRemoveProcessDebug,
    NtSetInformationDebugObject,
    NtWaitForDebugEvent,
    /// Query the Power Manager record for the PDO related to a typed File handle.
    NtGetDevicePowerState,
    /// Return the physical processor of the authenticated calling thread.
    NtGetCurrentProcessorNumber,
    /// Write the calling thread's physical group and processor number.
    NtGetCurrentProcessorNumberEx,
    /// Track persistent and one-shot execution-state assertions for the current thread.
    NtSetThreadExecutionState,
    /// Track the calling process's contribution to the global wakeup-latency policy.
    NtRequestWakeupLatency,
    /// Register the privileged, one-shot default LPC connection port for hard errors.
    NtSetDefaultHardErrorPort,
    /// `ExAllocateLocallyUniqueId` (`ntoskrnl/ex/uuid.c:335`) — the monotonic LUID allocator every
    /// logon session identity comes from (`AllocateLocallyUniqueId` in msgina's `MyLogonUser`).
    NtAllocateLocallyUniqueId,
    /// Cancel the calling process's requests on one File, from any thread, without waiting.
    NtCancelIoFileEx,
    /// Allocate private memory with address requirements and other extended parameters.
    NtAllocateVirtualMemoryEx,
    /// Advise the memory manager about ranges of a process.
    NtSetInformationVirtualMemory,
    /// Cancel the synchronous request a thread is blocked in.
    NtCancelSynchronousIoFile,
    /// Give an open registry key a new name.
    NtRenameKey,
    NtRestoreKey,
    NtSetInformationKey,
    /// Reserve a range of UUID timestamps.
    NtAllocateUuids,
    /// Remove a batch of completion packets, optionally alertably.
    NtRemoveIoCompletionEx,
    /// Report whether two handles name the same object.
    NtCompareObjects,
    NtGetNextProcess,
    NtGetNextThread,
    /// Record or clear the calling process's timer-resolution request.
    NtSetTimerResolution,
    /// Read the clock's coarsest, finest and current intervals.
    NtQueryTimerResolution,
    /// Query Power Manager state (`SystemPowerCapabilities`, `SystemBatteryState`).
    NtPowerInformation,
    /// Post a change-notification request on an open registry key.
    NtNotifyChangeKey,
    /// `NtNotifyChangeKey` with an optional second key in another hive.
    NtNotifyChangeMultipleKeys,
    /// `NtQuerySystemInformation` for classes that take an input buffer.
    NtQuerySystemInformationEx,
}

impl NativeService {
    /// The canonical `Nt*` export name.
    pub fn name(self) -> &'static str {
        use NativeService::*;
        match self {
            NtClose => "NtClose",
            NtDuplicateObject => "NtDuplicateObject",
            NtWaitForSingleObject => "NtWaitForSingleObject",
            NtWaitForMultipleObjects => "NtWaitForMultipleObjects",
            NtWaitForMultipleObjects32 => "NtWaitForMultipleObjects32",
            NtSignalAndWaitForSingleObject => "NtSignalAndWaitForSingleObject",
            NtQueryObject => "NtQueryObject",
            NtAddAtom => "NtAddAtom",
            NtDeleteAtom => "NtDeleteAtom",
            NtFindAtom => "NtFindAtom",
            NtQueryInformationAtom => "NtQueryInformationAtom",
            NtCreateFile => "NtCreateFile",
            NtOpenFile => "NtOpenFile",
            NtCancelIoFile => "NtCancelIoFile",
            NtLockFile => "NtLockFile",
            NtUnlockFile => "NtUnlockFile",
            NtReadFile => "NtReadFile",
            NtWriteFile => "NtWriteFile",
            NtReadFileScatter => "NtReadFileScatter",
            NtWriteFileGather => "NtWriteFileGather",
            NtDeviceIoControlFile => "NtDeviceIoControlFile",
            NtCreateNamedPipeFile => "NtCreateNamedPipeFile",
            NtCreateMailslotFile => "NtCreateMailslotFile",
            NtFsControlFile => "NtFsControlFile",
            NtQueryDirectoryFile => "NtQueryDirectoryFile",
            NtQueryDirectoryFileEx => "NtQueryDirectoryFileEx",
            NtNotifyChangeDirectoryFile => "NtNotifyChangeDirectoryFile",
            NtNotifyChangeDirectoryFileEx => "NtNotifyChangeDirectoryFileEx",
            NtQueryEaFile => "NtQueryEaFile",
            NtQueryInformationFile => "NtQueryInformationFile",
            NtSetInformationFile => "NtSetInformationFile",
            NtSetEaFile => "NtSetEaFile",
            NtQueryQuotaInformationFile => "NtQueryQuotaInformationFile",
            NtSetQuotaInformationFile => "NtSetQuotaInformationFile",
            NtSetVolumeInformationFile => "NtSetVolumeInformationFile",
            NtFlushBuffersFile => "NtFlushBuffersFile",
            NtFlushBuffersFileEx => "NtFlushBuffersFileEx",
            NtFlushProcessWriteBuffers => "NtFlushProcessWriteBuffers",
            NtCreateIoCompletion => "NtCreateIoCompletion",
            NtOpenIoCompletion => "NtOpenIoCompletion",
            NtQueryIoCompletion => "NtQueryIoCompletion",
            NtRemoveIoCompletion => "NtRemoveIoCompletion",
            NtSetIoCompletion => "NtSetIoCompletion",
            NtOpenKey => "NtOpenKey",
            NtOpenKeyEx => "NtOpenKeyEx",
            NtCreateKey => "NtCreateKey",
            NtQueryValueKey => "NtQueryValueKey",
            NtQueryMultipleValueKey => "NtQueryMultipleValueKey",
            NtSetValueKey => "NtSetValueKey",
            NtEnumerateKey => "NtEnumerateKey",
            NtEnumerateValueKey => "NtEnumerateValueKey",
            NtQueryKey => "NtQueryKey",
            NtFlushKey => "NtFlushKey",
            NtSaveKey => "NtSaveKey",
            NtSaveKeyEx => "NtSaveKeyEx",
            NtLoadKey => "NtLoadKey",
            NtLoadKey2 => "NtLoadKey2",
            NtLoadKeyEx => "NtLoadKeyEx",
            NtUnloadKey => "NtUnloadKey",
            NtUnloadKey2 => "NtUnloadKey2",
            NtUnloadKeyEx => "NtUnloadKeyEx",
            NtLoadDriver => "NtLoadDriver",
            NtUnloadDriver => "NtUnloadDriver",
            NtAllocateVirtualMemory => "NtAllocateVirtualMemory",
            NtFreeVirtualMemory => "NtFreeVirtualMemory",
            NtReadVirtualMemory => "NtReadVirtualMemory",
            NtWriteVirtualMemory => "NtWriteVirtualMemory",
            NtCreateSection => "NtCreateSection",
            NtCreateSectionEx => "NtCreateSectionEx",
            NtMapViewOfSection => "NtMapViewOfSection",
            NtMapViewOfSectionEx => "NtMapViewOfSectionEx",
            NtUnmapViewOfSection => "NtUnmapViewOfSection",
            NtUnmapViewOfSectionEx => "NtUnmapViewOfSectionEx",
            NtFlushVirtualMemory => "NtFlushVirtualMemory",
            NtExtendSection => "NtExtendSection",
            NtCreatePagingFile => "NtCreatePagingFile",
            NtLockVirtualMemory => "NtLockVirtualMemory",
            NtUnlockVirtualMemory => "NtUnlockVirtualMemory",
            NtGetWriteWatch => "NtGetWriteWatch",
            NtResetWriteWatch => "NtResetWriteWatch",
            NtCreateThreadEx => "NtCreateThreadEx",
            NtTerminateProcess => "NtTerminateProcess",
            NtTerminateThread => "NtTerminateThread",
            NtQueryInformationProcess => "NtQueryInformationProcess",
            NtResumeProcess => "NtResumeProcess",
            NtSuspendProcess => "NtSuspendProcess",
            NtOpenProcess => "NtOpenProcess",
            NtOpenThread => "NtOpenThread",
            NtGetContextThread => "NtGetContextThread",
            NtSetContextThread => "NtSetContextThread",
            NtQueryInformationThread => "NtQueryInformationThread",
            NtIsProcessInJob => "NtIsProcessInJob",
            NtCreateJobObject => "NtCreateJobObject",
            NtCreateJobSet => "NtCreateJobSet",
            NtOpenJobObject => "NtOpenJobObject",
            NtAssignProcessToJobObject => "NtAssignProcessToJobObject",
            NtQueryInformationJobObject => "NtQueryInformationJobObject",
            NtSetInformationJobObject => "NtSetInformationJobObject",
            NtTerminateJobObject => "NtTerminateJobObject",
            NtQueueApcThread => "NtQueueApcThread",
            NtRegisterThreadTerminatePort => "NtRegisterThreadTerminatePort",
            NtOpenProcessToken => "NtOpenProcessToken",
            NtOpenProcessTokenEx => "NtOpenProcessTokenEx",
            NtDuplicateToken => "NtDuplicateToken",
            NtFilterToken => "NtFilterToken",
            NtCompareTokens => "NtCompareTokens",
            NtAreMappedFilesTheSame => "NtAreMappedFilesTheSame",
            NtCreateToken => "NtCreateToken",
            NtAccessCheck => "NtAccessCheck",
            NtAccessCheckByType => "NtAccessCheckByType",
            NtAccessCheckByTypeAndAuditAlarm => "NtAccessCheckByTypeAndAuditAlarm",
            NtAccessCheckByTypeResultList => "NtAccessCheckByTypeResultList",
            NtAccessCheckByTypeResultListAndAuditAlarm => "NtAccessCheckByTypeResultListAndAuditAlarm",
            NtAccessCheckByTypeResultListAndAuditAlarmByHandle => "NtAccessCheckByTypeResultListAndAuditAlarmByHandle",
            NtQuerySystemInformation => "NtQuerySystemInformation",
            NtQuerySystemTime => "NtQuerySystemTime",
            NtSetSystemTime => "NtSetSystemTime",
            NtDelayExecution => "NtDelayExecution",
            NtYieldExecution => "NtYieldExecution",
            NtGetPlugPlayEvent => "NtGetPlugPlayEvent",
            NtPlugPlayControl => "NtPlugPlayControl",
            NtSetSystemPowerState => "NtSetSystemPowerState",
            NtInitiatePowerAction => "NtInitiatePowerAction",
            NtShutdownSystem => "NtShutdownSystem",
            NtRaiseHardError => "NtRaiseHardError",
            NtContinue => "NtContinue",
            NtRaiseException => "NtRaiseException",
            NtCallbackReturn => "NtCallbackReturn",
            NtProtectVirtualMemory => "NtProtectVirtualMemory",
            NtDisplayString => "NtDisplayString",
            NtQueryDebugFilterState => "NtQueryDebugFilterState",
            NtSetDebugFilterState => "NtSetDebugFilterState",
            NtOpenThreadToken => "NtOpenThreadToken",
            NtOpenThreadTokenEx => "NtOpenThreadTokenEx",
            NtCreatePort => "NtCreatePort",
            NtCreateThread => "NtCreateThread",
            NtCreateEvent => "NtCreateEvent",
            NtClearEvent => "NtClearEvent",
            NtPulseEvent => "NtPulseEvent",
            NtQueryEvent => "NtQueryEvent",
            NtResetEvent => "NtResetEvent",
            NtSetEvent => "NtSetEvent",
            NtOpenEvent => "NtOpenEvent",
            NtOpenEventPair => "NtOpenEventPair",
            NtCreateTimer => "NtCreateTimer",
            NtOpenTimer => "NtOpenTimer",
            NtCancelTimer => "NtCancelTimer",
            NtQueryTimer => "NtQueryTimer",
            NtSetTimer => "NtSetTimer",
            NtCreateSemaphore => "NtCreateSemaphore",
            NtOpenSemaphore => "NtOpenSemaphore",
            NtQuerySemaphore => "NtQuerySemaphore",
            NtReleaseSemaphore => "NtReleaseSemaphore",
            NtCreateMutant => "NtCreateMutant",
            NtOpenMutant => "NtOpenMutant",
            NtQueryMutant => "NtQueryMutant",
            NtReleaseMutant => "NtReleaseMutant",
            NtConnectPort => "NtConnectPort",
            NtSecureConnectPort => "NtSecureConnectPort",
            NtAcceptConnectPort => "NtAcceptConnectPort",
            NtCompleteConnectPort => "NtCompleteConnectPort",
            NtRequestWaitReplyPort => "NtRequestWaitReplyPort",
            NtListenPort => "NtListenPort",
            NtReplyPort => "NtReplyPort",
            NtReplyWaitReceivePort => "NtReplyWaitReceivePort",
            NtMakeTemporaryObject => "NtMakeTemporaryObject",
            NtMakePermanentObject => "NtMakePermanentObject",
            NtSetInformationThread => "NtSetInformationThread",
            NtSetInformationProcess => "NtSetInformationProcess",
            NtTestAlert => "NtTestAlert",
            NtAlertThread => "NtAlertThread",
            NtAllocateReserveObject => "NtAllocateReserveObject",
            NtCreatePrivateNamespace => "NtCreatePrivateNamespace",
            NtDeletePrivateNamespace => "NtDeletePrivateNamespace",
            NtOpenPrivateNamespace => "NtOpenPrivateNamespace",
            NtContinueEx => "NtContinueEx",
            NtQueueApcThreadEx => "NtQueueApcThreadEx",
            NtQueueApcThreadEx2 => "NtQueueApcThreadEx2",
            NtSetIoCompletionEx => "NtSetIoCompletionEx",
            NtAccessCheckAndAuditAlarm => "NtAccessCheckAndAuditAlarm",
            NtCloseObjectAuditAlarm => "NtCloseObjectAuditAlarm",
            NtDeleteObjectAuditAlarm => "NtDeleteObjectAuditAlarm",
            NtOpenObjectAuditAlarm => "NtOpenObjectAuditAlarm",
            NtPrivilegeObjectAuditAlarm => "NtPrivilegeObjectAuditAlarm",
            NtPrivilegedServiceAuditAlarm => "NtPrivilegedServiceAuditAlarm",
            NtReadRequestData => "NtReadRequestData",
            NtReplyWaitReceivePortEx => "NtReplyWaitReceivePortEx",
            NtWriteRequestData => "NtWriteRequestData",
            NtConvertBetweenAuxiliaryCounterAndPerformanceCounter => {
                "NtConvertBetweenAuxiliaryCounterAndPerformanceCounter"
            }
            NtQueryIntervalProfile => "NtQueryIntervalProfile",
            NtQueryLicenseValue => "NtQueryLicenseValue",
            NtSystemDebugControl => "NtSystemDebugControl",
            NtApphelpCacheControl => "NtApphelpCacheControl",
            NtQuerySystemEnvironmentValue => "NtQuerySystemEnvironmentValue",
            NtSetSystemEnvironmentValue => "NtSetSystemEnvironmentValue",
            NtSetLdtEntries => "NtSetLdtEntries",
            NtCreateLowBoxToken => "NtCreateLowBoxToken",
            NtSetEventBoostPriority => "NtSetEventBoostPriority",
            NtSetIntervalProfile => "NtSetIntervalProfile",
            NtAlertResumeThread => "NtAlertResumeThread",
            NtAlertMultipleThreadByThreadId => "NtAlertMultipleThreadByThreadId",
            NtAlertThreadByThreadId => "NtAlertThreadByThreadId",
            NtWaitForAlertByThreadId => "NtWaitForAlertByThreadId",
            NtFlushInstructionCache => "NtFlushInstructionCache",
            NtCreateKeyedEvent => "NtCreateKeyedEvent",
            NtOpenKeyedEvent => "NtOpenKeyedEvent",
            NtReleaseKeyedEvent => "NtReleaseKeyedEvent",
            NtWaitForKeyedEvent => "NtWaitForKeyedEvent",
            NtAdjustGroupsToken => "NtAdjustGroupsToken",
            NtAdjustPrivilegesToken => "NtAdjustPrivilegesToken",
            NtPrivilegeCheck => "NtPrivilegeCheck",
            NtImpersonateAnonymousToken => "NtImpersonateAnonymousToken",
            NtImpersonateThread => "NtImpersonateThread",
            NtDeleteKey => "NtDeleteKey",
            NtDeleteValueKey => "NtDeleteValueKey",
            NtInitializeRegistry => "NtInitializeRegistry",
            NtSetSystemInformation => "NtSetSystemInformation",
            NtQuerySecurityObject => "NtQuerySecurityObject",
            NtSetSecurityObject => "NtSetSecurityObject",
            NtResumeThread => "NtResumeThread",
            NtSuspendThread => "NtSuspendThread",
            NtSetInformationObject => "NtSetInformationObject",
            NtSetUuidSeed => "NtSetUuidSeed",
            NtQueryVirtualMemory => "NtQueryVirtualMemory",
            NtQueryInformationToken => "NtQueryInformationToken",
            NtOpenDirectoryObject => "NtOpenDirectoryObject",
            NtCreateDirectoryObject => "NtCreateDirectoryObject",
            NtQueryDirectoryObject => "NtQueryDirectoryObject",
            NtCreateSymbolicLinkObject => "NtCreateSymbolicLinkObject",
            NtOpenSymbolicLinkObject => "NtOpenSymbolicLinkObject",
            NtQuerySymbolicLinkObject => "NtQuerySymbolicLinkObject",
            NtSetInformationToken => "NtSetInformationToken",
            NtQueryPerformanceCounter => "NtQueryPerformanceCounter",
            NtQueryVolumeInformationFile => "NtQueryVolumeInformationFile",
            NtOpenSection => "NtOpenSection",
            NtQueryAttributesFile => "NtQueryAttributesFile",
            NtQueryFullAttributesFile => "NtQueryFullAttributesFile",
            NtQuerySection => "NtQuerySection",
            NtQueryDefaultLocale => "NtQueryDefaultLocale",
            NtSetDefaultLocale => "NtSetDefaultLocale",
            NtQueryDefaultUILanguage => "NtQueryDefaultUILanguage",
            NtQueryInstallUILanguage => "NtQueryInstallUILanguage",
            NtSetDefaultUILanguage => "NtSetDefaultUILanguage",
            NtCreateProcess => "NtCreateProcess",
            NtCreateProcessEx => "NtCreateProcessEx",
            NtCreateProcessExWithHandleList => "NtCreateProcessExWithHandleList",
            NtCreateDebugObject => "NtCreateDebugObject",
            NtDebugActiveProcess => "NtDebugActiveProcess",
            NtDebugContinue => "NtDebugContinue",
            NtRemoveProcessDebug => "NtRemoveProcessDebug",
            NtSetInformationDebugObject => "NtSetInformationDebugObject",
            NtWaitForDebugEvent => "NtWaitForDebugEvent",
            NtGetDevicePowerState => "NtGetDevicePowerState",
            NtGetCurrentProcessorNumber => "NtGetCurrentProcessorNumber",
            NtGetCurrentProcessorNumberEx => "NtGetCurrentProcessorNumberEx",
            NtSetThreadExecutionState => "NtSetThreadExecutionState",
            NtRequestWakeupLatency => "NtRequestWakeupLatency",
            NtSetDefaultHardErrorPort => "NtSetDefaultHardErrorPort",
            NtAllocateLocallyUniqueId => "NtAllocateLocallyUniqueId",
            NtCancelIoFileEx => "NtCancelIoFileEx",
            NtCancelSynchronousIoFile => "NtCancelSynchronousIoFile",
            NtSetInformationVirtualMemory => "NtSetInformationVirtualMemory",
            NtAllocateVirtualMemoryEx => "NtAllocateVirtualMemoryEx",
            NtRenameKey => "NtRenameKey",
            NtRestoreKey => "NtRestoreKey",
            NtSetInformationKey => "NtSetInformationKey",
            NtAllocateUuids => "NtAllocateUuids",
            NtRemoveIoCompletionEx => "NtRemoveIoCompletionEx",
            NtCompareObjects => "NtCompareObjects",
            NtGetNextProcess => "NtGetNextProcess",
            NtGetNextThread => "NtGetNextThread",
            NtSetTimerResolution => "NtSetTimerResolution",
            NtQueryTimerResolution => "NtQueryTimerResolution",
            NtPowerInformation => "NtPowerInformation",
            NtNotifyChangeKey => "NtNotifyChangeKey",
            NtNotifyChangeMultipleKeys => "NtNotifyChangeMultipleKeys",
            NtQuerySystemInformationEx => "NtQuerySystemInformationEx",
            NtImpersonateClientOfPort => "NtImpersonateClientOfPort",
        }
    }

    /// The `(min, max)` argument count for the service (spec §9.1).
    pub fn arg_count(self) -> (u8, u8) {
        let count =
            nt_syscall_abi::exact_argc_of(self.name()).unwrap_or(nt_syscall_abi::MAX_STUB_ARGS);
        (count, count)
    }

    /// The v0.1 service list, in a stable order (the `Test` profile numbers them sequentially).
    pub const ALL: &'static [NativeService] = &[
        NativeService::NtClose,
        NativeService::NtDuplicateObject,
        NativeService::NtWaitForSingleObject,
        NativeService::NtQueryObject,
        NativeService::NtAddAtom,
        NativeService::NtDeleteAtom,
        NativeService::NtFindAtom,
        NativeService::NtQueryInformationAtom,
        NativeService::NtCreateFile,
        NativeService::NtOpenFile,
        NativeService::NtReadFile,
        NativeService::NtWriteFile,
        NativeService::NtReadFileScatter,
        NativeService::NtWriteFileGather,
        NativeService::NtDeviceIoControlFile,
        NativeService::NtCreateNamedPipeFile,
        NativeService::NtCreateMailslotFile,
        NativeService::NtFsControlFile,
        NativeService::NtQueryInformationFile,
        NativeService::NtSetInformationFile,
        NativeService::NtFlushBuffersFile,
        NativeService::NtFlushBuffersFileEx,
        NativeService::NtFlushProcessWriteBuffers,
        NativeService::NtWaitForMultipleObjects32,
        NativeService::NtCreateIoCompletion,
        NativeService::NtOpenIoCompletion,
        NativeService::NtQueryIoCompletion,
        NativeService::NtRemoveIoCompletion,
        NativeService::NtSetIoCompletion,
        NativeService::NtOpenKey,
        NativeService::NtOpenKeyEx,
        NativeService::NtCreateKey,
        NativeService::NtQueryValueKey,
        NativeService::NtQueryMultipleValueKey,
        NativeService::NtSetValueKey,
        NativeService::NtEnumerateKey,
        NativeService::NtEnumerateValueKey,
        NativeService::NtQueryKey,
        NativeService::NtFlushKey,
        NativeService::NtAllocateVirtualMemory,
        NativeService::NtFreeVirtualMemory,
        NativeService::NtCreateSection,
        NativeService::NtCreateSectionEx,
        NativeService::NtMapViewOfSection,
        NativeService::NtMapViewOfSectionEx,
        NativeService::NtUnmapViewOfSection,
        NativeService::NtUnmapViewOfSectionEx,
        NativeService::NtFlushVirtualMemory,
        NativeService::NtCreateThreadEx,
        NativeService::NtTerminateProcess,
        NativeService::NtTerminateThread,
        NativeService::NtQueryInformationProcess,
        NativeService::NtResumeProcess,
        NativeService::NtSuspendProcess,
        NativeService::NtOpenProcessToken,
        NativeService::NtAccessCheck,
        NativeService::NtQuerySystemInformation,
        NativeService::NtQuerySystemTime,
        NativeService::NtDelayExecution,
        NativeService::NtYieldExecution,
        NativeService::NtGetPlugPlayEvent,
        NativeService::NtPlugPlayControl,
        NativeService::NtSetSystemPowerState,
        NativeService::NtInitiatePowerAction,
        NativeService::NtShutdownSystem,
        NativeService::NtRaiseHardError,
        NativeService::NtProtectVirtualMemory,
        NativeService::NtDisplayString,
        NativeService::NtQueryDebugFilterState,
        NativeService::NtSetDebugFilterState,
        NativeService::NtOpenThreadToken,
        NativeService::NtCreatePort,
        NativeService::NtCreateThread,
        NativeService::NtCreateEvent,
        NativeService::NtClearEvent,
        NativeService::NtOpenEvent,
        NativeService::NtOpenEventPair,
        NativeService::NtCreateSemaphore,
        NativeService::NtConnectPort,
        NativeService::NtSecureConnectPort,
        NativeService::NtAcceptConnectPort,
        NativeService::NtCompleteConnectPort,
        NativeService::NtRequestWaitReplyPort,
        NativeService::NtMakeTemporaryObject,
        NativeService::NtSetInformationThread,
        NativeService::NtSetInformationProcess,
        NativeService::NtTestAlert,
        NativeService::NtAlertThread,
        NativeService::NtAllocateReserveObject,
        NativeService::NtCreatePrivateNamespace,
        NativeService::NtDeletePrivateNamespace,
        NativeService::NtOpenPrivateNamespace,
        NativeService::NtContinueEx,
        NativeService::NtQueueApcThreadEx,
        NativeService::NtQueueApcThreadEx2,
        NativeService::NtSetIoCompletionEx,
        NativeService::NtAccessCheckAndAuditAlarm,
        NativeService::NtCloseObjectAuditAlarm,
        NativeService::NtDeleteObjectAuditAlarm,
        NativeService::NtOpenObjectAuditAlarm,
        NativeService::NtPrivilegeObjectAuditAlarm,
        NativeService::NtPrivilegedServiceAuditAlarm,
        NativeService::NtReadRequestData,
        NativeService::NtReplyWaitReceivePortEx,
        NativeService::NtWriteRequestData,
        NativeService::NtConvertBetweenAuxiliaryCounterAndPerformanceCounter,
        NativeService::NtQueryIntervalProfile,
        NativeService::NtQueryLicenseValue,
        NativeService::NtSystemDebugControl,
        NativeService::NtApphelpCacheControl,
        NativeService::NtQuerySystemEnvironmentValue,
        NativeService::NtSetSystemEnvironmentValue,
        NativeService::NtSetLdtEntries,
        NativeService::NtCreateLowBoxToken,
        NativeService::NtSetEventBoostPriority,
        NativeService::NtSetIntervalProfile,
        NativeService::NtAlertResumeThread,
        NativeService::NtAlertMultipleThreadByThreadId,
        NativeService::NtFlushInstructionCache,
        NativeService::NtCreateKeyedEvent,
        NativeService::NtReleaseKeyedEvent,
        NativeService::NtWaitForKeyedEvent,
        NativeService::NtAdjustPrivilegesToken,
        NativeService::NtDeleteKey,
        NativeService::NtDeleteValueKey,
        NativeService::NtInitializeRegistry,
        NativeService::NtSetSystemInformation,
        NativeService::NtQuerySecurityObject,
        NativeService::NtSetSecurityObject,
        NativeService::NtResumeThread,
        NativeService::NtSetInformationObject,
        NativeService::NtSetUuidSeed,
        NativeService::NtQueryVirtualMemory,
        NativeService::NtQueryInformationToken,
        NativeService::NtOpenDirectoryObject,
        NativeService::NtCreateDirectoryObject,
        NativeService::NtQueryDirectoryObject,
        NativeService::NtCreateSymbolicLinkObject,
        NativeService::NtOpenSymbolicLinkObject,
        NativeService::NtQueryPerformanceCounter,
        NativeService::NtQueryVolumeInformationFile,
        NativeService::NtOpenSection,
        NativeService::NtQueryAttributesFile,
        NativeService::NtQuerySection,
        NativeService::NtQueryDefaultLocale,
        NativeService::NtSetDefaultLocale,
        NativeService::NtCreateProcess,
        // Append new services so the deterministic Test profile retains every established number.
        NativeService::NtPulseEvent,
        NativeService::NtQueryEvent,
        NativeService::NtResetEvent,
        NativeService::NtSetEvent,
        NativeService::NtOpenSemaphore,
        NativeService::NtQuerySemaphore,
        NativeService::NtReleaseSemaphore,
        NativeService::NtOpenProcessTokenEx,
        NativeService::NtDuplicateToken,
        NativeService::NtOpenThreadTokenEx,
        NativeService::NtQueryDirectoryFile,
        NativeService::NtQueryDirectoryFileEx,
        NativeService::NtOpenProcess,
        NativeService::NtOpenThread,
        NativeService::NtQueryInformationThread,
        NativeService::NtIsProcessInJob,
        NativeService::NtCreateJobObject,
        NativeService::NtCreateJobSet,
        NativeService::NtOpenJobObject,
        NativeService::NtAssignProcessToJobObject,
        NativeService::NtQueryInformationJobObject,
        NativeService::NtSetInformationJobObject,
        NativeService::NtTerminateJobObject,
        NativeService::NtQueueApcThread,
        NativeService::NtReadVirtualMemory,
        NativeService::NtWriteVirtualMemory,
        NativeService::NtCreateDebugObject,
        NativeService::NtDebugActiveProcess,
        NativeService::NtDebugContinue,
        NativeService::NtRemoveProcessDebug,
        NativeService::NtWaitForDebugEvent,
        NativeService::NtAllocateLocallyUniqueId,
        NativeService::NtCreateToken,
        NativeService::NtLoadKey,
        NativeService::NtLoadKey2,
        NativeService::NtLoadKeyEx,
        NativeService::NtUnloadKey,
        NativeService::NtUnloadKey2,
        NativeService::NtUnloadKeyEx,
        NativeService::NtLoadDriver,
        NativeService::NtUnloadDriver,
        NativeService::NtCreateMutant,
        NativeService::NtOpenMutant,
        NativeService::NtReleaseMutant,
        NativeService::NtQueryFullAttributesFile,
        NativeService::NtSaveKey,
        NativeService::NtSaveKeyEx,
        NativeService::NtCancelIoFile,
        NativeService::NtLockFile,
        NativeService::NtUnlockFile,
        NativeService::NtContinue,
        NativeService::NtRaiseException,
        NativeService::NtCreateTimer,
        NativeService::NtOpenTimer,
        NativeService::NtCancelTimer,
        NativeService::NtSetTimer,
        NativeService::NtListenPort,
        NativeService::NtReplyWaitReceivePort,
        NativeService::NtQueryDefaultUILanguage,
        NativeService::NtQueryInstallUILanguage,
        NativeService::NtSetDefaultUILanguage,
        NativeService::NtGetContextThread,
        NativeService::NtSetContextThread,
        NativeService::NtQueryQuotaInformationFile,
        NativeService::NtSetQuotaInformationFile,
        NativeService::NtQueryEaFile,
        NativeService::NtSetEaFile,
        NativeService::NtSetVolumeInformationFile,
        NativeService::NtNotifyChangeDirectoryFile,
        NativeService::NtNotifyChangeDirectoryFileEx,
        NativeService::NtSignalAndWaitForSingleObject,
        NativeService::NtWaitForMultipleObjects,
        NativeService::NtSuspendThread,
        NativeService::NtQuerySymbolicLinkObject,
        NativeService::NtPrivilegeCheck,
        NativeService::NtSetSystemTime,
        NativeService::NtImpersonateThread,
        NativeService::NtAdjustGroupsToken,
        NativeService::NtSetInformationToken,
        NativeService::NtFilterToken,
        NativeService::NtCompareTokens,
        NativeService::NtAreMappedFilesTheSame,
        NativeService::NtCallbackReturn,
        NativeService::NtImpersonateAnonymousToken,
        NativeService::NtAccessCheckByType,
        NativeService::NtAccessCheckByTypeResultList,
        NativeService::NtMakePermanentObject,
        NativeService::NtReplyPort,
        NativeService::NtRegisterThreadTerminatePort,
        NativeService::NtImpersonateClientOfPort,
        NativeService::NtLockVirtualMemory,
        NativeService::NtUnlockVirtualMemory,
        NativeService::NtGetWriteWatch,
        NativeService::NtResetWriteWatch,
        NativeService::NtSetInformationDebugObject,
        NativeService::NtGetDevicePowerState,
        NativeService::NtSetThreadExecutionState,
        NativeService::NtRequestWakeupLatency,
        NativeService::NtSetDefaultHardErrorPort,
        NativeService::NtCreateProcessEx,
        NativeService::NtCreateProcessExWithHandleList,
        NativeService::NtQueryMutant,
        NativeService::NtQueryTimer,
        NativeService::NtAlertThreadByThreadId,
        NativeService::NtWaitForAlertByThreadId,
        NativeService::NtAccessCheckByTypeAndAuditAlarm,
        NativeService::NtAccessCheckByTypeResultListAndAuditAlarm,
        NativeService::NtAccessCheckByTypeResultListAndAuditAlarmByHandle,
        NativeService::NtGetCurrentProcessorNumber,
        NativeService::NtGetCurrentProcessorNumberEx,
        NativeService::NtCancelIoFileEx,
        NativeService::NtCancelSynchronousIoFile,
        NativeService::NtSetInformationVirtualMemory,
        NativeService::NtAllocateVirtualMemoryEx,
        NativeService::NtRenameKey,
        NativeService::NtRestoreKey,
        NativeService::NtSetInformationKey,
        NativeService::NtAllocateUuids,
        NativeService::NtRemoveIoCompletionEx,
        NativeService::NtCompareObjects,
        NativeService::NtGetNextProcess,
        NativeService::NtGetNextThread,
        NativeService::NtSetTimerResolution,
        NativeService::NtQueryTimerResolution,
        NativeService::NtPowerInformation,
        NativeService::NtNotifyChangeKey,
        NativeService::NtNotifyChangeMultipleKeys,
        NativeService::NtQuerySystemInformationEx,
        NativeService::NtOpenKeyedEvent,
        NativeService::NtExtendSection,
        NativeService::NtCreatePagingFile,
    ];
}

/// One entry in the service table (spec §9.1).
#[derive(Copy, Clone, Debug)]
pub struct NativeServiceEntry {
    pub number: u32,
    pub service: NativeService,
    pub min_args: u8,
    pub max_args: u8,
}

/// The per-profile system-service table (spec §9.1).
pub struct NativeServiceTable {
    pub profile: UserlandAbiProfile,
    by_number: BTreeMap<u32, NativeServiceEntry>,
    by_service: BTreeMap<NativeService, u32>,
}

impl NativeServiceTable {
    /// Build the `Test` profile: services numbered sequentially from 0 in [`NativeService::ALL`]
    /// order (deterministic, spec §6.4).
    pub fn test_profile() -> Self {
        let mut by_number = BTreeMap::new();
        let mut by_service = BTreeMap::new();
        for (i, &service) in NativeService::ALL.iter().enumerate() {
            let number = i as u32;
            let (min_args, max_args) = service.arg_count();
            by_number.insert(
                number,
                NativeServiceEntry {
                    number,
                    service,
                    min_args,
                    max_args,
                },
            );
            by_service.insert(service, number);
        }
        NativeServiceTable {
            profile: UserlandAbiProfile::Test,
            by_number,
            by_service,
        }
    }

    /// Build a table keyed by real syscall numbers (spec §3.3, §6.3) — e.g. the numbers extracted
    /// from a captured `ntdll`'s syscall stubs. Each `(service, number)` pair uses the service's
    /// own arg-count bounds. Later pairs overwrite earlier ones for the same number/service.
    pub fn from_numbers(profile: UserlandAbiProfile, pairs: &[(NativeService, u32)]) -> Self {
        let mut by_number = BTreeMap::new();
        let mut by_service = BTreeMap::new();
        for &(service, number) in pairs {
            let (min_args, max_args) = service.arg_count();
            by_number.insert(
                number,
                NativeServiceEntry {
                    number,
                    service,
                    min_args,
                    max_args,
                },
            );
            by_service.insert(service, number);
        }
        NativeServiceTable {
            profile,
            by_number,
            by_service,
        }
    }

    pub fn lookup(&self, number: u32) -> Option<NativeServiceEntry> {
        self.by_number.get(&number).copied()
    }
    /// The syscall number a service is exported at (the `ntdll` stub's immediate).
    pub fn number_of(&self, service: NativeService) -> Option<u32> {
        self.by_service.get(&service).copied()
    }
    pub fn len(&self) -> usize {
        self.by_number.len()
    }
    pub fn is_empty(&self) -> bool {
        self.by_number.is_empty()
    }
}

/// The context captured for a dispatched syscall (spec §9.4).
#[derive(Clone, Debug)]
pub struct NativeCallContext {
    pub profile: UserlandAbiProfile,
    pub process_id: u32,
    pub thread_id: u32,
    pub previous_mode: ProcessorMode,
    pub syscall_number: u32,
    pub service: NativeService,
    pub user_ip: u64,
    pub user_sp: u64,
}

/// The register ABI descriptor for a profile (spec §8.3) — x64 fastcall + `r10` syscall stub.
#[derive(Clone, Debug)]
pub struct SyscallRegisterAbi {
    pub service_number_register: &'static str,
    pub arg_registers: Vec<&'static str>,
    pub return_status_register: &'static str,
}

impl SyscallRegisterAbi {
    /// The x64 native-syscall convention: `eax`=service number, `r10, rdx, r8, r9`=first 4 args
    /// (stack for the rest), `rax`=NTSTATUS (spec §8.3).
    pub fn x64() -> Self {
        SyscallRegisterAbi {
            service_number_register: "eax",
            arg_registers: alloc::vec!["r10", "rdx", "r8", "r9"],
            return_status_register: "rax",
        }
    }
}

/// The kernel-services layer the dispatcher routes to (spec §9.3). The implementer owns the
/// subsystem managers (Object/File/Registry/Memory/Process/Security) and does the real work.
pub trait NativeSyscallHandler {
    /// Handle a validated syscall. `out` collects any bytes to copy back to user buffers.
    fn handle(&mut self, ctx: &NativeCallContext, args: &[u64], out: &mut Vec<u8>) -> u32;
}

/// The result of a dispatched syscall.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyscallResult {
    pub status: u32,
    pub output: Vec<u8>,
}

/// The native syscall dispatcher (spec §9.3): validates the service number + argument count, sets
/// `PreviousMode`, and routes to the [`NativeSyscallHandler`].
pub struct NativeSyscallDispatcher {
    table: NativeServiceTable,
}

impl NativeSyscallDispatcher {
    pub fn new(table: NativeServiceTable) -> Self {
        NativeSyscallDispatcher { table }
    }
    pub fn table(&self) -> &NativeServiceTable {
        &self.table
    }

    /// Dispatch a syscall by number (spec §9.3). `origin.previous_mode` distinguishes an `Nt*`
    /// user call (`UserMode`) from a `Zw*` kernel call (`KernelMode`, spec §8.4). An unknown
    /// service number returns `STATUS_INVALID_SYSTEM_SERVICE` without invoking the handler
    /// (spec §9.2).
    pub fn dispatch<H: NativeSyscallHandler>(
        &self,
        syscall_number: u32,
        args: &[u64],
        origin: &SyscallOrigin,
        handler: &mut H,
    ) -> SyscallResult {
        let entry = match self.table.lookup(syscall_number) {
            Some(e) => e,
            None => {
                return SyscallResult {
                    status: STATUS_INVALID_SYSTEM_SERVICE,
                    output: Vec::new(),
                };
            }
        };
        if (args.len() as u8) < entry.min_args || (args.len() as u8) > entry.max_args {
            return SyscallResult {
                status: STATUS_INVALID_PARAMETER,
                output: Vec::new(),
            };
        }
        let ctx = NativeCallContext {
            profile: self.table.profile,
            process_id: origin.process_id,
            thread_id: origin.thread_id,
            previous_mode: origin.previous_mode,
            syscall_number,
            service: entry.service,
            user_ip: origin.user_ip,
            user_sp: origin.user_sp,
        };
        let mut output = Vec::new();
        let status = handler.handle(&ctx, args, &mut output);
        SyscallResult { status, output }
    }

    /// Dispatch a service by identity (what an `ntdll` stub resolves to its number first).
    pub fn dispatch_service<H: NativeSyscallHandler>(
        &self,
        service: NativeService,
        args: &[u64],
        origin: &SyscallOrigin,
        handler: &mut H,
    ) -> SyscallResult {
        match self.table.number_of(service) {
            Some(n) => self.dispatch(n, args, origin, handler),
            None => SyscallResult {
                status: STATUS_INVALID_SYSTEM_SERVICE,
                output: Vec::new(),
            },
        }
    }
}

/// Where a dispatched syscall came from — the captured caller context (spec §9.3).
#[derive(Copy, Clone, Debug)]
pub struct SyscallOrigin {
    pub process_id: u32,
    pub thread_id: u32,
    pub previous_mode: ProcessorMode,
    pub user_ip: u64,
    pub user_sp: u64,
}

impl SyscallOrigin {
    /// The fixed origin of the executive's post-boot diagnostic self-tests. They run in the
    /// root on behalf of no hosted thread; live dispatch always passes the authenticated
    /// caller to [`Self::new`] instead.
    pub fn diagnostic_self_test() -> Self {
        Self::new(1, 1, ProcessorMode::UserMode)
    }

    /// A caller origin for a thread at a given previous mode (IP/SP unset).
    pub fn new(process_id: u32, thread_id: u32, previous_mode: ProcessorMode) -> Self {
        SyscallOrigin {
            process_id,
            thread_id,
            previous_mode,
            user_ip: 0,
            user_sp: 0,
        }
    }
}

// --- user pointer probing + copyin/copyout (spec §10) ------------------------

/// A view over a user address space's committed byte ranges, for `ProbeForRead`/`ProbeForWrite`
/// + copyin/copyout (spec §10.2). v0.1 models the address space as `[base, base+len)` ranges.
#[derive(Default)]
pub struct UserProbe {
    ranges: Vec<(u64, u64, bool)>, // (base, len, writable)
}

impl UserProbe {
    pub fn new() -> Self {
        Self::default()
    }
    /// Register a committed, readable (and optionally writable) user range.
    pub fn add_range(&mut self, base: u64, len: u64, writable: bool) {
        self.ranges.push((base, len, writable));
    }
    fn contains(&self, addr: u64, len: u64, need_write: bool) -> bool {
        let end = match addr.checked_add(len) {
            Some(e) => e,
            None => return false,
        };
        self.ranges
            .iter()
            .any(|&(base, rlen, w)| addr >= base && end <= base + rlen && (!need_write || w))
    }
    /// `ProbeForRead` (spec §10.2): validate a user range is readable.
    pub fn probe_for_read(&self, addr: u64, len: u64) -> Result<(), u32> {
        if self.contains(addr, len, false) {
            Ok(())
        } else {
            Err(STATUS_ACCESS_VIOLATION)
        }
    }
    /// `ProbeForWrite` (spec §10.2): validate a user range is writable.
    pub fn probe_for_write(&self, addr: u64, len: u64) -> Result<(), u32> {
        if self.contains(addr, len, true) {
            Ok(())
        } else {
            Err(STATUS_ACCESS_VIOLATION)
        }
    }
}

#[cfg(test)]
mod tests;
