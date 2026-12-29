//! # `nt-syscall-abi` — the shared Nt*/Zw* SSN ABI table
//!
//! The **single source of truth** for the mapping between an `Nt*`/`Zw*` export name and its
//! **system-service number (SSN)**, shared between our Rust ntdll ([`crate`] consumers in
//! `nt-ntdll`) and the NT executive that services the calls.
//!
//! ## Why this crate exists (the SSN-collision dissolution)
//!
//! Historically each Windows version's *own* `ntdll` baked in its *own* SSN table, and those
//! tables collide (Win7 `NtAlpcConnectPort` = 113 collides with ReactOS `NtMapViewOfSection`
//! = 113). Because import resolution against ntdll is **by name** (`NtCreateFile` resolves
//! through ntdll's export; the SSN is an *internal* detail of the stub), owning ntdll makes the
//! SSN **our** free choice. We fix it ONCE, here, and both ends agree.
//!
//! ## Ground truth: the ReactOS `sysfuncs.lst` numbering (do NOT renumber)
//!
//! The SSN numbering is **`references/reactos/ntoskrnl/sysfuncs.lst`-derived**: the SSN of an
//! `Nt*` service is its **0-based line index** in that file. This is *exactly* the numbering the
//! NT executive already dispatches on (`components/ntos-executive` `SSN_NT_*` consts). Reusing it
//! is what makes owning ntdll **zero-churn on the executive** — the executive keeps dispatching
//! unchanged. Verified anchors (asserted in the tests): `NtClose = 27`, `NtCreateFile = 39`,
//! `NtOpenFile = 122`, `NtProtectVirtualMemory = 143`, `NtAllocateVirtualMemory = 18`, …
//!
//! ## The ALPC seam
//!
//! ReactOS implements no `NtAlpc*` service. LiberNT SMSS imports ALPC calls, so our ntdll
//! assigns them private SSNs above the legacy range. These numbers are internal to our
//! ntdll/executive pair, independent of the released LiberNT ntdll's numbering.
//!
//! `no_std`, pure data — every table is `const`; the whole thing is host-testable.

#![no_std]

pub mod native_context;
pub mod process_creation_trace;
pub mod service_argument_tail;
pub mod user_stack_args;
pub use native_context::NT_NATIVE_CONTEXT_SYSCALL_LABEL;

/// A single `Nt*` service's ABI entry: its canonical export name and its SSN.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NtSyscall {
    /// The canonical `Nt*` export name (e.g. `"NtCreateFile"`).
    pub name: &'static str,
    /// The system-service number (the immediate baked into the ntdll stub's `mov eax, <ssn>`).
    /// = the 0-based line index of this service in ReactOS `ntoskrnl/sysfuncs.lst`.
    pub ssn: u32,
}

/// A `Zw*` export that is an alias of an `Nt*` service (same SSN, kernel-previous-mode semantics).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ZwAlias {
    /// The `Zw*` export name.
    pub zw_name: &'static str,
    /// The underlying `Nt*` service name it aliases.
    pub nt_name: &'static str,
    /// The shared SSN.
    pub ssn: u32,
}

/// Base SSN for the ALPC surface implemented by our native ntdll/executive pair.
///
/// ReactOS `sysfuncs.lst` tops out at SSN 295. This range also stays below 0x1000, where the
/// executive routes GUI clients into the win32k shadow table after native-call normalization.
/// Native code imports ntdll by export name, leaving this numbering under our control.
pub const ALPC_SSN_BASE: u32 = 0x700;

/// ALPC services exported by this project's ntdll and admitted on its native
/// Call transport. The released DLL's own service numbers are not authority.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NativeAlpcService {
    AcceptConnectPort,
    ConnectPort,
    CreatePort,
    SendWaitReceivePort,
    DisconnectPort,
    ImpersonateClientOfPort,
}

impl NativeAlpcService {
    pub const fn argument_count(self) -> usize {
        match self {
            Self::AcceptConnectPort => 9,
            Self::ConnectPort => 11,
            Self::CreatePort => 3,
            Self::SendWaitReceivePort => 8,
            Self::DisconnectPort => 2,
            Self::ImpersonateClientOfPort => 3,
        }
    }

    pub const fn from_call(ssn: u64, native_call_transport: bool) -> Option<Self> {
        if !native_call_transport {
            return None;
        }
        match ssn {
            n if n == ALPC_SSN_BASE as u64 => Some(Self::AcceptConnectPort),
            n if n == (ALPC_SSN_BASE + 1) as u64 => Some(Self::ConnectPort),
            n if n == (ALPC_SSN_BASE + 2) as u64 => Some(Self::CreatePort),
            n if n == (ALPC_SSN_BASE + 3) as u64 => Some(Self::SendWaitReceivePort),
            n if n == NT_ALPC_DISCONNECT_PORT_SSN as u64 => Some(Self::DisconnectPort),
            n if n == NT_ALPC_IMPERSONATE_CLIENT_OF_PORT_SSN as u64 => {
                Some(Self::ImpersonateClientOfPort)
            }
            _ => None,
        }
    }
}

/// The executive's native ingress choice. ALPC has a retained Reply owner and
/// therefore enters before the ordinary dispatcher registration gate.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NativeIngressRoute {
    Alpc(NativeAlpcService),
    /// A scalar service whose native reply is an ULONG, owned by its physical worker route.
    ProcessorNumber,
    Table,
}

impl NativeIngressRoute {
    pub const fn select(ssn: u64, native_call_transport: bool,
        table_registered: bool) -> Option<Self> {
        // This ULONG service has no NTSTATUS refusal channel. Route it before the table
        // registration gate for both native Calls and raw UnknownSyscall ingress.
        if ssn == NT_GET_CURRENT_PROCESSOR_NUMBER_SSN as u64 {
            return Some(Self::ProcessorNumber);
        }
        if let Some(service) = NativeAlpcService::from_call(ssn, native_call_transport) {
            Some(Self::Alpc(service))
        } else if table_registered {
            Some(Self::Table)
        } else {
            None
        }
    }
}

/// Private service-number range for the additional native exports imported by the pinned
/// LiberNT kernel32.dll and advapi32.dll. These names have no ReactOS sysfuncs.lst number;
/// this range is internal to our ntdll/executive pair and is never LiberNT's own numbering.
/// It must remain below 0x1000: the executive routes service numbers at or above 0x1000 into
/// the win32k shadow table for GUI clients, including native calls after receive normalization.
pub const LIBERNT_BASE_SSN: u32 = 0x300;

/// `NtCreateProcessExWithHandleList`, private to our ntdll/executive pair: the process-creation
/// step of ntdll's NtCreateUserProcess composition when the caller passes PS_ATTRIBUTE_HANDLE_LIST.
pub const NT_CREATE_PROCESS_EX_WITH_HANDLE_LIST_SSN: u32 = LIBERNT_BASE_SSN + 12;

/// Reserved native SSNs for the remaining pinned LiberNT ntdll syscall export names.
/// These stay below the executive's 0x1000 win32k shadow-table routing boundary.
pub const LIBERNT_FULL_EXPORT_SSN_BASE: u32 = 0x400;

/// Zero-argument ULONG service. A refusal must be handled at ingress rather than replied as
/// an NTSTATUS-shaped processor index.
pub const NT_GET_CURRENT_PROCESSOR_NUMBER_SSN: u32 = LIBERNT_FULL_EXPORT_SSN_BASE + 70;

/// Translate a released LiberNT raw `syscall` number into our registered native
/// service number. The released `ntdll_vista.dll` threadpool calls its private
/// `NtAlertThreadByThreadId` and `NtWaitForAlertByThreadId` stubs with SSNs
/// 0x16c and 0x16d; our source-built ntdll uses distinct numbers through the
/// native Call transport. Keep the external numbers scoped to genuine
/// UnknownSyscall faults so they cannot alter our own ntdll/executive contract.
pub const fn normalize_external_raw_ssn(ssn: u64, native_call_transport: bool) -> u64 {
    if native_call_transport {
        return ssn;
    }
    match ssn {
        0x16c => (LIBERNT_FULL_EXPORT_SSN_BASE + 6) as u64,
        0x16d => (LIBERNT_FULL_EXPORT_SSN_BASE + 173) as u64,
        _ => ssn,
    }
}

/// ntdll_plan Step 6.A — the msginfo LABEL that marks a REQUEST as an NT native seL4-Call syscall
/// (our ntdll's `Nt*` stub → the executive over a real seL4 `Call`, NOT a Windows-`syscall`
/// UnknownSyscall trap). ASCII `"NT"` (0x4E54) — well clear of the kernel fault-type labels
/// (`UnknownSyscall`=2, `UserException`=3, `VMFault`=6), so the executive's service loop tells a
/// native-syscall message from a fault message by `mi>>12`. The single source of truth shared by OUR
/// ntdll (the stub side) and the executive (the recv side). See `nt_ntdll::native_call` for the full
/// wire layout (MR0=SSN, MR1=rsp, MR2..=argc+1=args; reply MR0=NTSTATUS).
pub const NT_NATIVE_SYSCALL_LABEL: u64 = 0x4E54;

/// Fixed words before the native syscall argument vector.
pub const NT_NATIVE_SYSCALL_PREFIX_WORDS: u64 = 2;

/// Exact native-call request length for a service with `argc` arguments.
pub const fn native_syscall_request_len(argc: u8) -> u64 {
    NT_NATIVE_SYSCALL_PREFIX_WORDS + argc as u64
}

/// seL4 message-info word for an exact native syscall request.
pub const fn native_syscall_message_info(argc: u8) -> u64 {
    (NT_NATIVE_SYSCALL_LABEL << 12) | native_syscall_request_len(argc)
}

/// The largest native request emitted by the generated NT stubs (two prefix words and up to
/// seventeen arguments). Capture these words before the receiver performs any nested IPC.
pub const NT_NATIVE_REQUEST_WORDS: usize =
    NT_NATIVE_SYSCALL_PREFIX_WORDS as usize + MAX_STUB_ARGS as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeSyscallRequest {
    wire_info: u64,
    length: usize,
    words: [u64; NT_NATIVE_REQUEST_WORDS],
}

impl NativeSyscallRequest {
    /// Fast message registers are passed by value; `read_tail` reads MR4 and later from the
    /// current receive. No caller may use the mutable IPC buffer as the request after this call.
    pub fn capture(
        info: u64,
        registers: [u64; 4],
        mut read_tail: impl FnMut(usize) -> u64,
    ) -> Option<Self> {
        if info >> 12 != NT_NATIVE_SYSCALL_LABEL {
            return None;
        }
        let length = (info & 0x7f) as usize;
        let mut words = [0; NT_NATIVE_REQUEST_WORDS];
        for index in 0..length.min(NT_NATIVE_REQUEST_WORDS) {
            words[index] = if index < registers.len() {
                registers[index]
            } else {
                read_tail(index)
            };
        }
        Some(Self { wire_info: info, length, words })
    }

    /// Original seL4 message info, before the executive's UnknownSyscall relabel.
    pub const fn wire_info(&self) -> u64 {
        self.wire_info
    }

    pub const fn length(&self) -> usize {
        self.length
    }

    pub fn word(&self, index: usize) -> Option<u64> {
        (index < self.length).then(|| self.words.get(index).copied()).flatten()
    }

    pub fn argument(&self, index: usize) -> Option<u64> {
        index.checked_add(NT_NATIVE_SYSCALL_PREFIX_WORDS as usize)
            .and_then(|word| self.word(word))
    }
}

/// Whether a captured native request may dispatch as the admitted Call: it must be a capture
/// of that exact Call, as its ingress row holds it (#731). The wire info, so the length, and
/// every word must match; an SSN match alone is message shape, not authority. Every native
/// Call also needs its two prefix words: a zero-word envelope cannot borrow a stale MR0 and
/// enter a zero-argument ULONG service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeCallRequestRefusal {
    MissingCapture,
    WireInfoMismatch,
    MissingPrefix,
    WordMismatch { index: usize },
    ExtraWord { index: usize },
}

/// Compare the captured request against the delivered Call and name the first mismatch.
/// The result is diagnostic as well as the executive's exact admission predicate.
pub fn native_call_request_match(
    request: Option<&NativeSyscallRequest>,
    call_info: u64,
    call_word: impl Fn(usize) -> Option<u64>,
) -> Result<(), NativeCallRequestRefusal> {
    let request = request.ok_or(NativeCallRequestRefusal::MissingCapture)?;
    if request.wire_info() != call_info {
        return Err(NativeCallRequestRefusal::WireInfoMismatch);
    }
    if request.word(1).is_none() {
        return Err(NativeCallRequestRefusal::MissingPrefix);
    }
    for index in 0..request.length() {
        if request.word(index).is_none() || request.word(index) != call_word(index) {
            return Err(NativeCallRequestRefusal::WordMismatch { index });
        }
    }
    if call_word(request.length()).is_some() {
        return Err(NativeCallRequestRefusal::ExtraWord { index: request.length() });
    }
    Ok(())
}

pub fn native_call_request_admitted(
    request: Option<&NativeSyscallRequest>,
    call_info: u64,
    call_word: impl Fn(usize) -> Option<u64>,
) -> bool {
    native_call_request_match(request, call_info, call_word).is_ok()
}

/// The native-call ingress disposition for the zero-argument processor-number service.
/// Only an exact request may enter its deferred physical worker route. A blocked or malformed
/// request must retain or cancel its own Reply; neither is an NTSTATUS-shaped ULONG result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZeroArgProcessorIngress {
    NotTarget,
    ParkExactCall,
    BlockedByPriorOwner,
    RejectMalformed,
}

pub fn zero_arg_processor_ingress(
    request: Option<&NativeSyscallRequest>,
    target_ssn: u64,
    prior_owner_conflict: bool,
) -> ZeroArgProcessorIngress {
    let Some(request) = request else { return ZeroArgProcessorIngress::NotTarget; };
    if request.word(0) != Some(target_ssn) { return ZeroArgProcessorIngress::NotTarget; }
    if request.length() != native_syscall_request_len(0) as usize {
        ZeroArgProcessorIngress::RejectMalformed
    } else if prior_owner_conflict {
        ZeroArgProcessorIngress::BlockedByPriorOwner
    } else {
        ZeroArgProcessorIngress::ParkExactCall
    }
}

/// Private executive-to-ntdll reply marker requesting that a parked native seL4-Call syscall be
/// reissued with the restored request MRs. It is deliberately outside the 32-bit NTSTATUS domain.
pub const NT_NATIVE_RETRY_REPLY: u64 = 0x4E54_5254_5259_0001;

/// Words in a hosted x86-64 UnknownSyscall reply: RAX, RBX, RCX, RDX, RSI, RDI, RBP, R8-R15,
/// then the instruction pointer, stack pointer and flags.
pub const UNKNOWN_SYSCALL_REPLY_WORDS: usize = 18;

/// The reply that makes a parked syscall enter the executive again instead of returning a
/// status. Nothing has been captured from the first entry: the caller restages its arguments.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SyscallRetryReply {
    length: usize,
    words: [u64; UNKNOWN_SYSCALL_REPLY_WORDS],
}

impl SyscallRetryReply {
    /// Native seL4-Call transport: the exact six-word envelope led by
    /// [`NT_NATIVE_RETRY_REPLY`]. The stub restages every argument from its own stack vector,
    /// so `request` is not authoritative.
    pub const fn native_call(request: [u64; 5]) -> Self {
        let mut words = [0; UNKNOWN_SYSCALL_REPLY_WORDS];
        words[0] = NT_NATIVE_RETRY_REPLY;
        let mut index = 0;
        while index < request.len() {
            words[index + 1] = request[index];
            index += 1;
        }
        Self { length: 6, words }
    }

    /// UnknownSyscall transport: restore the entry registers with RAX holding the service
    /// number and resume at the `syscall` instruction itself.
    pub const fn unknown_syscall(
        service_number: u64,
        registers: [u64; UNKNOWN_SYSCALL_REPLY_WORDS],
        retry_ip: u64,
        resume_sp: u64,
        resume_flags: u64,
    ) -> Self {
        let mut words = registers;
        words[0] = service_number;
        words[15] = retry_ip;
        words[16] = resume_sp;
        words[17] = resume_flags;
        Self { length: UNKNOWN_SYSCALL_REPLY_WORDS, words }
    }

    /// UnknownSyscall transport for a caller that was parked without its entry registers: they are
    /// still in its thread. `context` is a `seL4_UserContext` of 20 words; its instruction
    /// pointer is not current after a system call, so the parked coordinates are used instead.
    pub fn parked_unknown_syscall(
        context: &[u64; 20],
        resume_ip: u64,
        resume_sp: u64,
        resume_flags: u64,
    ) -> Option<Self> {
        const RAX: usize = 3;
        let mut registers = [0; UNKNOWN_SYSCALL_REPLY_WORDS];
        registers[..15].copy_from_slice(&context[RAX..RAX + 15]);
        let retry_ip = unknown_syscall_retry_ip(resume_ip)?;
        Some(Self::unknown_syscall(registers[0], registers, retry_ip, resume_sp, resume_flags))
    }

    pub const fn length(&self) -> usize {
        self.length
    }

    pub const fn words(&self) -> &[u64; UNKNOWN_SYSCALL_REPLY_WORDS] {
        &self.words
    }
}

/// Length of `syscall` (0F 05). On x86_64 the kernel raises an UnknownSyscall fault only from
/// its SYSCALL entry, so this is the entry instruction of every unknown-syscall ingress.
pub const SYSCALL_INSTRUCTION_LENGTH: u64 = 2;

/// Address of the `syscall` instruction that returned to `resume_ip`, for a reissue. Like a
/// ReactOS trap handler rewinding by its trap instruction's architectural length, the entry
/// kind fixes the length: no user memory is read, so a trimmed code page cannot fail a valid
/// call. `None` only for a frame no SYSCALL could have produced.
pub const fn unknown_syscall_retry_ip(resume_ip: u64) -> Option<u64> {
    resume_ip.checked_sub(SYSCALL_INSTRUCTION_LENGTH)
}

/// Resume coordinates retained for deferred syscall and callback handling.
///
/// These coordinates are metadata, not a register restore image. Ordinary completion sends only
/// the terminal status through the retained Reply capability, preserving canonical TCB state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ParkedSyscallReply {
    resume: [u64; 3],
}

impl Default for ParkedSyscallReply {
    fn default() -> Self {
        Self::native_call()
    }
}

impl ParkedSyscallReply {
    /// Retain an ordinary native seL4-Call continuation.
    pub const fn native_call() -> Self {
        Self {
            resume: [0; 3],
        }
    }

    /// Retain a hosted x86-64 UnknownSyscall continuation.
    pub const fn unknown_syscall(
        resume_ip: u64,
        resume_sp: u64,
        resume_flags: u64,
    ) -> Self {
        Self {
            resume: [resume_ip, resume_sp, resume_flags],
        }
    }

    /// Saved user instruction pointer for a hosted UnknownSyscall continuation.
    pub const fn resume_ip(self) -> u64 {
        self.resume[0]
    }

    /// Saved user stack pointer for a hosted UnknownSyscall continuation.
    pub const fn resume_sp(self) -> u64 {
        self.resume[1]
    }

    /// Saved user flags for a hosted UnknownSyscall continuation.
    pub const fn resume_flags(self) -> u64 {
        self.resume[2]
    }
}

/// TEB VA used by the SEC_IMAGE hosted-process main thread.
///
/// Native syscall stubs read this value through the standard x64 `gs:[0x30]` TEB self pointer.
pub const NT_NATIVE_SEC_IMAGE_MAIN_TEB_VA: u64 = 0x0000_0100_1600_0000;

/// TEB VA used by the older isolated-PE main-thread path.
pub const NT_NATIVE_PE_MAIN_TEB_VA: u64 = 0x0000_0100_0057_0000;

/// IPC-buffer VA shared by the two main-thread layouts (in their separate VSpaces).
pub const NT_NATIVE_MAIN_IPC_BUFFER_VA: u64 = 0x0000_0100_105F_B000;

/// Distance between a hosted worker's TEB and its dedicated IPC-buffer mapping.
pub const NT_NATIVE_WORKER_IPC_BUFFER_DELTA: u64 = 0x0001_0000;

/// Select the native seL4 IPC-buffer VA for the thread whose TEB is at `teb`.
///
/// The two historical main-thread layouts retain their fixed IPC-buffer VA. Runtime workers use
/// dedicated buffers one 64-KiB allocation unit below their TEB, so concurrent native calls cannot
/// overwrite another thread's MR4/MR5 spill words.
#[inline]
pub const fn native_ipc_buffer_va(teb: u64) -> u64 {
    if teb == NT_NATIVE_SEC_IMAGE_MAIN_TEB_VA || teb == NT_NATIVE_PE_MAIN_TEB_VA {
        NT_NATIVE_MAIN_IPC_BUFFER_VA
    } else {
        teb - NT_NATIVE_WORKER_IPC_BUFFER_DELTA
    }
}

/// The complete required `Nt*` SSN table: the hosted ReactOS x64 import set
/// (smss/csrss/winlogon/services/lsass + kernel32/user32/gdi32/advapi32/
/// rpcrt4/csrsrv/basesrv/winsrv/… — measured 2026-07-16, see `ntdll_plan.md` Step 1 Results),
/// plus ntdll-internal `NtSecureConnectPort` and `NtCallbackReturn`, each paired with its
/// `sysfuncs.lst`-derived SSN. Sorted by SSN.
pub const NT_SYSCALLS: &[NtSyscall] = &[
    n("NtAcceptConnectPort", 0),
    n("NtAccessCheck", 1),
    n("NtAccessCheckAndAuditAlarm", 2),
    n("NtAccessCheckByType", 3),
    n("NtAccessCheckByTypeAndAuditAlarm", 4),
    n("NtAccessCheckByTypeResultList", 5),
    n("NtAccessCheckByTypeResultListAndAuditAlarm", 6),
    n("NtAccessCheckByTypeResultListAndAuditAlarmByHandle", 7),
    n("NtAddAtom", 8),
    n("NtAdjustGroupsToken", 11),
    n("NtAdjustPrivilegesToken", 12),
    n("NtAllocateLocallyUniqueId", 15),
    n("NtAllocateUserPhysicalPages", 16),
    n("NtAllocateVirtualMemory", 18),
    n("NtApphelpCacheControl", 19),
    n("NtAssignProcessToJobObject", 21),
    n("NtCallbackReturn", 22),
    n("NtCancelDeviceWakeupRequest", 23),
    n("NtCancelIoFile", 24),
    n("NtCancelTimer", 25),
    n("NtClearEvent", 26),
    n("NtClose", 27),
    n("NtCloseObjectAuditAlarm", 28),
    n("NtCompleteConnectPort", 31),
    n("NtConnectPort", 33),
    n("NtContinue", 34),
    n("NtCreateDebugObject", 35),
    n("NtCreateDirectoryObject", 36),
    n("NtCreateEvent", 37),
    n("NtCreateFile", 39),
    n("NtCreateIoCompletion", 40),
    n("NtCreateJobObject", 41),
    n("NtCreateJobSet", 42),
    n("NtCreateKey", 43),
    n("NtCreateMailslotFile", 44),
    n("NtCreateMutant", 45),
    n("NtCreateNamedPipeFile", 46),
    n("NtCreatePagingFile", 47),
    n("NtCreatePort", 48),
    n("NtCreateProcess", 49),
    n("NtCreateProcessEx", 50),
    n("NtCreateSection", 52),
    n("NtCreateSemaphore", 53),
    n("NtCreateSymbolicLinkObject", 54),
    n("NtCreateThread", 55),
    n("NtCreateTimer", 56),
    n("NtCreateToken", 57),
    n("NtDebugActiveProcess", 59),
    n("NtDebugContinue", 60),
    n("NtDelayExecution", 61),
    n("NtDeleteAtom", 62),
    n("NtDeleteKey", 66),
    n("NtDeleteObjectAuditAlarm", 67),
    n("NtDeleteValueKey", 68),
    n("NtDeviceIoControlFile", 69),
    n("NtDisplayString", 70),
    n("NtDuplicateObject", 71),
    n("NtDuplicateToken", 72),
    n("NtEnumerateKey", 75),
    n("NtEnumerateValueKey", 77),
    n("NtFilterToken", 79),
    n("NtFindAtom", 80),
    n("NtFlushBuffersFile", 81),
    n("NtFlushInstructionCache", 82),
    n("NtFlushKey", 83),
    n("NtFlushVirtualMemory", 84),
    n("NtFreeUserPhysicalPages", 86),
    n("NtFreeVirtualMemory", 87),
    n("NtFsControlFile", 88),
    n("NtGetContextThread", 89),
    n("NtGetDevicePowerState", 90),
    n("NtGetPlugPlayEvent", 91),
    n("NtGetWriteWatch", 92),
    n("NtImpersonateAnonymousToken", 93),
    n("NtImpersonateClientOfPort", 94),
    n("NtImpersonateThread", 95),
    n("NtInitializeRegistry", 96),
    n("NtInitiatePowerAction", 97),
    n("NtIsProcessInJob", 98),
    n("NtIsSystemResumeAutomatic", 99),
    n("NtListenPort", 100),
    n("NtLoadDriver", 101),
    n("NtLoadKey", 102),
    n("NtLoadKey2", 103),
    n("NtLoadKeyEx", 104),
    n("NtLockFile", 105),
    n("NtLockVirtualMemory", 108),
    n("NtMakePermanentObject", 109),
    n("NtMakeTemporaryObject", 110),
    n("NtMapUserPhysicalPages", 111),
    n("NtMapUserPhysicalPagesScatter", 112),
    n("NtMapViewOfSection", 113),
    n("NtNotifyChangeDirectoryFile", 116),
    n("NtNotifyChangeKey", 117),
    n("NtOpenDirectoryObject", 119),
    n("NtOpenEvent", 120),
    n("NtOpenEventPair", 121),
    n("NtOpenFile", 122),
    n("NtOpenIoCompletion", 123),
    n("NtOpenJobObject", 124),
    n("NtOpenKey", 125),
    n("NtOpenMutant", 126),
    n("NtOpenObjectAuditAlarm", 127),
    n("NtOpenProcess", 128),
    n("NtOpenProcessToken", 129),
    n("NtOpenProcessTokenEx", 130),
    n("NtOpenSection", 131),
    n("NtOpenSemaphore", 132),
    n("NtOpenSymbolicLinkObject", 133),
    n("NtOpenThread", 134),
    n("NtOpenThreadToken", 135),
    n("NtOpenThreadTokenEx", 136),
    n("NtOpenTimer", 137),
    n("NtPlugPlayControl", 138),
    n("NtPowerInformation", 139),
    n("NtPrivilegeCheck", 140),
    n("NtPrivilegeObjectAuditAlarm", 141),
    n("NtPrivilegedServiceAuditAlarm", 142),
    n("NtProtectVirtualMemory", 143),
    n("NtPulseEvent", 144),
    n("NtQueryAttributesFile", 145),
    n("NtQueryDebugFilterState", 148),
    n("NtQueryDefaultLocale", 149),
    n("NtQueryDefaultUILanguage", 150),
    n("NtQueryDirectoryFile", 151),
    n("NtQueryDirectoryObject", 152),
    n("NtQueryEaFile", 154),
    n("NtQueryEvent", 155),
    n("NtQueryFullAttributesFile", 156),
    n("NtQueryInformationAtom", 157),
    n("NtQueryInformationFile", 158),
    n("NtQueryInformationJobObject", 159),
    n("NtQueryInformationProcess", 161),
    n("NtQueryInformationThread", 162),
    n("NtQueryInformationToken", 163),
    n("NtQueryInstallUILanguage", 164),
    n("NtQueryIoCompletion", 166),
    n("NtQueryKey", 167),
    n("NtQueryMutant", 169),
    n("NtQueryObject", 170),
    n("NtQueryPerformanceCounter", 173),
    n("NtQueryQuotaInformationFile", 174),
    n("NtQuerySection", 175),
    n("NtQuerySecurityObject", 176),
    n("NtQuerySemaphore", 177),
    n("NtQuerySymbolicLinkObject", 178),
    n("NtQuerySystemEnvironmentValueEx", 180),
    n("NtQuerySystemInformation", 181),
    n("NtQuerySystemTime", 182),
    n("NtQueryTimer", 183),
    n("NtQueryValueKey", 185),
    n("NtQueryVirtualMemory", 186),
    n("NtQueryVolumeInformationFile", 187),
    n("NtQueueApcThread", 188),
    n("NtRaiseException", 189),
    n("NtRaiseHardError", 190),
    n("NtReadFile", 191),
    n("NtReadFileScatter", 192),
    n("NtReadVirtualMemory", 194),
    n("NtRegisterThreadTerminatePort", 195),
    n("NtReleaseMutant", 196),
    n("NtReleaseSemaphore", 197),
    n("NtRemoveIoCompletion", 198),
    n("NtRemoveProcessDebug", 199),
    n("NtRenameKey", 200),
    n("NtReplaceKey", 201),
    n("NtReplyPort", 202),
    n("NtReplyWaitReceivePort", 203),
    n("NtRequestDeviceWakeup", 206),
    n("NtRequestWaitReplyPort", 208),
    n("NtRequestWakeupLatency", 209),
    n("NtResetEvent", 210),
    n("NtResetWriteWatch", 211),
    n("NtRestoreKey", 212),
    n("NtResumeProcess", 213),
    n("NtResumeThread", 214),
    n("NtSaveKey", 215),
    n("NtSaveKeyEx", 216),
    n("NtSecureConnectPort", 218),
    n("NtSetContextThread", 221),
    n("NtSetDebugFilterState", 222),
    n("NtSetDefaultHardErrorPort", 223),
    n("NtSetDefaultLocale", 224),
    n("NtSetDefaultUILanguage", 225),
    n("NtSetEaFile", 227),
    n("NtSetEvent", 228),
    n("NtSetInformationDebugObject", 232),
    n("NtSetInformationFile", 233),
    n("NtSetInformationJobObject", 234),
    n("NtSetInformationObject", 236),
    n("NtSetInformationProcess", 237),
    n("NtSetInformationThread", 238),
    n("NtSetInformationToken", 239),
    n("NtSetIoCompletion", 241),
    n("NtSetQuotaInformationFile", 245),
    n("NtSetSecurityObject", 246),
    n("NtSetSystemEnvironmentValueEx", 248),
    n("NtSetSystemInformation", 249),
    n("NtSetSystemPowerState", 250),
    n("NtSetSystemTime", 251),
    n("NtSetThreadExecutionState", 252),
    n("NtSetTimer", 253),
    n("NtSetTimerResolution", 254),
    n("NtSetUuidSeed", 255),
    n("NtSetValueKey", 256),
    n("NtSetVolumeInformationFile", 257),
    n("NtShutdownSystem", 258),
    n("NtSignalAndWaitForSingleObject", 259),
    n("NtSuspendProcess", 262),
    n("NtSuspendThread", 263),
    n("NtTerminateJobObject", 265),
    n("NtTerminateProcess", 266),
    n("NtTerminateThread", 267),
    n("NtTestAlert", 268),
    n("NtTraceEvent", 269),
    n("NtUnloadDriver", 271),
    n("NtUnloadKey", 272),
    n("NtUnloadKey2", 273),
    n("NtUnloadKeyEx", 274),
    n("NtUnlockFile", 275),
    n("NtUnlockVirtualMemory", 276),
    n("NtUnmapViewOfSection", 277),
    n("NtWaitForDebugEvent", 279),
    n("NtWaitForMultipleObjects", 280),
    n("NtWaitForSingleObject", 281),
    n("NtWriteFile", 284),
    n("NtWriteFileGather", 285),
    n("NtWriteVirtualMemory", 287),
    n("NtYieldExecution", 288),
    n("NtCreateKeyedEvent", 289),
    n("NtReleaseKeyedEvent", 291),
    n("NtWaitForKeyedEvent", 292),
    n("NtCancelIoFileEx", LIBERNT_BASE_SSN),
    n("NtCompareObjects", LIBERNT_BASE_SSN + 1),
    n("NtCreateLowBoxToken", LIBERNT_BASE_SSN + 2),
    n("NtCreatePrivateNamespace", LIBERNT_BASE_SSN + 3),
    n("NtCreateUserProcess", LIBERNT_BASE_SSN + 4),
    n("NtDeletePrivateNamespace", LIBERNT_BASE_SSN + 5),
    n("NtGetNlsSectionPtr", LIBERNT_BASE_SSN + 6),
    n("NtOpenPrivateNamespace", LIBERNT_BASE_SSN + 7),
    n("NtQuerySystemInformationEx", LIBERNT_BASE_SSN + 8),
    n("NtRemoveIoCompletionEx", LIBERNT_BASE_SSN + 9),
    n("NtSetInformationVirtualMemory", LIBERNT_BASE_SSN + 10),
    n("NtTraceControl", LIBERNT_BASE_SSN + 11),
    // Not an NT export: the process-creation step of our ntdll's NtCreateUserProcess
    // composition when the caller passes PS_ATTRIBUTE_HANDLE_LIST. The nine NtCreateProcessEx
    // arguments, then the handle array and its byte size.
    n("NtCreateProcessExWithHandleList", NT_CREATE_PROCESS_EX_WITH_HANDLE_LIST_SSN),
    n("NtAcquireCMFViewOwnership", LIBERNT_FULL_EXPORT_SSN_BASE + 0),
    n("NtAddBootEntry", LIBERNT_FULL_EXPORT_SSN_BASE + 1),
    n("NtAddDriverEntry", LIBERNT_FULL_EXPORT_SSN_BASE + 2),
    n("NtAlertMultipleThreadByThreadId", LIBERNT_FULL_EXPORT_SSN_BASE + 3),
    n("NtAlertResumeThread", LIBERNT_FULL_EXPORT_SSN_BASE + 4),
    n("NtAlertThread", LIBERNT_FULL_EXPORT_SSN_BASE + 5),
    n("NtAlertThreadByThreadId", LIBERNT_FULL_EXPORT_SSN_BASE + 6),
    n("NtAllocateReserveObject", LIBERNT_FULL_EXPORT_SSN_BASE + 7),
    n("NtAllocateUuids", LIBERNT_FULL_EXPORT_SSN_BASE + 8),
    n("NtAllocateVirtualMemoryEx", LIBERNT_FULL_EXPORT_SSN_BASE + 9),
    n("NtAlpcCancelMessage", LIBERNT_FULL_EXPORT_SSN_BASE + 10),
    n("NtAlpcConnectPortEx", LIBERNT_FULL_EXPORT_SSN_BASE + 11),
    n("NtAlpcCreatePortSection", LIBERNT_FULL_EXPORT_SSN_BASE + 12),
    n("NtAlpcCreateResourceReserve", LIBERNT_FULL_EXPORT_SSN_BASE + 13),
    n("NtAlpcCreateSectionView", LIBERNT_FULL_EXPORT_SSN_BASE + 14),
    n("NtAlpcCreateSecurityContext", LIBERNT_FULL_EXPORT_SSN_BASE + 15),
    n("NtAlpcDeletePortSection", LIBERNT_FULL_EXPORT_SSN_BASE + 16),
    n("NtAlpcDeleteResourceReserve", LIBERNT_FULL_EXPORT_SSN_BASE + 17),
    n("NtAlpcDeleteSectionView", LIBERNT_FULL_EXPORT_SSN_BASE + 18),
    n("NtAlpcDeleteSecurityContext", LIBERNT_FULL_EXPORT_SSN_BASE + 19),
    n("NtAlpcDisconnectPort", NT_ALPC_DISCONNECT_PORT_SSN),
    n("NtAlpcImpersonateClientContainerOfPort", LIBERNT_FULL_EXPORT_SSN_BASE + 21),
    n("NtAlpcImpersonateClientOfPort", NT_ALPC_IMPERSONATE_CLIENT_OF_PORT_SSN),
    n("NtAlpcOpenSenderProcess", LIBERNT_FULL_EXPORT_SSN_BASE + 23),
    n("NtAlpcOpenSenderThread", LIBERNT_FULL_EXPORT_SSN_BASE + 24),
    n("NtAlpcQueryInformation", LIBERNT_FULL_EXPORT_SSN_BASE + 25),
    n("NtAlpcQueryInformationMessage", LIBERNT_FULL_EXPORT_SSN_BASE + 26),
    n("NtAlpcRevokeSecurityContext", LIBERNT_FULL_EXPORT_SSN_BASE + 27),
    n("NtAlpcSetInformation", LIBERNT_FULL_EXPORT_SSN_BASE + 28),
    n("NtAreMappedFilesTheSame", LIBERNT_FULL_EXPORT_SSN_BASE + 29),
    n("NtAssociateWaitCompletionPacket", LIBERNT_FULL_EXPORT_SSN_BASE + 30),
    n("NtCancelSynchronousIoFile", LIBERNT_FULL_EXPORT_SSN_BASE + 31),
    n("NtCancelWaitCompletionPacket", LIBERNT_FULL_EXPORT_SSN_BASE + 32),
    n("NtCommitComplete", LIBERNT_FULL_EXPORT_SSN_BASE + 33),
    n("NtCommitEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 34),
    n("NtCommitTransaction", LIBERNT_FULL_EXPORT_SSN_BASE + 35),
    n("NtCompactKeys", LIBERNT_FULL_EXPORT_SSN_BASE + 36),
    n("NtCompareTokens", LIBERNT_FULL_EXPORT_SSN_BASE + 37),
    n("NtCompressKey", LIBERNT_FULL_EXPORT_SSN_BASE + 38),
    n("NtContinueEx", LIBERNT_FULL_EXPORT_SSN_BASE + 39),
    n("NtConvertBetweenAuxiliaryCounterAndPerformanceCounter", LIBERNT_FULL_EXPORT_SSN_BASE + 40),
    n("NtCreateEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 41),
    n("NtCreateEventPair", LIBERNT_FULL_EXPORT_SSN_BASE + 42),
    n("NtCreateKeyTransacted", LIBERNT_FULL_EXPORT_SSN_BASE + 43),
    n("NtCreateProfile", LIBERNT_FULL_EXPORT_SSN_BASE + 44),
    n("NtCreateResourceManager", LIBERNT_FULL_EXPORT_SSN_BASE + 45),
    n("NtCreateSectionEx", LIBERNT_FULL_EXPORT_SSN_BASE + 46),
    n("NtCreateThreadEx", LIBERNT_FULL_EXPORT_SSN_BASE + 47),
    n("NtCreateTransaction", LIBERNT_FULL_EXPORT_SSN_BASE + 48),
    n("NtCreateTransactionManager", LIBERNT_FULL_EXPORT_SSN_BASE + 49),
    n("NtCreateWaitCompletionPacket", LIBERNT_FULL_EXPORT_SSN_BASE + 50),
    n("NtCreateWaitablePort", LIBERNT_FULL_EXPORT_SSN_BASE + 51),
    n("NtCreateWnfStateName", LIBERNT_FULL_EXPORT_SSN_BASE + 52),
    n("NtCreateWorkerFactory", LIBERNT_FULL_EXPORT_SSN_BASE + 53),
    n("NtDeleteBootEntry", LIBERNT_FULL_EXPORT_SSN_BASE + 54),
    n("NtDeleteDriverEntry", LIBERNT_FULL_EXPORT_SSN_BASE + 55),
    n("NtDeleteFile", LIBERNT_FULL_EXPORT_SSN_BASE + 56),
    n("NtDeleteWnfStateData", LIBERNT_FULL_EXPORT_SSN_BASE + 57),
    n("NtDeleteWnfStateName", LIBERNT_FULL_EXPORT_SSN_BASE + 58),
    n("NtEnumerateBootEntries", LIBERNT_FULL_EXPORT_SSN_BASE + 59),
    n("NtEnumerateDriverEntries", LIBERNT_FULL_EXPORT_SSN_BASE + 60),
    n("NtEnumerateSystemEnvironmentValuesEx", LIBERNT_FULL_EXPORT_SSN_BASE + 61),
    n("NtEnumerateTransactionObject", LIBERNT_FULL_EXPORT_SSN_BASE + 62),
    n("NtExtendSection", LIBERNT_FULL_EXPORT_SSN_BASE + 63),
    n("NtFlushBuffersFileEx", LIBERNT_FULL_EXPORT_SSN_BASE + 64),
    n("NtFlushInstallUILanguage", LIBERNT_FULL_EXPORT_SSN_BASE + 65),
    n("NtFlushProcessWriteBuffers", LIBERNT_FULL_EXPORT_SSN_BASE + 66),
    n("NtFlushWriteBuffer", LIBERNT_FULL_EXPORT_SSN_BASE + 67),
    n("NtFreezeRegistry", LIBERNT_FULL_EXPORT_SSN_BASE + 68),
    n("NtFreezeTransactions", LIBERNT_FULL_EXPORT_SSN_BASE + 69),
    n("NtGetCurrentProcessorNumber", NT_GET_CURRENT_PROCESSOR_NUMBER_SSN),
    n("NtGetCurrentProcessorNumberEx", LIBERNT_FULL_EXPORT_SSN_BASE + 71),
    n("NtGetMUIRegistryInfo", LIBERNT_FULL_EXPORT_SSN_BASE + 72),
    n("NtGetNextProcess", LIBERNT_FULL_EXPORT_SSN_BASE + 73),
    n("NtGetNextThread", LIBERNT_FULL_EXPORT_SSN_BASE + 74),
    n("NtGetNotificationResourceManager", LIBERNT_FULL_EXPORT_SSN_BASE + 75),
    n("NtInitializeNlsFiles", LIBERNT_FULL_EXPORT_SSN_BASE + 76),
    n("NtIsUILanguageComitted", LIBERNT_FULL_EXPORT_SSN_BASE + 77),
    n("NtLockProductActivationKeys", LIBERNT_FULL_EXPORT_SSN_BASE + 78),
    n("NtLockRegistryKey", LIBERNT_FULL_EXPORT_SSN_BASE + 79),
    n("NtMapCMFModule", LIBERNT_FULL_EXPORT_SSN_BASE + 80),
    n("NtMapViewOfSectionEx", LIBERNT_FULL_EXPORT_SSN_BASE + 81),
    n("NtModifyBootEntry", LIBERNT_FULL_EXPORT_SSN_BASE + 82),
    n("NtModifyDriverEntry", LIBERNT_FULL_EXPORT_SSN_BASE + 83),
    n("NtNotifyChangeDirectoryFileEx", LIBERNT_FULL_EXPORT_SSN_BASE + 84),
    n("NtNotifyChangeMultipleKeys", LIBERNT_FULL_EXPORT_SSN_BASE + 85),
    n("NtOpenEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 86),
    n("NtOpenKeyEx", LIBERNT_FULL_EXPORT_SSN_BASE + 87),
    n("NtOpenKeyTransacted", LIBERNT_FULL_EXPORT_SSN_BASE + 88),
    n("NtOpenKeyTransactedEx", LIBERNT_FULL_EXPORT_SSN_BASE + 89),
    n("NtOpenKeyedEvent", LIBERNT_FULL_EXPORT_SSN_BASE + 90),
    n("NtOpenResourceManager", LIBERNT_FULL_EXPORT_SSN_BASE + 91),
    n("NtOpenSession", LIBERNT_FULL_EXPORT_SSN_BASE + 92),
    n("NtOpenTransaction", LIBERNT_FULL_EXPORT_SSN_BASE + 93),
    n("NtOpenTransactionManager", LIBERNT_FULL_EXPORT_SSN_BASE + 94),
    n("NtPrePrepareComplete", LIBERNT_FULL_EXPORT_SSN_BASE + 95),
    n("NtPrePrepareEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 96),
    n("NtPrepareComplete", LIBERNT_FULL_EXPORT_SSN_BASE + 97),
    n("NtPrepareEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 98),
    n("NtPropagationComplete", LIBERNT_FULL_EXPORT_SSN_BASE + 99),
    n("NtPropagationFailed", LIBERNT_FULL_EXPORT_SSN_BASE + 100),
    n("NtQueryBootEntryOrder", LIBERNT_FULL_EXPORT_SSN_BASE + 101),
    n("NtQueryBootOptions", LIBERNT_FULL_EXPORT_SSN_BASE + 102),
    n("NtQueryDirectoryFileEx", LIBERNT_FULL_EXPORT_SSN_BASE + 103),
    n("NtQueryDriverEntryOrder", LIBERNT_FULL_EXPORT_SSN_BASE + 104),
    n("NtQueryInformationByName", LIBERNT_FULL_EXPORT_SSN_BASE + 105),
    n("NtQueryInformationEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 106),
    n("NtQueryInformationPort", LIBERNT_FULL_EXPORT_SSN_BASE + 107),
    n("NtQueryInformationResourceManager", LIBERNT_FULL_EXPORT_SSN_BASE + 108),
    n("NtQueryInformationTransaction", LIBERNT_FULL_EXPORT_SSN_BASE + 109),
    n("NtQueryInformationTransactionManager", LIBERNT_FULL_EXPORT_SSN_BASE + 110),
    n("NtQueryInformationWorkerFactory", LIBERNT_FULL_EXPORT_SSN_BASE + 111),
    n("NtQueryIntervalProfile", LIBERNT_FULL_EXPORT_SSN_BASE + 112),
    n("NtQueryLicenseValue", LIBERNT_FULL_EXPORT_SSN_BASE + 113),
    n("NtQueryMultipleValueKey", LIBERNT_FULL_EXPORT_SSN_BASE + 114),
    n("NtQueryOpenSubKeys", LIBERNT_FULL_EXPORT_SSN_BASE + 115),
    n("NtQueryOpenSubKeysEx", LIBERNT_FULL_EXPORT_SSN_BASE + 116),
    n("NtQueryPortInformationProcess", LIBERNT_FULL_EXPORT_SSN_BASE + 117),
    n("NtQuerySystemEnvironmentValue", LIBERNT_FULL_EXPORT_SSN_BASE + 118),
    n("NtQueryTimerResolution", LIBERNT_FULL_EXPORT_SSN_BASE + 119),
    n("NtQueryWnfStateData", LIBERNT_FULL_EXPORT_SSN_BASE + 120),
    n("NtQueryWnfStateNameInformation", LIBERNT_FULL_EXPORT_SSN_BASE + 121),
    n("NtQueueApcThreadEx", LIBERNT_FULL_EXPORT_SSN_BASE + 122),
    n("NtQueueApcThreadEx2", LIBERNT_FULL_EXPORT_SSN_BASE + 123),
    n("NtReadOnlyEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 124),
    n("NtReadRequestData", LIBERNT_FULL_EXPORT_SSN_BASE + 125),
    n("NtRecoverEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 126),
    n("NtRecoverResourceManager", LIBERNT_FULL_EXPORT_SSN_BASE + 127),
    n("NtRecoverTransactionManager", LIBERNT_FULL_EXPORT_SSN_BASE + 128),
    n("NtRegisterProtocolAddressInformation", LIBERNT_FULL_EXPORT_SSN_BASE + 129),
    n("NtReleaseCMFViewOwnership", LIBERNT_FULL_EXPORT_SSN_BASE + 130),
    n("NtReleaseWorkerFactoryWorker", LIBERNT_FULL_EXPORT_SSN_BASE + 131),
    n("NtRenameTransactionManager", LIBERNT_FULL_EXPORT_SSN_BASE + 132),
    n("NtReplacePartitionUnit", LIBERNT_FULL_EXPORT_SSN_BASE + 133),
    n("NtReplyWaitReceivePortEx", LIBERNT_FULL_EXPORT_SSN_BASE + 134),
    n("NtReplyWaitReplyPort", LIBERNT_FULL_EXPORT_SSN_BASE + 135),
    n("NtRequestPort", LIBERNT_FULL_EXPORT_SSN_BASE + 136),
    n("NtRollbackComplete", LIBERNT_FULL_EXPORT_SSN_BASE + 137),
    n("NtRollbackEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 138),
    n("NtRollbackTransaction", LIBERNT_FULL_EXPORT_SSN_BASE + 139),
    n("NtRollforwardTransactionManager", LIBERNT_FULL_EXPORT_SSN_BASE + 140),
    n("NtSaveMergedKeys", LIBERNT_FULL_EXPORT_SSN_BASE + 141),
    n("NtSetBootEntryOrder", LIBERNT_FULL_EXPORT_SSN_BASE + 142),
    n("NtSetBootOptions", LIBERNT_FULL_EXPORT_SSN_BASE + 143),
    n("NtSetDriverEntryOrder", LIBERNT_FULL_EXPORT_SSN_BASE + 144),
    n("NtSetEventBoostPriority", LIBERNT_FULL_EXPORT_SSN_BASE + 145),
    n("NtSetHighEventPair", LIBERNT_FULL_EXPORT_SSN_BASE + 146),
    n("NtSetHighWaitLowEventPair", LIBERNT_FULL_EXPORT_SSN_BASE + 147),
    n("NtSetInformationEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 148),
    n("NtSetInformationKey", LIBERNT_FULL_EXPORT_SSN_BASE + 149),
    n("NtSetInformationResourceManager", LIBERNT_FULL_EXPORT_SSN_BASE + 150),
    n("NtSetInformationTransaction", LIBERNT_FULL_EXPORT_SSN_BASE + 151),
    n("NtSetInformationTransactionManager", LIBERNT_FULL_EXPORT_SSN_BASE + 152),
    n("NtSetInformationWorkerFactory", LIBERNT_FULL_EXPORT_SSN_BASE + 153),
    n("NtSetIntervalProfile", LIBERNT_FULL_EXPORT_SSN_BASE + 154),
    n("NtSetIoCompletionEx", LIBERNT_FULL_EXPORT_SSN_BASE + 155),
    n("NtSetLdtEntries", LIBERNT_FULL_EXPORT_SSN_BASE + 156),
    n("NtSetLowEventPair", LIBERNT_FULL_EXPORT_SSN_BASE + 157),
    n("NtSetLowWaitHighEventPair", LIBERNT_FULL_EXPORT_SSN_BASE + 158),
    n("NtSetSystemEnvironmentValue", LIBERNT_FULL_EXPORT_SSN_BASE + 159),
    n("NtShutdownWorkerFactory", LIBERNT_FULL_EXPORT_SSN_BASE + 160),
    n("NtSinglePhaseReject", LIBERNT_FULL_EXPORT_SSN_BASE + 161),
    n("NtStartProfile", LIBERNT_FULL_EXPORT_SSN_BASE + 162),
    n("NtStopProfile", LIBERNT_FULL_EXPORT_SSN_BASE + 163),
    n("NtSubscribeWnfStateChange", LIBERNT_FULL_EXPORT_SSN_BASE + 164),
    n("NtSystemDebugControl", LIBERNT_FULL_EXPORT_SSN_BASE + 165),
    n("NtThawRegistry", LIBERNT_FULL_EXPORT_SSN_BASE + 166),
    n("NtThawTransactions", LIBERNT_FULL_EXPORT_SSN_BASE + 167),
    n("NtTranslateFilePath", LIBERNT_FULL_EXPORT_SSN_BASE + 168),
    n("NtUnmapViewOfSectionEx", LIBERNT_FULL_EXPORT_SSN_BASE + 169),
    n("NtUnsubscribeWnfStateChange", LIBERNT_FULL_EXPORT_SSN_BASE + 170),
    n("NtUpdateWnfStateData", LIBERNT_FULL_EXPORT_SSN_BASE + 171),
    n("NtVdmControl", LIBERNT_FULL_EXPORT_SSN_BASE + 172),
    n("NtWaitForAlertByThreadId", LIBERNT_FULL_EXPORT_SSN_BASE + 173),
    n("NtWaitForMultipleObjects32", LIBERNT_FULL_EXPORT_SSN_BASE + 174),
    n("NtWaitForWorkViaWorkerFactory", LIBERNT_FULL_EXPORT_SSN_BASE + 175),
    n("NtWaitHighEventPair", LIBERNT_FULL_EXPORT_SSN_BASE + 176),
    n("NtWaitLowEventPair", LIBERNT_FULL_EXPORT_SSN_BASE + 177),
    n("NtWorkerFactoryWorkerReady", LIBERNT_FULL_EXPORT_SSN_BASE + 178),
    n("NtWriteRequestData", LIBERNT_FULL_EXPORT_SSN_BASE + 179),
    n("NtAlpcAcceptConnectPort", ALPC_SSN_BASE),
    n("NtAlpcConnectPort", ALPC_SSN_BASE + 1),
    n("NtAlpcCreatePort", ALPC_SSN_BASE + 2),
    n("NtAlpcSendWaitReceivePort", ALPC_SSN_BASE + 3),
];

/// The `Zw*` aliases for every `Nt*` service exported by our ntdll. Each is the
/// kernel-mode-previous-mode twin of an `Nt*` service and shares its SSN.
pub const ZW_ALIASES: &[ZwAlias] = &[
    z("ZwAcceptConnectPort", "NtAcceptConnectPort", 0),
    z("ZwAccessCheck", "NtAccessCheck", 1),
    z(
        "ZwAccessCheckAndAuditAlarm",
        "NtAccessCheckAndAuditAlarm",
        2,
    ),
    z("ZwAccessCheckByType", "NtAccessCheckByType", 3),
    z("ZwAccessCheckByTypeAndAuditAlarm", "NtAccessCheckByTypeAndAuditAlarm", 4),
    z(
        "ZwAccessCheckByTypeResultList",
        "NtAccessCheckByTypeResultList",
        5,
    ),
    z("ZwAccessCheckByTypeResultListAndAuditAlarm", "NtAccessCheckByTypeResultListAndAuditAlarm", 6),
    z("ZwAccessCheckByTypeResultListAndAuditAlarmByHandle", "NtAccessCheckByTypeResultListAndAuditAlarmByHandle", 7),
    z("ZwAddAtom", "NtAddAtom", 8),
    z("ZwAdjustGroupsToken", "NtAdjustGroupsToken", 11),
    z("ZwAdjustPrivilegesToken", "NtAdjustPrivilegesToken", 12),
    z("ZwAllocateLocallyUniqueId", "NtAllocateLocallyUniqueId", 15),
    z(
        "ZwAllocateUserPhysicalPages",
        "NtAllocateUserPhysicalPages",
        16,
    ),
    z("ZwAllocateVirtualMemory", "NtAllocateVirtualMemory", 18),
    z("ZwApphelpCacheControl", "NtApphelpCacheControl", 19),
    z(
        "ZwAssignProcessToJobObject",
        "NtAssignProcessToJobObject",
        21,
    ),
    z("ZwCallbackReturn", "NtCallbackReturn", 22),
    z(
        "ZwCancelDeviceWakeupRequest",
        "NtCancelDeviceWakeupRequest",
        23,
    ),
    z("ZwCancelIoFile", "NtCancelIoFile", 24),
    z("ZwCancelTimer", "NtCancelTimer", 25),
    z("ZwClearEvent", "NtClearEvent", 26),
    z("ZwClose", "NtClose", 27),
    z("ZwCloseObjectAuditAlarm", "NtCloseObjectAuditAlarm", 28),
    z("ZwCompleteConnectPort", "NtCompleteConnectPort", 31),
    z("ZwConnectPort", "NtConnectPort", 33),
    z("ZwContinue", "NtContinue", 34),
    z("ZwCreateDebugObject", "NtCreateDebugObject", 35),
    z("ZwCreateDirectoryObject", "NtCreateDirectoryObject", 36),
    z("ZwCreateEvent", "NtCreateEvent", 37),
    z("ZwCreateFile", "NtCreateFile", 39),
    z("ZwCreateIoCompletion", "NtCreateIoCompletion", 40),
    z("ZwCreateJobObject", "NtCreateJobObject", 41),
    z("ZwCreateJobSet", "NtCreateJobSet", 42),
    z("ZwCreateKey", "NtCreateKey", 43),
    z("ZwCreateMailslotFile", "NtCreateMailslotFile", 44),
    z("ZwCreateMutant", "NtCreateMutant", 45),
    z("ZwCreateNamedPipeFile", "NtCreateNamedPipeFile", 46),
    z("ZwCreatePagingFile", "NtCreatePagingFile", 47),
    z("ZwCreatePort", "NtCreatePort", 48),
    z("ZwCreateProcess", "NtCreateProcess", 49),
    z("ZwCreateProcessEx", "NtCreateProcessEx", 50),
    z("ZwCreateSection", "NtCreateSection", 52),
    z("ZwCreateSemaphore", "NtCreateSemaphore", 53),
    z(
        "ZwCreateSymbolicLinkObject",
        "NtCreateSymbolicLinkObject",
        54,
    ),
    z("ZwCreateThread", "NtCreateThread", 55),
    z("ZwCreateTimer", "NtCreateTimer", 56),
    z("ZwCreateToken", "NtCreateToken", 57),
    z("ZwDebugActiveProcess", "NtDebugActiveProcess", 59),
    z("ZwDebugContinue", "NtDebugContinue", 60),
    z("ZwDelayExecution", "NtDelayExecution", 61),
    z("ZwDeleteAtom", "NtDeleteAtom", 62),
    z("ZwDeleteKey", "NtDeleteKey", 66),
    z("ZwDeleteObjectAuditAlarm", "NtDeleteObjectAuditAlarm", 67),
    z("ZwDeleteValueKey", "NtDeleteValueKey", 68),
    z("ZwDeviceIoControlFile", "NtDeviceIoControlFile", 69),
    z("ZwDisplayString", "NtDisplayString", 70),
    z("ZwDuplicateObject", "NtDuplicateObject", 71),
    z("ZwDuplicateToken", "NtDuplicateToken", 72),
    z("ZwEnumerateKey", "NtEnumerateKey", 75),
    z("ZwEnumerateValueKey", "NtEnumerateValueKey", 77),
    z("ZwFilterToken", "NtFilterToken", 79),
    z("ZwFindAtom", "NtFindAtom", 80),
    z("ZwFlushBuffersFile", "NtFlushBuffersFile", 81),
    z("ZwFlushInstructionCache", "NtFlushInstructionCache", 82),
    z("ZwFlushKey", "NtFlushKey", 83),
    z("ZwFlushVirtualMemory", "NtFlushVirtualMemory", 84),
    z("ZwFreeUserPhysicalPages", "NtFreeUserPhysicalPages", 86),
    z("ZwFreeVirtualMemory", "NtFreeVirtualMemory", 87),
    z("ZwFsControlFile", "NtFsControlFile", 88),
    z("ZwGetContextThread", "NtGetContextThread", 89),
    z("ZwGetDevicePowerState", "NtGetDevicePowerState", 90),
    z("ZwGetPlugPlayEvent", "NtGetPlugPlayEvent", 91),
    z("ZwGetWriteWatch", "NtGetWriteWatch", 92),
    z(
        "ZwImpersonateAnonymousToken",
        "NtImpersonateAnonymousToken",
        93,
    ),
    z("ZwImpersonateClientOfPort", "NtImpersonateClientOfPort", 94),
    z("ZwImpersonateThread", "NtImpersonateThread", 95),
    z("ZwInitializeRegistry", "NtInitializeRegistry", 96),
    z("ZwInitiatePowerAction", "NtInitiatePowerAction", 97),
    z("ZwIsProcessInJob", "NtIsProcessInJob", 98),
    z("ZwIsSystemResumeAutomatic", "NtIsSystemResumeAutomatic", 99),
    z("ZwListenPort", "NtListenPort", 100),
    z("ZwLoadDriver", "NtLoadDriver", 101),
    z("ZwLoadKey", "NtLoadKey", 102),
    z("ZwLoadKey2", "NtLoadKey2", 103),
    z("ZwLoadKeyEx", "NtLoadKeyEx", 104),
    z("ZwLockFile", "NtLockFile", 105),
    z("ZwLockVirtualMemory", "NtLockVirtualMemory", 108),
    z("ZwMakePermanentObject", "NtMakePermanentObject", 109),
    z("ZwMakeTemporaryObject", "NtMakeTemporaryObject", 110),
    z("ZwMapUserPhysicalPages", "NtMapUserPhysicalPages", 111),
    z(
        "ZwMapUserPhysicalPagesScatter",
        "NtMapUserPhysicalPagesScatter",
        112,
    ),
    z("ZwMapViewOfSection", "NtMapViewOfSection", 113),
    z(
        "ZwNotifyChangeDirectoryFile",
        "NtNotifyChangeDirectoryFile",
        116,
    ),
    z("ZwNotifyChangeKey", "NtNotifyChangeKey", 117),
    z("ZwOpenDirectoryObject", "NtOpenDirectoryObject", 119),
    z("ZwOpenEvent", "NtOpenEvent", 120),
    z("ZwOpenEventPair", "NtOpenEventPair", 121),
    z("ZwOpenFile", "NtOpenFile", 122),
    z("ZwOpenIoCompletion", "NtOpenIoCompletion", 123),
    z("ZwOpenJobObject", "NtOpenJobObject", 124),
    z("ZwOpenKey", "NtOpenKey", 125),
    z("ZwOpenMutant", "NtOpenMutant", 126),
    z("ZwOpenObjectAuditAlarm", "NtOpenObjectAuditAlarm", 127),
    z("ZwOpenProcess", "NtOpenProcess", 128),
    z("ZwOpenProcessToken", "NtOpenProcessToken", 129),
    z("ZwOpenProcessTokenEx", "NtOpenProcessTokenEx", 130),
    z("ZwOpenSection", "NtOpenSection", 131),
    z("ZwOpenSemaphore", "NtOpenSemaphore", 132),
    z("ZwOpenSymbolicLinkObject", "NtOpenSymbolicLinkObject", 133),
    z("ZwOpenThread", "NtOpenThread", 134),
    z("ZwOpenThreadToken", "NtOpenThreadToken", 135),
    z("ZwOpenThreadTokenEx", "NtOpenThreadTokenEx", 136),
    z("ZwOpenTimer", "NtOpenTimer", 137),
    z("ZwPlugPlayControl", "NtPlugPlayControl", 138),
    z("ZwPowerInformation", "NtPowerInformation", 139),
    z("ZwPrivilegeCheck", "NtPrivilegeCheck", 140),
    z(
        "ZwPrivilegeObjectAuditAlarm",
        "NtPrivilegeObjectAuditAlarm",
        141,
    ),
    z(
        "ZwPrivilegedServiceAuditAlarm",
        "NtPrivilegedServiceAuditAlarm",
        142,
    ),
    z("ZwProtectVirtualMemory", "NtProtectVirtualMemory", 143),
    z("ZwPulseEvent", "NtPulseEvent", 144),
    z("ZwQueryAttributesFile", "NtQueryAttributesFile", 145),
    z("ZwQueryDebugFilterState", "NtQueryDebugFilterState", 148),
    z("ZwQueryDefaultLocale", "NtQueryDefaultLocale", 149),
    z("ZwQueryDefaultUILanguage", "NtQueryDefaultUILanguage", 150),
    z("ZwQueryDirectoryFile", "NtQueryDirectoryFile", 151),
    z("ZwQueryDirectoryObject", "NtQueryDirectoryObject", 152),
    z("ZwQueryEaFile", "NtQueryEaFile", 154),
    z("ZwQueryEvent", "NtQueryEvent", 155),
    z(
        "ZwQueryFullAttributesFile",
        "NtQueryFullAttributesFile",
        156,
    ),
    z("ZwQueryInformationAtom", "NtQueryInformationAtom", 157),
    z("ZwQueryInformationFile", "NtQueryInformationFile", 158),
    z(
        "ZwQueryInformationJobObject",
        "NtQueryInformationJobObject",
        159,
    ),
    z(
        "ZwQueryInformationProcess",
        "NtQueryInformationProcess",
        161,
    ),
    z("ZwQueryInformationThread", "NtQueryInformationThread", 162),
    z("ZwQueryInformationToken", "NtQueryInformationToken", 163),
    z("ZwQueryInstallUILanguage", "NtQueryInstallUILanguage", 164),
    z("ZwQueryIoCompletion", "NtQueryIoCompletion", 166),
    z("ZwQueryKey", "NtQueryKey", 167),
    z("ZwQueryMutant", "NtQueryMutant", 169),
    z("ZwQueryObject", "NtQueryObject", 170),
    z(
        "ZwQueryPerformanceCounter",
        "NtQueryPerformanceCounter",
        173,
    ),
    z(
        "ZwQueryQuotaInformationFile",
        "NtQueryQuotaInformationFile",
        174,
    ),
    z("ZwQuerySection", "NtQuerySection", 175),
    z("ZwQuerySecurityObject", "NtQuerySecurityObject", 176),
    z("ZwQuerySemaphore", "NtQuerySemaphore", 177),
    z(
        "ZwQuerySymbolicLinkObject",
        "NtQuerySymbolicLinkObject",
        178,
    ),
    z(
        "ZwQuerySystemEnvironmentValueEx",
        "NtQuerySystemEnvironmentValueEx",
        180,
    ),
    z("ZwQuerySystemInformation", "NtQuerySystemInformation", 181),
    z("ZwQuerySystemTime", "NtQuerySystemTime", 182),
    z("ZwQueryTimer", "NtQueryTimer", 183),
    z("ZwQueryValueKey", "NtQueryValueKey", 185),
    z("ZwQueryVirtualMemory", "NtQueryVirtualMemory", 186),
    z(
        "ZwQueryVolumeInformationFile",
        "NtQueryVolumeInformationFile",
        187,
    ),
    z("ZwQueueApcThread", "NtQueueApcThread", 188),
    z("ZwRaiseException", "NtRaiseException", 189),
    z("ZwRaiseHardError", "NtRaiseHardError", 190),
    z("ZwReadFile", "NtReadFile", 191),
    z("ZwReadFileScatter", "NtReadFileScatter", 192),
    z("ZwReadVirtualMemory", "NtReadVirtualMemory", 194),
    z(
        "ZwRegisterThreadTerminatePort",
        "NtRegisterThreadTerminatePort",
        195,
    ),
    z("ZwReleaseKeyedEvent", "NtReleaseKeyedEvent", 291),
    z("ZwReleaseMutant", "NtReleaseMutant", 196),
    z("ZwReleaseSemaphore", "NtReleaseSemaphore", 197),
    z("ZwRemoveIoCompletion", "NtRemoveIoCompletion", 198),
    z("ZwRemoveProcessDebug", "NtRemoveProcessDebug", 199),
    z("ZwRenameKey", "NtRenameKey", 200),
    z("ZwReplaceKey", "NtReplaceKey", 201),
    z("ZwReplyPort", "NtReplyPort", 202),
    z("ZwReplyWaitReceivePort", "NtReplyWaitReceivePort", 203),
    z("ZwRequestDeviceWakeup", "NtRequestDeviceWakeup", 206),
    z("ZwRequestWaitReplyPort", "NtRequestWaitReplyPort", 208),
    z("ZwRequestWakeupLatency", "NtRequestWakeupLatency", 209),
    z("ZwResetEvent", "NtResetEvent", 210),
    z("ZwResetWriteWatch", "NtResetWriteWatch", 211),
    z("ZwRestoreKey", "NtRestoreKey", 212),
    z("ZwResumeProcess", "NtResumeProcess", 213),
    z("ZwResumeThread", "NtResumeThread", 214),
    z("ZwSaveKey", "NtSaveKey", 215),
    z("ZwSaveKeyEx", "NtSaveKeyEx", 216),
    z("ZwSecureConnectPort", "NtSecureConnectPort", 218),
    z("ZwSetContextThread", "NtSetContextThread", 221),
    z("ZwSetDebugFilterState", "NtSetDebugFilterState", 222),
    z(
        "ZwSetDefaultHardErrorPort",
        "NtSetDefaultHardErrorPort",
        223,
    ),
    z("ZwSetDefaultLocale", "NtSetDefaultLocale", 224),
    z("ZwSetDefaultUILanguage", "NtSetDefaultUILanguage", 225),
    z("ZwSetEaFile", "NtSetEaFile", 227),
    z("ZwSetEvent", "NtSetEvent", 228),
    z(
        "ZwSetInformationDebugObject",
        "NtSetInformationDebugObject",
        232,
    ),
    z("ZwSetInformationFile", "NtSetInformationFile", 233),
    z(
        "ZwSetInformationJobObject",
        "NtSetInformationJobObject",
        234,
    ),
    z("ZwSetInformationObject", "NtSetInformationObject", 236),
    z("ZwSetInformationProcess", "NtSetInformationProcess", 237),
    z("ZwSetInformationThread", "NtSetInformationThread", 238),
    z("ZwSetInformationToken", "NtSetInformationToken", 239),
    z("ZwSetIoCompletion", "NtSetIoCompletion", 241),
    z(
        "ZwSetQuotaInformationFile",
        "NtSetQuotaInformationFile",
        245,
    ),
    z("ZwSetSecurityObject", "NtSetSecurityObject", 246),
    z(
        "ZwSetSystemEnvironmentValueEx",
        "NtSetSystemEnvironmentValueEx",
        248,
    ),
    z("ZwSetSystemInformation", "NtSetSystemInformation", 249),
    z("ZwSetSystemPowerState", "NtSetSystemPowerState", 250),
    z("ZwSetSystemTime", "NtSetSystemTime", 251),
    z(
        "ZwSetThreadExecutionState",
        "NtSetThreadExecutionState",
        252,
    ),
    z("ZwSetTimer", "NtSetTimer", 253),
    z("ZwSetTimerResolution", "NtSetTimerResolution", 254),
    z("ZwSetUuidSeed", "NtSetUuidSeed", 255),
    z("ZwSetValueKey", "NtSetValueKey", 256),
    z(
        "ZwSetVolumeInformationFile",
        "NtSetVolumeInformationFile",
        257,
    ),
    z("ZwShutdownSystem", "NtShutdownSystem", 258),
    z(
        "ZwSignalAndWaitForSingleObject",
        "NtSignalAndWaitForSingleObject",
        259,
    ),
    z("ZwSuspendProcess", "NtSuspendProcess", 262),
    z("ZwSuspendThread", "NtSuspendThread", 263),
    z("ZwTerminateJobObject", "NtTerminateJobObject", 265),
    z("ZwTerminateProcess", "NtTerminateProcess", 266),
    z("ZwTerminateThread", "NtTerminateThread", 267),
    z("ZwTestAlert", "NtTestAlert", 268),
    z("ZwTraceEvent", "NtTraceEvent", 269),
    z("ZwUnloadDriver", "NtUnloadDriver", 271),
    z("ZwUnloadKey", "NtUnloadKey", 272),
    z("ZwUnloadKey2", "NtUnloadKey2", 273),
    z("ZwUnloadKeyEx", "NtUnloadKeyEx", 274),
    z("ZwUnlockFile", "NtUnlockFile", 275),
    z("ZwUnlockVirtualMemory", "NtUnlockVirtualMemory", 276),
    z("ZwUnmapViewOfSection", "NtUnmapViewOfSection", 277),
    z("ZwWaitForDebugEvent", "NtWaitForDebugEvent", 279),
    z("ZwWaitForKeyedEvent", "NtWaitForKeyedEvent", 292),
    z("ZwWaitForMultipleObjects", "NtWaitForMultipleObjects", 280),
    z("ZwWaitForSingleObject", "NtWaitForSingleObject", 281),
    z("ZwWriteFile", "NtWriteFile", 284),
    z("ZwWriteFileGather", "NtWriteFileGather", 285),
    z("ZwWriteVirtualMemory", "NtWriteVirtualMemory", 287),
    z("ZwYieldExecution", "NtYieldExecution", 288),
    z("ZwCreateKeyedEvent", "NtCreateKeyedEvent", 289),
    z("ZwCancelIoFileEx", "NtCancelIoFileEx", LIBERNT_BASE_SSN),
    z("ZwCompareObjects", "NtCompareObjects", LIBERNT_BASE_SSN + 1),
    z("ZwCreateLowBoxToken", "NtCreateLowBoxToken", LIBERNT_BASE_SSN + 2),
    z("ZwCreatePrivateNamespace", "NtCreatePrivateNamespace", LIBERNT_BASE_SSN + 3),
    z("ZwCreateUserProcess", "NtCreateUserProcess", LIBERNT_BASE_SSN + 4),
    z("ZwDeletePrivateNamespace", "NtDeletePrivateNamespace", LIBERNT_BASE_SSN + 5),
    z("ZwGetNlsSectionPtr", "NtGetNlsSectionPtr", LIBERNT_BASE_SSN + 6),
    z("ZwOpenPrivateNamespace", "NtOpenPrivateNamespace", LIBERNT_BASE_SSN + 7),
    z("ZwQuerySystemInformationEx", "NtQuerySystemInformationEx", LIBERNT_BASE_SSN + 8),
    z("ZwRemoveIoCompletionEx", "NtRemoveIoCompletionEx", LIBERNT_BASE_SSN + 9),
    z("ZwSetInformationVirtualMemory", "NtSetInformationVirtualMemory", LIBERNT_BASE_SSN + 10),
    z("ZwTraceControl", "NtTraceControl", LIBERNT_BASE_SSN + 11),
    z("ZwCreateProcessExWithHandleList", "NtCreateProcessExWithHandleList", NT_CREATE_PROCESS_EX_WITH_HANDLE_LIST_SSN),
    z("ZwAcquireCMFViewOwnership", "NtAcquireCMFViewOwnership", LIBERNT_FULL_EXPORT_SSN_BASE + 0),
    z("ZwAddBootEntry", "NtAddBootEntry", LIBERNT_FULL_EXPORT_SSN_BASE + 1),
    z("ZwAddDriverEntry", "NtAddDriverEntry", LIBERNT_FULL_EXPORT_SSN_BASE + 2),
    z("ZwAlertMultipleThreadByThreadId", "NtAlertMultipleThreadByThreadId", LIBERNT_FULL_EXPORT_SSN_BASE + 3),
    z("ZwAlertResumeThread", "NtAlertResumeThread", LIBERNT_FULL_EXPORT_SSN_BASE + 4),
    z("ZwAlertThread", "NtAlertThread", LIBERNT_FULL_EXPORT_SSN_BASE + 5),
    z("ZwAlertThreadByThreadId", "NtAlertThreadByThreadId", LIBERNT_FULL_EXPORT_SSN_BASE + 6),
    z("ZwAllocateReserveObject", "NtAllocateReserveObject", LIBERNT_FULL_EXPORT_SSN_BASE + 7),
    z("ZwAllocateUuids", "NtAllocateUuids", LIBERNT_FULL_EXPORT_SSN_BASE + 8),
    z("ZwAllocateVirtualMemoryEx", "NtAllocateVirtualMemoryEx", LIBERNT_FULL_EXPORT_SSN_BASE + 9),
    z("ZwAlpcCancelMessage", "NtAlpcCancelMessage", LIBERNT_FULL_EXPORT_SSN_BASE + 10),
    z("ZwAlpcConnectPortEx", "NtAlpcConnectPortEx", LIBERNT_FULL_EXPORT_SSN_BASE + 11),
    z("ZwAlpcCreatePortSection", "NtAlpcCreatePortSection", LIBERNT_FULL_EXPORT_SSN_BASE + 12),
    z("ZwAlpcCreateResourceReserve", "NtAlpcCreateResourceReserve", LIBERNT_FULL_EXPORT_SSN_BASE + 13),
    z("ZwAlpcCreateSectionView", "NtAlpcCreateSectionView", LIBERNT_FULL_EXPORT_SSN_BASE + 14),
    z("ZwAlpcCreateSecurityContext", "NtAlpcCreateSecurityContext", LIBERNT_FULL_EXPORT_SSN_BASE + 15),
    z("ZwAlpcDeletePortSection", "NtAlpcDeletePortSection", LIBERNT_FULL_EXPORT_SSN_BASE + 16),
    z("ZwAlpcDeleteResourceReserve", "NtAlpcDeleteResourceReserve", LIBERNT_FULL_EXPORT_SSN_BASE + 17),
    z("ZwAlpcDeleteSectionView", "NtAlpcDeleteSectionView", LIBERNT_FULL_EXPORT_SSN_BASE + 18),
    z("ZwAlpcDeleteSecurityContext", "NtAlpcDeleteSecurityContext", LIBERNT_FULL_EXPORT_SSN_BASE + 19),
    z("ZwAlpcDisconnectPort", "NtAlpcDisconnectPort", NT_ALPC_DISCONNECT_PORT_SSN),
    z("ZwAlpcImpersonateClientContainerOfPort", "NtAlpcImpersonateClientContainerOfPort", LIBERNT_FULL_EXPORT_SSN_BASE + 21),
    z("ZwAlpcImpersonateClientOfPort", "NtAlpcImpersonateClientOfPort", NT_ALPC_IMPERSONATE_CLIENT_OF_PORT_SSN),
    z("ZwAlpcOpenSenderProcess", "NtAlpcOpenSenderProcess", LIBERNT_FULL_EXPORT_SSN_BASE + 23),
    z("ZwAlpcOpenSenderThread", "NtAlpcOpenSenderThread", LIBERNT_FULL_EXPORT_SSN_BASE + 24),
    z("ZwAlpcQueryInformation", "NtAlpcQueryInformation", LIBERNT_FULL_EXPORT_SSN_BASE + 25),
    z("ZwAlpcQueryInformationMessage", "NtAlpcQueryInformationMessage", LIBERNT_FULL_EXPORT_SSN_BASE + 26),
    z("ZwAlpcRevokeSecurityContext", "NtAlpcRevokeSecurityContext", LIBERNT_FULL_EXPORT_SSN_BASE + 27),
    z("ZwAlpcSetInformation", "NtAlpcSetInformation", LIBERNT_FULL_EXPORT_SSN_BASE + 28),
    z("ZwAreMappedFilesTheSame", "NtAreMappedFilesTheSame", LIBERNT_FULL_EXPORT_SSN_BASE + 29),
    z("ZwAssociateWaitCompletionPacket", "NtAssociateWaitCompletionPacket", LIBERNT_FULL_EXPORT_SSN_BASE + 30),
    z("ZwCancelSynchronousIoFile", "NtCancelSynchronousIoFile", LIBERNT_FULL_EXPORT_SSN_BASE + 31),
    z("ZwCancelWaitCompletionPacket", "NtCancelWaitCompletionPacket", LIBERNT_FULL_EXPORT_SSN_BASE + 32),
    z("ZwCommitComplete", "NtCommitComplete", LIBERNT_FULL_EXPORT_SSN_BASE + 33),
    z("ZwCommitEnlistment", "NtCommitEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 34),
    z("ZwCommitTransaction", "NtCommitTransaction", LIBERNT_FULL_EXPORT_SSN_BASE + 35),
    z("ZwCompactKeys", "NtCompactKeys", LIBERNT_FULL_EXPORT_SSN_BASE + 36),
    z("ZwCompareTokens", "NtCompareTokens", LIBERNT_FULL_EXPORT_SSN_BASE + 37),
    z("ZwCompressKey", "NtCompressKey", LIBERNT_FULL_EXPORT_SSN_BASE + 38),
    z("ZwContinueEx", "NtContinueEx", LIBERNT_FULL_EXPORT_SSN_BASE + 39),
    z("ZwConvertBetweenAuxiliaryCounterAndPerformanceCounter", "NtConvertBetweenAuxiliaryCounterAndPerformanceCounter", LIBERNT_FULL_EXPORT_SSN_BASE + 40),
    z("ZwCreateEnlistment", "NtCreateEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 41),
    z("ZwCreateEventPair", "NtCreateEventPair", LIBERNT_FULL_EXPORT_SSN_BASE + 42),
    z("ZwCreateKeyTransacted", "NtCreateKeyTransacted", LIBERNT_FULL_EXPORT_SSN_BASE + 43),
    z("ZwCreateProfile", "NtCreateProfile", LIBERNT_FULL_EXPORT_SSN_BASE + 44),
    z("ZwCreateResourceManager", "NtCreateResourceManager", LIBERNT_FULL_EXPORT_SSN_BASE + 45),
    z("ZwCreateSectionEx", "NtCreateSectionEx", LIBERNT_FULL_EXPORT_SSN_BASE + 46),
    z("ZwCreateThreadEx", "NtCreateThreadEx", LIBERNT_FULL_EXPORT_SSN_BASE + 47),
    z("ZwCreateTransaction", "NtCreateTransaction", LIBERNT_FULL_EXPORT_SSN_BASE + 48),
    z("ZwCreateTransactionManager", "NtCreateTransactionManager", LIBERNT_FULL_EXPORT_SSN_BASE + 49),
    z("ZwCreateWaitCompletionPacket", "NtCreateWaitCompletionPacket", LIBERNT_FULL_EXPORT_SSN_BASE + 50),
    z("ZwCreateWaitablePort", "NtCreateWaitablePort", LIBERNT_FULL_EXPORT_SSN_BASE + 51),
    z("ZwCreateWnfStateName", "NtCreateWnfStateName", LIBERNT_FULL_EXPORT_SSN_BASE + 52),
    z("ZwCreateWorkerFactory", "NtCreateWorkerFactory", LIBERNT_FULL_EXPORT_SSN_BASE + 53),
    z("ZwDeleteBootEntry", "NtDeleteBootEntry", LIBERNT_FULL_EXPORT_SSN_BASE + 54),
    z("ZwDeleteDriverEntry", "NtDeleteDriverEntry", LIBERNT_FULL_EXPORT_SSN_BASE + 55),
    z("ZwDeleteFile", "NtDeleteFile", LIBERNT_FULL_EXPORT_SSN_BASE + 56),
    z("ZwDeleteWnfStateData", "NtDeleteWnfStateData", LIBERNT_FULL_EXPORT_SSN_BASE + 57),
    z("ZwDeleteWnfStateName", "NtDeleteWnfStateName", LIBERNT_FULL_EXPORT_SSN_BASE + 58),
    z("ZwEnumerateBootEntries", "NtEnumerateBootEntries", LIBERNT_FULL_EXPORT_SSN_BASE + 59),
    z("ZwEnumerateDriverEntries", "NtEnumerateDriverEntries", LIBERNT_FULL_EXPORT_SSN_BASE + 60),
    z("ZwEnumerateSystemEnvironmentValuesEx", "NtEnumerateSystemEnvironmentValuesEx", LIBERNT_FULL_EXPORT_SSN_BASE + 61),
    z("ZwEnumerateTransactionObject", "NtEnumerateTransactionObject", LIBERNT_FULL_EXPORT_SSN_BASE + 62),
    z("ZwExtendSection", "NtExtendSection", LIBERNT_FULL_EXPORT_SSN_BASE + 63),
    z("ZwFlushBuffersFileEx", "NtFlushBuffersFileEx", LIBERNT_FULL_EXPORT_SSN_BASE + 64),
    z("ZwFlushInstallUILanguage", "NtFlushInstallUILanguage", LIBERNT_FULL_EXPORT_SSN_BASE + 65),
    z("ZwFlushProcessWriteBuffers", "NtFlushProcessWriteBuffers", LIBERNT_FULL_EXPORT_SSN_BASE + 66),
    z("ZwFlushWriteBuffer", "NtFlushWriteBuffer", LIBERNT_FULL_EXPORT_SSN_BASE + 67),
    z("ZwFreezeRegistry", "NtFreezeRegistry", LIBERNT_FULL_EXPORT_SSN_BASE + 68),
    z("ZwFreezeTransactions", "NtFreezeTransactions", LIBERNT_FULL_EXPORT_SSN_BASE + 69),
    z("ZwGetCurrentProcessorNumber", "NtGetCurrentProcessorNumber", NT_GET_CURRENT_PROCESSOR_NUMBER_SSN),
    z("ZwGetCurrentProcessorNumberEx", "NtGetCurrentProcessorNumberEx", LIBERNT_FULL_EXPORT_SSN_BASE + 71),
    z("ZwGetMUIRegistryInfo", "NtGetMUIRegistryInfo", LIBERNT_FULL_EXPORT_SSN_BASE + 72),
    z("ZwGetNextProcess", "NtGetNextProcess", LIBERNT_FULL_EXPORT_SSN_BASE + 73),
    z("ZwGetNextThread", "NtGetNextThread", LIBERNT_FULL_EXPORT_SSN_BASE + 74),
    z("ZwGetNotificationResourceManager", "NtGetNotificationResourceManager", LIBERNT_FULL_EXPORT_SSN_BASE + 75),
    z("ZwInitializeNlsFiles", "NtInitializeNlsFiles", LIBERNT_FULL_EXPORT_SSN_BASE + 76),
    z("ZwIsUILanguageComitted", "NtIsUILanguageComitted", LIBERNT_FULL_EXPORT_SSN_BASE + 77),
    z("ZwLockProductActivationKeys", "NtLockProductActivationKeys", LIBERNT_FULL_EXPORT_SSN_BASE + 78),
    z("ZwLockRegistryKey", "NtLockRegistryKey", LIBERNT_FULL_EXPORT_SSN_BASE + 79),
    z("ZwMapCMFModule", "NtMapCMFModule", LIBERNT_FULL_EXPORT_SSN_BASE + 80),
    z("ZwMapViewOfSectionEx", "NtMapViewOfSectionEx", LIBERNT_FULL_EXPORT_SSN_BASE + 81),
    z("ZwModifyBootEntry", "NtModifyBootEntry", LIBERNT_FULL_EXPORT_SSN_BASE + 82),
    z("ZwModifyDriverEntry", "NtModifyDriverEntry", LIBERNT_FULL_EXPORT_SSN_BASE + 83),
    z("ZwNotifyChangeDirectoryFileEx", "NtNotifyChangeDirectoryFileEx", LIBERNT_FULL_EXPORT_SSN_BASE + 84),
    z("ZwNotifyChangeMultipleKeys", "NtNotifyChangeMultipleKeys", LIBERNT_FULL_EXPORT_SSN_BASE + 85),
    z("ZwOpenEnlistment", "NtOpenEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 86),
    z("ZwOpenKeyEx", "NtOpenKeyEx", LIBERNT_FULL_EXPORT_SSN_BASE + 87),
    z("ZwOpenKeyTransacted", "NtOpenKeyTransacted", LIBERNT_FULL_EXPORT_SSN_BASE + 88),
    z("ZwOpenKeyTransactedEx", "NtOpenKeyTransactedEx", LIBERNT_FULL_EXPORT_SSN_BASE + 89),
    z("ZwOpenKeyedEvent", "NtOpenKeyedEvent", LIBERNT_FULL_EXPORT_SSN_BASE + 90),
    z("ZwOpenResourceManager", "NtOpenResourceManager", LIBERNT_FULL_EXPORT_SSN_BASE + 91),
    z("ZwOpenSession", "NtOpenSession", LIBERNT_FULL_EXPORT_SSN_BASE + 92),
    z("ZwOpenTransaction", "NtOpenTransaction", LIBERNT_FULL_EXPORT_SSN_BASE + 93),
    z("ZwOpenTransactionManager", "NtOpenTransactionManager", LIBERNT_FULL_EXPORT_SSN_BASE + 94),
    z("ZwPrePrepareComplete", "NtPrePrepareComplete", LIBERNT_FULL_EXPORT_SSN_BASE + 95),
    z("ZwPrePrepareEnlistment", "NtPrePrepareEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 96),
    z("ZwPrepareComplete", "NtPrepareComplete", LIBERNT_FULL_EXPORT_SSN_BASE + 97),
    z("ZwPrepareEnlistment", "NtPrepareEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 98),
    z("ZwPropagationComplete", "NtPropagationComplete", LIBERNT_FULL_EXPORT_SSN_BASE + 99),
    z("ZwPropagationFailed", "NtPropagationFailed", LIBERNT_FULL_EXPORT_SSN_BASE + 100),
    z("ZwQueryBootEntryOrder", "NtQueryBootEntryOrder", LIBERNT_FULL_EXPORT_SSN_BASE + 101),
    z("ZwQueryBootOptions", "NtQueryBootOptions", LIBERNT_FULL_EXPORT_SSN_BASE + 102),
    z("ZwQueryDirectoryFileEx", "NtQueryDirectoryFileEx", LIBERNT_FULL_EXPORT_SSN_BASE + 103),
    z("ZwQueryDriverEntryOrder", "NtQueryDriverEntryOrder", LIBERNT_FULL_EXPORT_SSN_BASE + 104),
    z("ZwQueryInformationByName", "NtQueryInformationByName", LIBERNT_FULL_EXPORT_SSN_BASE + 105),
    z("ZwQueryInformationEnlistment", "NtQueryInformationEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 106),
    z("ZwQueryInformationPort", "NtQueryInformationPort", LIBERNT_FULL_EXPORT_SSN_BASE + 107),
    z("ZwQueryInformationResourceManager", "NtQueryInformationResourceManager", LIBERNT_FULL_EXPORT_SSN_BASE + 108),
    z("ZwQueryInformationTransaction", "NtQueryInformationTransaction", LIBERNT_FULL_EXPORT_SSN_BASE + 109),
    z("ZwQueryInformationTransactionManager", "NtQueryInformationTransactionManager", LIBERNT_FULL_EXPORT_SSN_BASE + 110),
    z("ZwQueryInformationWorkerFactory", "NtQueryInformationWorkerFactory", LIBERNT_FULL_EXPORT_SSN_BASE + 111),
    z("ZwQueryIntervalProfile", "NtQueryIntervalProfile", LIBERNT_FULL_EXPORT_SSN_BASE + 112),
    z("ZwQueryLicenseValue", "NtQueryLicenseValue", LIBERNT_FULL_EXPORT_SSN_BASE + 113),
    z("ZwQueryMultipleValueKey", "NtQueryMultipleValueKey", LIBERNT_FULL_EXPORT_SSN_BASE + 114),
    z("ZwQueryOpenSubKeys", "NtQueryOpenSubKeys", LIBERNT_FULL_EXPORT_SSN_BASE + 115),
    z("ZwQueryOpenSubKeysEx", "NtQueryOpenSubKeysEx", LIBERNT_FULL_EXPORT_SSN_BASE + 116),
    z("ZwQueryPortInformationProcess", "NtQueryPortInformationProcess", LIBERNT_FULL_EXPORT_SSN_BASE + 117),
    z("ZwQuerySystemEnvironmentValue", "NtQuerySystemEnvironmentValue", LIBERNT_FULL_EXPORT_SSN_BASE + 118),
    z("ZwQueryTimerResolution", "NtQueryTimerResolution", LIBERNT_FULL_EXPORT_SSN_BASE + 119),
    z("ZwQueryWnfStateData", "NtQueryWnfStateData", LIBERNT_FULL_EXPORT_SSN_BASE + 120),
    z("ZwQueryWnfStateNameInformation", "NtQueryWnfStateNameInformation", LIBERNT_FULL_EXPORT_SSN_BASE + 121),
    z("ZwQueueApcThreadEx", "NtQueueApcThreadEx", LIBERNT_FULL_EXPORT_SSN_BASE + 122),
    z("ZwQueueApcThreadEx2", "NtQueueApcThreadEx2", LIBERNT_FULL_EXPORT_SSN_BASE + 123),
    z("ZwReadOnlyEnlistment", "NtReadOnlyEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 124),
    z("ZwReadRequestData", "NtReadRequestData", LIBERNT_FULL_EXPORT_SSN_BASE + 125),
    z("ZwRecoverEnlistment", "NtRecoverEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 126),
    z("ZwRecoverResourceManager", "NtRecoverResourceManager", LIBERNT_FULL_EXPORT_SSN_BASE + 127),
    z("ZwRecoverTransactionManager", "NtRecoverTransactionManager", LIBERNT_FULL_EXPORT_SSN_BASE + 128),
    z("ZwRegisterProtocolAddressInformation", "NtRegisterProtocolAddressInformation", LIBERNT_FULL_EXPORT_SSN_BASE + 129),
    z("ZwReleaseCMFViewOwnership", "NtReleaseCMFViewOwnership", LIBERNT_FULL_EXPORT_SSN_BASE + 130),
    z("ZwReleaseWorkerFactoryWorker", "NtReleaseWorkerFactoryWorker", LIBERNT_FULL_EXPORT_SSN_BASE + 131),
    z("ZwRenameTransactionManager", "NtRenameTransactionManager", LIBERNT_FULL_EXPORT_SSN_BASE + 132),
    z("ZwReplacePartitionUnit", "NtReplacePartitionUnit", LIBERNT_FULL_EXPORT_SSN_BASE + 133),
    z("ZwReplyWaitReceivePortEx", "NtReplyWaitReceivePortEx", LIBERNT_FULL_EXPORT_SSN_BASE + 134),
    z("ZwReplyWaitReplyPort", "NtReplyWaitReplyPort", LIBERNT_FULL_EXPORT_SSN_BASE + 135),
    z("ZwRequestPort", "NtRequestPort", LIBERNT_FULL_EXPORT_SSN_BASE + 136),
    z("ZwRollbackComplete", "NtRollbackComplete", LIBERNT_FULL_EXPORT_SSN_BASE + 137),
    z("ZwRollbackEnlistment", "NtRollbackEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 138),
    z("ZwRollbackTransaction", "NtRollbackTransaction", LIBERNT_FULL_EXPORT_SSN_BASE + 139),
    z("ZwRollforwardTransactionManager", "NtRollforwardTransactionManager", LIBERNT_FULL_EXPORT_SSN_BASE + 140),
    z("ZwSaveMergedKeys", "NtSaveMergedKeys", LIBERNT_FULL_EXPORT_SSN_BASE + 141),
    z("ZwSetBootEntryOrder", "NtSetBootEntryOrder", LIBERNT_FULL_EXPORT_SSN_BASE + 142),
    z("ZwSetBootOptions", "NtSetBootOptions", LIBERNT_FULL_EXPORT_SSN_BASE + 143),
    z("ZwSetDriverEntryOrder", "NtSetDriverEntryOrder", LIBERNT_FULL_EXPORT_SSN_BASE + 144),
    z("ZwSetEventBoostPriority", "NtSetEventBoostPriority", LIBERNT_FULL_EXPORT_SSN_BASE + 145),
    z("ZwSetHighEventPair", "NtSetHighEventPair", LIBERNT_FULL_EXPORT_SSN_BASE + 146),
    z("ZwSetHighWaitLowEventPair", "NtSetHighWaitLowEventPair", LIBERNT_FULL_EXPORT_SSN_BASE + 147),
    z("ZwSetInformationEnlistment", "NtSetInformationEnlistment", LIBERNT_FULL_EXPORT_SSN_BASE + 148),
    z("ZwSetInformationKey", "NtSetInformationKey", LIBERNT_FULL_EXPORT_SSN_BASE + 149),
    z("ZwSetInformationResourceManager", "NtSetInformationResourceManager", LIBERNT_FULL_EXPORT_SSN_BASE + 150),
    z("ZwSetInformationTransaction", "NtSetInformationTransaction", LIBERNT_FULL_EXPORT_SSN_BASE + 151),
    z("ZwSetInformationTransactionManager", "NtSetInformationTransactionManager", LIBERNT_FULL_EXPORT_SSN_BASE + 152),
    z("ZwSetInformationWorkerFactory", "NtSetInformationWorkerFactory", LIBERNT_FULL_EXPORT_SSN_BASE + 153),
    z("ZwSetIntervalProfile", "NtSetIntervalProfile", LIBERNT_FULL_EXPORT_SSN_BASE + 154),
    z("ZwSetIoCompletionEx", "NtSetIoCompletionEx", LIBERNT_FULL_EXPORT_SSN_BASE + 155),
    z("ZwSetLdtEntries", "NtSetLdtEntries", LIBERNT_FULL_EXPORT_SSN_BASE + 156),
    z("ZwSetLowEventPair", "NtSetLowEventPair", LIBERNT_FULL_EXPORT_SSN_BASE + 157),
    z("ZwSetLowWaitHighEventPair", "NtSetLowWaitHighEventPair", LIBERNT_FULL_EXPORT_SSN_BASE + 158),
    z("ZwSetSystemEnvironmentValue", "NtSetSystemEnvironmentValue", LIBERNT_FULL_EXPORT_SSN_BASE + 159),
    z("ZwShutdownWorkerFactory", "NtShutdownWorkerFactory", LIBERNT_FULL_EXPORT_SSN_BASE + 160),
    z("ZwSinglePhaseReject", "NtSinglePhaseReject", LIBERNT_FULL_EXPORT_SSN_BASE + 161),
    z("ZwStartProfile", "NtStartProfile", LIBERNT_FULL_EXPORT_SSN_BASE + 162),
    z("ZwStopProfile", "NtStopProfile", LIBERNT_FULL_EXPORT_SSN_BASE + 163),
    z("ZwSubscribeWnfStateChange", "NtSubscribeWnfStateChange", LIBERNT_FULL_EXPORT_SSN_BASE + 164),
    z("ZwSystemDebugControl", "NtSystemDebugControl", LIBERNT_FULL_EXPORT_SSN_BASE + 165),
    z("ZwThawRegistry", "NtThawRegistry", LIBERNT_FULL_EXPORT_SSN_BASE + 166),
    z("ZwThawTransactions", "NtThawTransactions", LIBERNT_FULL_EXPORT_SSN_BASE + 167),
    z("ZwTranslateFilePath", "NtTranslateFilePath", LIBERNT_FULL_EXPORT_SSN_BASE + 168),
    z("ZwUnmapViewOfSectionEx", "NtUnmapViewOfSectionEx", LIBERNT_FULL_EXPORT_SSN_BASE + 169),
    z("ZwUnsubscribeWnfStateChange", "NtUnsubscribeWnfStateChange", LIBERNT_FULL_EXPORT_SSN_BASE + 170),
    z("ZwUpdateWnfStateData", "NtUpdateWnfStateData", LIBERNT_FULL_EXPORT_SSN_BASE + 171),
    z("ZwVdmControl", "NtVdmControl", LIBERNT_FULL_EXPORT_SSN_BASE + 172),
    z("ZwWaitForAlertByThreadId", "NtWaitForAlertByThreadId", LIBERNT_FULL_EXPORT_SSN_BASE + 173),
    z("ZwWaitForMultipleObjects32", "NtWaitForMultipleObjects32", LIBERNT_FULL_EXPORT_SSN_BASE + 174),
    z("ZwWaitForWorkViaWorkerFactory", "NtWaitForWorkViaWorkerFactory", LIBERNT_FULL_EXPORT_SSN_BASE + 175),
    z("ZwWaitHighEventPair", "NtWaitHighEventPair", LIBERNT_FULL_EXPORT_SSN_BASE + 176),
    z("ZwWaitLowEventPair", "NtWaitLowEventPair", LIBERNT_FULL_EXPORT_SSN_BASE + 177),
    z("ZwWorkerFactoryWorkerReady", "NtWorkerFactoryWorkerReady", LIBERNT_FULL_EXPORT_SSN_BASE + 178),
    z("ZwWriteRequestData", "NtWriteRequestData", LIBERNT_FULL_EXPORT_SSN_BASE + 179),
    z("ZwAlpcAcceptConnectPort", "NtAlpcAcceptConnectPort", ALPC_SSN_BASE),
    z("ZwAlpcConnectPort", "NtAlpcConnectPort", ALPC_SSN_BASE + 1),
    z("ZwAlpcCreatePort", "NtAlpcCreatePort", ALPC_SSN_BASE + 2),
    z("ZwAlpcSendWaitReceivePort", "NtAlpcSendWaitReceivePort", ALPC_SSN_BASE + 3),
];

/// The parameter count (number of register-width arguments) of each `Nt*` service.
///
/// The Nt* stub ABI passes the first four args in `r10, rdx, r8, r9` and the remainder on the
/// caller's stack; the *count* is what tells a non-trap transport (seL4 `Call` / SURT ring — which
/// must GATHER every argument into an IPC message, not leave the tail on the stack for the kernel to
/// read) how many stack args to marshal. Counts are the ReactOS `ntoskrnl/sysfuncs.lst` /
/// `ntdll.spec` prototype arities (the classic NT service signatures). Used by
/// [`crate::marshal`](../nt_ntdll/marshal/index.html)-style gatherers in `nt-ntdll`.
///
/// Names not present default to a conservative `MAX_STUB_ARGS` (all-register + full stack sweep)
/// via [`argc_of`]; the table below carries the exact arity for every entry in [`NT_SYSCALLS`].
pub const NT_ARGC: &[(&str, u8)] = &[
    ("NtAcceptConnectPort", 6),
    ("NtAccessCheck", 8),
    ("NtAccessCheckAndAuditAlarm", 11),
    ("NtAccessCheckByType", 11),
    ("NtAccessCheckByTypeAndAuditAlarm", 16),
    ("NtAccessCheckByTypeResultList", 11),
    ("NtAccessCheckByTypeResultListAndAuditAlarm", 16),
    ("NtAccessCheckByTypeResultListAndAuditAlarmByHandle", 17),
    ("NtAddAtom", 3),
    ("NtAdjustGroupsToken", 6),
    ("NtAdjustPrivilegesToken", 6),
    ("NtAllocateLocallyUniqueId", 1),
    ("NtAllocateUserPhysicalPages", 3),
    ("NtAllocateVirtualMemory", 6),
    ("NtApphelpCacheControl", 2),
    ("NtAssignProcessToJobObject", 2),
    ("NtCallbackReturn", 3),
    ("NtCancelDeviceWakeupRequest", 1),
    ("NtCancelIoFile", 2),
    ("NtCancelIoFileEx", 3),
    ("NtCancelTimer", 2),
    ("NtClearEvent", 1),
    ("NtClose", 1),
    ("NtCloseObjectAuditAlarm", 3),
    ("NtCompleteConnectPort", 1),
    ("NtCompareObjects", 2),
    ("NtConnectPort", 8),
    ("NtContinue", 2),
    ("NtCreateDebugObject", 4),
    ("NtCreateDirectoryObject", 3),
    ("NtCreateEvent", 5),
    ("NtCreateFile", 11),
    ("NtCreateIoCompletion", 4),
    ("NtCreateJobObject", 3),
    ("NtCreateJobSet", 3),
    ("NtCreateKey", 7),
    ("NtCreateKeyedEvent", 4),
    ("NtCreateLowBoxToken", 9),
    ("NtCreateMailslotFile", 8),
    ("NtCreateMutant", 4),
    ("NtCreateNamedPipeFile", 14),
    ("NtCreatePagingFile", 4),
    ("NtCreatePort", 5),
    ("NtCreateProcess", 8),
    ("NtCreateProcessEx", 9),
    ("NtCreateProcessExWithHandleList", 11),
    ("NtCreatePrivateNamespace", 4),
    ("NtCreateSection", 7),
    ("NtCreateSemaphore", 5),
    ("NtCreateSymbolicLinkObject", 4),
    ("NtCreateThread", 8),
    ("NtCreateThreadEx", 11),
    ("NtCreateTimer", 4),
    ("NtCreateToken", 13),
    ("NtCreateUserProcess", 11),
    ("NtDebugActiveProcess", 2),
    ("NtDebugContinue", 3),
    ("NtDelayExecution", 2),
    ("NtDeleteAtom", 1),
    ("NtDeleteKey", 1),
    ("NtDeleteObjectAuditAlarm", 3),
    ("NtDeletePrivateNamespace", 1),
    ("NtDeleteValueKey", 2),
    ("NtDeviceIoControlFile", 10),
    ("NtDisplayString", 1),
    ("NtDuplicateObject", 7),
    ("NtDuplicateToken", 6),
    ("NtEnumerateKey", 6),
    ("NtEnumerateValueKey", 6),
    ("NtFilterToken", 6),
    ("NtFindAtom", 3),
    ("NtFlushBuffersFile", 2),
    ("NtFlushInstructionCache", 3),
    ("NtFlushKey", 1),
    ("NtFlushVirtualMemory", 4),
    ("NtFreeUserPhysicalPages", 3),
    ("NtFreeVirtualMemory", 4),
    ("NtFsControlFile", 10),
    ("NtGetContextThread", 2),
    ("NtGetDevicePowerState", 2),
    ("NtGetNlsSectionPtr", 5),
    ("NtGetPlugPlayEvent", 4),
    ("NtGetWriteWatch", 7),
    ("NtImpersonateAnonymousToken", 1),
    ("NtImpersonateClientOfPort", 2),
    ("NtImpersonateThread", 3),
    ("NtInitializeRegistry", 1),
    ("NtInitiatePowerAction", 4),
    ("NtIsProcessInJob", 2),
    ("NtIsSystemResumeAutomatic", 0),
    ("NtListenPort", 2),
    ("NtLoadDriver", 1),
    ("NtLoadKey", 2),
    ("NtLoadKey2", 3),
    ("NtLoadKeyEx", 4),
    ("NtLockFile", 10),
    ("NtLockVirtualMemory", 4),
    ("NtMakePermanentObject", 1),
    ("NtMakeTemporaryObject", 1),
    ("NtMapUserPhysicalPages", 3),
    ("NtMapUserPhysicalPagesScatter", 3),
    ("NtMapViewOfSection", 10),
    ("NtNotifyChangeDirectoryFile", 9),
    ("NtNotifyChangeKey", 10),
    ("NtOpenDirectoryObject", 3),
    ("NtOpenEvent", 3),
    ("NtOpenEventPair", 3),
    ("NtOpenFile", 6),
    ("NtOpenIoCompletion", 3),
    ("NtOpenJobObject", 3),
    ("NtOpenKey", 3),
    ("NtOpenMutant", 3),
    ("NtOpenObjectAuditAlarm", 12),
    ("NtOpenProcess", 4),
    ("NtOpenProcessToken", 3),
    ("NtOpenProcessTokenEx", 4),
    ("NtOpenPrivateNamespace", 4),
    ("NtOpenSection", 3),
    ("NtOpenSemaphore", 3),
    ("NtOpenSymbolicLinkObject", 3),
    ("NtOpenThread", 4),
    ("NtOpenThreadToken", 4),
    ("NtOpenThreadTokenEx", 5),
    ("NtOpenTimer", 3),
    ("NtPlugPlayControl", 3),
    ("NtPowerInformation", 5),
    ("NtPrivilegeCheck", 3),
    ("NtPrivilegeObjectAuditAlarm", 6),
    ("NtPrivilegedServiceAuditAlarm", 5),
    ("NtProtectVirtualMemory", 5),
    ("NtPulseEvent", 2),
    ("NtQueryAttributesFile", 2),
    ("NtQueryDebugFilterState", 2),
    ("NtQueryDefaultLocale", 2),
    ("NtQueryDefaultUILanguage", 1),
    ("NtQueryDirectoryFile", 11),
    ("NtQueryDirectoryObject", 7),
    ("NtQueryEaFile", 9),
    ("NtQueryEvent", 5),
    ("NtQueryFullAttributesFile", 2),
    ("NtQueryInformationAtom", 5),
    ("NtQueryInformationFile", 5),
    ("NtQueryInformationJobObject", 5),
    ("NtQueryInformationProcess", 5),
    ("NtQueryInformationThread", 5),
    ("NtQueryInformationToken", 5),
    ("NtQueryInstallUILanguage", 1),
    ("NtQueryIoCompletion", 5),
    ("NtQueryKey", 5),
    ("NtQueryMutant", 5),
    ("NtQueryObject", 5),
    ("NtQueryPerformanceCounter", 2),
    ("NtQueryQuotaInformationFile", 9),
    ("NtQuerySection", 5),
    ("NtQuerySecurityObject", 5),
    ("NtQuerySemaphore", 5),
    ("NtQuerySymbolicLinkObject", 3),
    ("NtQuerySystemEnvironmentValueEx", 5),
    ("NtQuerySystemInformation", 4),
    ("NtQuerySystemInformationEx", 6),
    ("NtQuerySystemTime", 1),
    ("NtQueryTimer", 5),
    ("NtQueryValueKey", 6),
    ("NtQueryVirtualMemory", 6),
    ("NtQueryVolumeInformationFile", 5),
    ("NtQueueApcThread", 5),
    ("NtRaiseException", 3),
    ("NtRaiseHardError", 6),
    ("NtReadFile", 9),
    ("NtReadFileScatter", 9),
    ("NtReadVirtualMemory", 5),
    ("NtRegisterThreadTerminatePort", 1),
    ("NtReleaseKeyedEvent", 4),
    ("NtReleaseMutant", 2),
    ("NtReleaseSemaphore", 3),
    ("NtRemoveIoCompletion", 5),
    ("NtRemoveProcessDebug", 2),
    ("NtRemoveIoCompletionEx", 6),
    ("NtRenameKey", 2),
    ("NtReplaceKey", 3),
    ("NtReplyPort", 2),
    ("NtReplyWaitReceivePort", 4),
    ("NtRequestDeviceWakeup", 1),
    ("NtRequestWaitReplyPort", 3),
    ("NtRequestWakeupLatency", 1),
    ("NtResetEvent", 2),
    ("NtResetWriteWatch", 3),
    ("NtRestoreKey", 3),
    ("NtResumeProcess", 1),
    ("NtResumeThread", 2),
    ("NtSaveKey", 2),
    ("NtSaveKeyEx", 3),
    ("NtSecureConnectPort", 9),
    ("NtSetContextThread", 2),
    ("NtSetDebugFilterState", 3),
    ("NtSetDefaultHardErrorPort", 1),
    ("NtSetDefaultLocale", 2),
    ("NtSetDefaultUILanguage", 1),
    ("NtSetEaFile", 4),
    ("NtSetEvent", 2),
    ("NtSetInformationDebugObject", 5),
    ("NtSetInformationFile", 5),
    ("NtSetInformationJobObject", 4),
    ("NtSetInformationObject", 4),
    ("NtSetInformationProcess", 4),
    ("NtSetInformationThread", 4),
    ("NtSetInformationToken", 4),
    ("NtSetInformationVirtualMemory", 6),
    ("NtSetIoCompletion", 5),
    ("NtSetQuotaInformationFile", 4),
    ("NtSetSecurityObject", 3),
    ("NtSetSystemEnvironmentValueEx", 5),
    ("NtSetSystemInformation", 3),
    ("NtSetSystemPowerState", 3),
    ("NtSetSystemTime", 2),
    ("NtSetThreadExecutionState", 2),
    ("NtSetTimer", 7),
    ("NtSetTimerResolution", 3),
    ("NtSetUuidSeed", 1),
    ("NtSetValueKey", 6),
    ("NtSetVolumeInformationFile", 5),
    ("NtShutdownSystem", 1),
    ("NtSignalAndWaitForSingleObject", 4),
    ("NtSuspendProcess", 1),
    ("NtSuspendThread", 2),
    ("NtTerminateJobObject", 2),
    ("NtTerminateProcess", 2),
    ("NtTerminateThread", 2),
    ("NtTestAlert", 0),
    ("NtTraceControl", 6),
    ("NtTraceEvent", 4),
    ("NtUnloadDriver", 1),
    ("NtUnloadKey", 1),
    ("NtUnloadKey2", 2),
    ("NtUnloadKeyEx", 2),
    ("NtUnlockFile", 5),
    ("NtUnlockVirtualMemory", 4),
    ("NtUnmapViewOfSection", 2),
    ("NtWaitForKeyedEvent", 4),
    ("NtWaitForDebugEvent", 4),
    ("NtWaitForMultipleObjects", 5),
    ("NtWaitForSingleObject", 3),
    ("NtWriteFile", 9),
    ("NtWriteFileGather", 9),
    ("NtWriteVirtualMemory", 5),
    ("NtYieldExecution", 0),
    ("NtAcquireCMFViewOwnership", 3),
    ("NtAddBootEntry", 2),
    ("NtAddDriverEntry", 2),
    ("NtAlertMultipleThreadByThreadId", 4),
    ("NtAlertResumeThread", 2),
    ("NtAlertThread", 1),
    ("NtAlertThreadByThreadId", 1),
    ("NtAllocateReserveObject", 3),
    ("NtAllocateUuids", 4),
    ("NtAllocateVirtualMemoryEx", 7),
    ("NtAlpcCancelMessage", 3),
    ("NtAlpcConnectPortEx", 11),
    ("NtAlpcCreatePortSection", 6),
    ("NtAlpcCreateResourceReserve", 4),
    ("NtAlpcCreateSectionView", 3),
    ("NtAlpcCreateSecurityContext", 3),
    ("NtAlpcDeletePortSection", 3),
    ("NtAlpcDeleteResourceReserve", 3),
    ("NtAlpcDeleteSectionView", 3),
    ("NtAlpcDeleteSecurityContext", 3),
    ("NtAlpcDisconnectPort", 2),
    ("NtAlpcImpersonateClientContainerOfPort", 3),
    ("NtAlpcImpersonateClientOfPort", 3),
    ("NtAlpcOpenSenderProcess", 6),
    ("NtAlpcOpenSenderThread", 6),
    ("NtAlpcQueryInformation", 5),
    ("NtAlpcQueryInformationMessage", 6),
    ("NtAlpcRevokeSecurityContext", 3),
    ("NtAlpcSetInformation", 4),
    ("NtAreMappedFilesTheSame", 2),
    ("NtAssociateWaitCompletionPacket", 8),
    ("NtCancelSynchronousIoFile", 3),
    ("NtCancelWaitCompletionPacket", 2),
    ("NtCommitComplete", 2),
    ("NtCommitEnlistment", 2),
    ("NtCommitTransaction", 2),
    ("NtCompactKeys", 2),
    ("NtCompareTokens", 3),
    ("NtCompressKey", 1),
    ("NtContinueEx", 2),
    ("NtConvertBetweenAuxiliaryCounterAndPerformanceCounter", 4),
    ("NtCreateEnlistment", 8),
    ("NtCreateEventPair", 3),
    ("NtCreateKeyTransacted", 8),
    ("NtCreateProfile", 9),
    ("NtCreateResourceManager", 7),
    ("NtCreateSectionEx", 9),
    ("NtCreateTransaction", 10),
    ("NtCreateTransactionManager", 6),
    ("NtCreateWaitCompletionPacket", 3),
    ("NtCreateWaitablePort", 5),
    ("NtCreateWnfStateName", 7),
    ("NtCreateWorkerFactory", 10),
    ("NtDeleteBootEntry", 1),
    ("NtDeleteDriverEntry", 1),
    ("NtDeleteFile", 1),
    ("NtDeleteWnfStateData", 2),
    ("NtDeleteWnfStateName", 1),
    ("NtEnumerateBootEntries", 2),
    ("NtEnumerateDriverEntries", 2),
    ("NtEnumerateSystemEnvironmentValuesEx", 3),
    ("NtEnumerateTransactionObject", 5),
    ("NtExtendSection", 2),
    ("NtFlushBuffersFileEx", 5),
    ("NtFlushInstallUILanguage", 2),
    ("NtFlushProcessWriteBuffers", 0),
    ("NtFlushWriteBuffer", 0),
    ("NtFreezeRegistry", 1),
    ("NtFreezeTransactions", 2),
    ("NtGetCurrentProcessorNumber", 0),
    ("NtGetCurrentProcessorNumberEx", 1),
    ("NtGetMUIRegistryInfo", 3),
    ("NtGetNextProcess", 5),
    ("NtGetNextThread", 6),
    ("NtGetNotificationResourceManager", 7),
    ("NtInitializeNlsFiles", 3),
    ("NtIsUILanguageComitted", 0),
    ("NtLockProductActivationKeys", 2),
    ("NtLockRegistryKey", 1),
    ("NtMapCMFModule", 6),
    ("NtMapViewOfSectionEx", 9),
    ("NtModifyBootEntry", 1),
    ("NtModifyDriverEntry", 1),
    ("NtNotifyChangeDirectoryFileEx", 10),
    ("NtNotifyChangeMultipleKeys", 12),
    ("NtOpenEnlistment", 5),
    ("NtOpenKeyEx", 4),
    ("NtOpenKeyTransacted", 4),
    ("NtOpenKeyTransactedEx", 5),
    ("NtOpenKeyedEvent", 3),
    ("NtOpenResourceManager", 5),
    ("NtOpenSession", 3),
    ("NtOpenTransaction", 5),
    ("NtOpenTransactionManager", 6),
    ("NtPrePrepareComplete", 2),
    ("NtPrePrepareEnlistment", 2),
    ("NtPrepareComplete", 2),
    ("NtPrepareEnlistment", 2),
    ("NtPropagationComplete", 4),
    ("NtPropagationFailed", 3),
    ("NtQueryBootEntryOrder", 2),
    ("NtQueryBootOptions", 2),
    ("NtQueryDirectoryFileEx", 10),
    ("NtQueryDriverEntryOrder", 2),
    ("NtQueryInformationByName", 5),
    ("NtQueryInformationEnlistment", 5),
    ("NtQueryInformationPort", 5),
    ("NtQueryInformationResourceManager", 5),
    ("NtQueryInformationTransaction", 5),
    ("NtQueryInformationTransactionManager", 5),
    ("NtQueryInformationWorkerFactory", 5),
    ("NtQueryIntervalProfile", 2),
    ("NtQueryLicenseValue", 5),
    ("NtQueryMultipleValueKey", 6),
    ("NtQueryOpenSubKeys", 2),
    ("NtQueryOpenSubKeysEx", 4),
    ("NtQueryPortInformationProcess", 0),
    ("NtQuerySystemEnvironmentValue", 4),
    ("NtQueryTimerResolution", 3),
    ("NtQueryWnfStateData", 6),
    ("NtQueryWnfStateNameInformation", 5),
    ("NtQueueApcThreadEx", 6),
    ("NtQueueApcThreadEx2", 7),
    ("NtReadOnlyEnlistment", 2),
    ("NtReadRequestData", 6),
    ("NtRecoverEnlistment", 2),
    ("NtRecoverResourceManager", 1),
    ("NtRecoverTransactionManager", 1),
    ("NtRegisterProtocolAddressInformation", 5),
    ("NtReleaseCMFViewOwnership", 0),
    ("NtReleaseWorkerFactoryWorker", 1),
    ("NtRenameTransactionManager", 2),
    ("NtReplacePartitionUnit", 3),
    ("NtReplyWaitReceivePortEx", 5),
    ("NtReplyWaitReplyPort", 2),
    ("NtRequestPort", 2),
    ("NtRollbackComplete", 2),
    ("NtRollbackEnlistment", 2),
    ("NtRollbackTransaction", 2),
    ("NtRollforwardTransactionManager", 2),
    ("NtSaveMergedKeys", 3),
    ("NtSetBootEntryOrder", 2),
    ("NtSetBootOptions", 2),
    ("NtSetDriverEntryOrder", 2),
    ("NtSetEventBoostPriority", 1),
    ("NtSetHighEventPair", 1),
    ("NtSetHighWaitLowEventPair", 1),
    ("NtSetInformationEnlistment", 4),
    ("NtSetInformationKey", 4),
    ("NtSetInformationResourceManager", 4),
    ("NtSetInformationTransaction", 4),
    ("NtSetInformationTransactionManager", 4),
    ("NtSetInformationWorkerFactory", 4),
    ("NtSetIntervalProfile", 2),
    ("NtSetIoCompletionEx", 6),
    ("NtSetLdtEntries", 4),
    ("NtSetLowEventPair", 1),
    ("NtSetLowWaitHighEventPair", 1),
    ("NtSetSystemEnvironmentValue", 2),
    ("NtShutdownWorkerFactory", 2),
    ("NtSinglePhaseReject", 2),
    ("NtStartProfile", 1),
    ("NtStopProfile", 1),
    ("NtSubscribeWnfStateChange", 4),
    ("NtSystemDebugControl", 6),
    ("NtThawRegistry", 0),
    ("NtThawTransactions", 0),
    ("NtTranslateFilePath", 4),
    ("NtUnmapViewOfSectionEx", 3),
    ("NtUnsubscribeWnfStateChange", 1),
    ("NtUpdateWnfStateData", 7),
    ("NtVdmControl", 2),
    ("NtWaitForAlertByThreadId", 2),
    ("NtWaitForMultipleObjects32", 5),
    ("NtWaitForWorkViaWorkerFactory", 2),
    ("NtWaitHighEventPair", 1),
    ("NtWaitLowEventPair", 1),
    ("NtWorkerFactoryWorkerReady", 1),
    ("NtWriteRequestData", 6),
    ("NtAlpcAcceptConnectPort", 9),
    ("NtAlpcConnectPort", 11),
    ("NtAlpcCreatePort", 3),
    ("NtAlpcSendWaitReceivePort", 8),
];

/// The maximum stub-arg count our marshaller supports (the widest NT service,
/// `NtAccessCheckByTypeResultListAndAuditAlarmByHandle` = 17). A gatherer that lacks
/// an exact arity uses this as a conservative sweep bound.
pub const MAX_STUB_ARGS: u8 = 17;

/// Return the exact parameter count of a known `Nt*`/`Zw*` service.
pub fn exact_argc_of(name: &str) -> Option<u8> {
    if let Some(&(_, c)) = NT_ARGC.iter().find(|(n, _)| *n == name) {
        return Some(c);
    }
    if let Some(z) = ZW_ALIASES.iter().find(|z| z.zw_name == name) {
        if let Some(&(_, c)) = NT_ARGC.iter().find(|(n, _)| *n == z.nt_name) {
            return Some(c);
        }
    }
    None
}

/// Return a service's parameter count, conservatively using [`MAX_STUB_ARGS`] for an unknown name.
pub fn argc_of(name: &str) -> u8 {
    exact_argc_of(name).unwrap_or(MAX_STUB_ARGS)
}

/// `const` helper for [`NT_SYSCALLS`] rows.
const fn n(name: &'static str, ssn: u32) -> NtSyscall {
    NtSyscall { name, ssn }
}

/// `const` helper for [`ZW_ALIASES`] rows.
const fn z(zw_name: &'static str, nt_name: &'static str, ssn: u32) -> ZwAlias {
    ZwAlias {
        zw_name,
        nt_name,
        ssn,
    }
}

/// Look up an `Nt*` (or aliased `Zw*`) export's SSN by name. Returns `None` for an unknown name.
///
/// A `Zw*` name resolves to the same SSN as its underlying `Nt*` service (per [`ZW_ALIASES`]).
pub fn ssn_of(name: &str) -> Option<u32> {
    if let Some(e) = NT_SYSCALLS.iter().find(|e| e.name == name) {
        return Some(e.ssn);
    }
    ZW_ALIASES.iter().find(|z| z.zw_name == name).map(|z| z.ssn)
}

/// Reverse lookup: the canonical `Nt*` name for an SSN (first `Nt*` match). Returns `None` if no
/// `Nt*` service in the table uses that SSN.
pub fn name_of(ssn: u32) -> Option<&'static str> {
    NT_SYSCALLS.iter().find(|e| e.ssn == ssn).map(|e| e.name)
}

/// `STATUS_INVALID_SYSTEM_SERVICE`: no service exists at this number.
pub const STATUS_INVALID_SYSTEM_SERVICE: u32 = 0xC000_001C;
/// `STATUS_NOT_SUPPORTED`: the service exists, but its NT semantics are not implemented.
pub const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;

/// `NtAlpcDisconnectPort` keeps its LiberNT extension number and is routed to the port service.
pub const NT_ALPC_DISCONNECT_PORT_SSN: u32 = LIBERNT_FULL_EXPORT_SSN_BASE + 20;
/// `NtAlpcImpersonateClientOfPort` keeps its LiberNT extension number as well.
pub const NT_ALPC_IMPERSONATE_CLIENT_OF_PORT_SSN: u32 = LIBERNT_FULL_EXPORT_SSN_BASE + 22;

/// Native ALPC exports whose NT semantics are not implemented yet (#657). They are real
/// services with reserved numbers, so a call reports `STATUS_NOT_SUPPORTED`, not a missing
/// service.
pub const UNSUPPORTED_ALPC_SERVICES: &[&str] = &[
    "NtAlpcCancelMessage",
    "NtAlpcConnectPortEx",
    "NtAlpcCreatePortSection",
    "NtAlpcCreateResourceReserve",
    "NtAlpcCreateSectionView",
    "NtAlpcCreateSecurityContext",
    "NtAlpcDeletePortSection",
    "NtAlpcDeleteResourceReserve",
    "NtAlpcDeleteSectionView",
    "NtAlpcDeleteSecurityContext",
    "NtAlpcImpersonateClientContainerOfPort",
    "NtAlpcOpenSenderProcess",
    "NtAlpcOpenSenderThread",
    "NtAlpcQueryInformation",
    "NtAlpcQueryInformationMessage",
    "NtAlpcRevokeSecurityContext",
    "NtAlpcSetInformation",
];

/// The status of a call whose number reached no registered or routed service.
pub fn unregistered_service_status(ssn: u64) -> u32 {
    let unsupported = u32::try_from(ssn)
        .ok()
        .and_then(name_of)
        .is_some_and(|name| UNSUPPORTED_ALPC_SERVICES.contains(&name));
    if unsupported {
        STATUS_NOT_SUPPORTED
    } else {
        STATUS_INVALID_SYSTEM_SERVICE
    }
}

#[cfg(test)]
mod tests;
