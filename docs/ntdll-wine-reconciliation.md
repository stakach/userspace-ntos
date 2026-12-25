# Wine ntdll Reconciliation

This document is the semantic companion to the checked catalog at
`tools/ntdll-dll-verify/fixtures/wine-ntdll-reconciliation-2ecc2f84.tsv`. It covers the exact 372
names missing from `.tmp/nt-ntdll.dll` at the pinned Wine baseline. The verifier checks the exact
tracked-manifest content hash, joins every catalog row to the frozen Wine kind, argument, flag, and
alias row, and separately checks the effective arguments and return/data class selected from the
strongest source. A catalog state change and a PE export change must agree; otherwise
`--wine-report` fails with reconciliation drift.

The catalog is an implementation ledger, not permission to export placeholders. Each row carries a
state and the evidence for it, which `reconciliation_evidence.rs` checks against the repository
source on every parse:

| state | meaning | evidence the verifier checks |
|---|---|---|
| `planned` | ABI and contract known; the name is absent. | none (`-`) |
| `blocked-abi` | No NT5, ReactOS, or Wine reference establishes a safe signature; the name stays absent. | none (`-`) |
| `implemented` | Real behaviour pinned by host tests. | `test:<path>::<fn>` naming a `#[test]` in a root-workspace member (never the DLL crate or a bare-metal component); the export must not be a stub body or stub macro. A kernel `Nt*` row also cites `service:<Name>` (an executive `NativeService::<Name>` arm that is not the `STATUS_NOT_IMPLEMENTED` arm) `trap-override:<fn>` (a user-mode `define_stub_arity!` body), or `native-route:<Variant>` (a `NativeAlpcService` that `nt-syscall-abi` routes before the service table). |
| `alias` | A `Zw*` export of an `implemented` `Nt*` row. | none; the built PE must share the target RVA or tail-jump to it. |
| `exported-untested` | Real behaviour with no qualifying host test yet. | `source:<file>` that defines the export. |
| `exported-unsupported` | Exported, but only reports an unsupported operation. | `<mechanism>:<reason>`: `stub-body` (the body reduces to `STATUS_NOT_IMPLEMENTED`/`STATUS_NOT_SUPPORTED`, returned or raised, NULL, EOF, or a void no-op, after argument discards and null-guarded output clears), `stub-macro` (the generating macro's body reduces the same way), `no-executive-service` (an unmodified trap stub with no `NativeService`, so `STATUS_INVALID_SYSTEM_SERVICE`), `executive-not-implemented` (the executive arm returns `STATUS_NOT_IMPLEMENTED`), `unsupported-service` (listed in `nt-syscall-abi`'s `UNSUPPORTED_ALPC_SERVICES`, which the dispatcher answers with `STATUS_NOT_SUPPORTED`), or `alias-of-unsupported` (the `Zw*` of such an `Nt*` row). |

Every exported state requires the built PE to contain executable code or writable non-executable
data of the cataloged shape, rejects forwarders, and preserves every exported alias by a shared RVA
or verified direct tail jump. A `Zw*` row is `alias` exactly when its `Nt*` row is `implemented`,
and otherwise has the `Nt*` row's state. The verifier proves a test exists and that a stub is not
claimed as behaviour; that a cited test exercises the export's own logic is a reviewed claim. The
later generated-wrapper gate still proves the complete calling ABI before final compatibility
closure.

## Frozen authority

- Wine commit: `2ecc2f84b45ec42afbf1725d756181180a8204b1`.
- Wine `ntdll.spec` blob: `10d42eeb1387204518711814923e19b6bbed25cf`.
- Spec SHA-256: `25fafa3c7f9c2f981f1dcd70ee4315d8dedb13a695a20528a80843df86fff15c`.
- Tracked normalized manifest SHA-256:
  `bea27b141201215aebc8bc82b2ab6a75913f3a348ec0146690d5cea273627177`.
- Baseline gap: 372 names, SHA-256
  `a42e5d3ab87a3d9538e1451c109ceb06f3c7bd4dbf131ac48f017ab002e206e6` over the sorted,
  newline-terminated name list.
- Classification: 49 slices, SHA-256
  `dfe7d4e030b44e7da62020a10b1820895513cc16d9f783e12fd05a973d8573f6` over
  `name/group/owner/abi-authority/effective-args/return-class`.
- Ownership: 71 genuine kernel services, 71 `Zw` aliases of those services, 227 user-mode ntdll
  routines, and 3 ntdll data/TLS exports.

On x86-64, Wine's `stdcall` and `cdecl` rows both use the Windows x64 calling convention. Wine
argument tokens remain the normalized inventory ABI unless `effective-args` records a stronger
source override. `return-class` records the caller-visible scalar, pointer, nonreturning, or data
shape for every planned row. Wine `-syscall` values are Wine host ordinals and are never our ABI
input.

### ABI overrides and blockers

- `NtTraceEvent` is the ReactOS four-argument ABI `(ULONG handle, ULONG flags, ULONG header_length,
  EVENT_TRACE_HEADER*)`; Wine marks it as a bare stub.
- `NtWaitForMultipleObjects32` is the ReactOS five-argument WOW64 adapter ABI `(ULONG count,
  LONG32* handles, WAIT_TYPE, BOOLEAN alertable, LARGE_INTEGER*)`; handles are widened with their
  sign, not pointer-cast.
- `_vsnprintf_s` has five arguments `(char*, size_t, size_t count, const char*, va_list)`. The
  pinned Wine spec incorrectly records four; Wine's implementation and CRT header are authoritative.
- `_fltused` is a writable 32-bit data export initialized to `0x9875`, not a callable Wine stub.
- `LdrSystemDllInitBlock` is writable `SYSTEM_DLL_INIT_BLOCK` data. The four `Ntdll*WndProc*`
  bridges use `LRESULT(HWND, UINT, WPARAM, LPARAM)`, not four undifferentiated scalar arguments.
- `CsrAllocateCapturePointer`, `CsrClientMaxMessage`, `CsrClientSendMessage`,
  `CsrClientThreadConnect`, `CsrpProcessCallbackRequest`, and `RtlSetPropertyClassId` remain
  `blocked-abi`. Do not infer prototypes from Wine bare-stub rows or partial NT5 call sites.

## Native service slices

Every native slice is kernel-owned and must enter through `nt-syscall-abi`; its `Zw` row is an
ntdll tail alias to the same shared SSN and body. An export, argc row, dispatcher route, real
mechanism, and alias land atomically. No unsupported service is exported with a success or generic
failure body.

Current frontier (2026-12-25): 349 of the 372 baseline names are exported and 23 remain absent. The
ledger records 182 implemented, 61 alias, 61 exported-untested, 45 exported-unsupported, 17 planned,
and 6 ABI-blocked rows. The fixed 372-name baseline and classification hashes remain unchanged.
Group notes below describe behaviour; the catalog state is authoritative for test coverage.

| group | count | mechanism and initial exact contract |
|---|---:|---|
| `K-security` | 3 | Audit access captures type lists/mapping and returns granted access, access status, and generate-on-close under real privilege policy. Token comparison uses token-equivalence rules. A LowBox token is a Low-integrity copy that stands for one package: access checks must also pass for the package, its enabled capabilities or all packages, and the given handles keep their objects until its last copy is gone. |
| `K-thread` | 14 | Alert/resume/APC operations reference real threads, preserve suspend counts, consume reserve objects atomically, and wake only the matching alertable wait. `NtQueryMutant` initially supports only exact-size `MutantBasicInformation`. CreateThreadEx publishes TEB/client-ID attributes. Worker-factory readiness waits for a real factory object. `NtWaitForMultipleObjects32` is the same wait as `NtWaitForMultipleObjects` over packed `LONG` handles. |
| `K-object` | 2 | Reserve objects are typed, quota-owned, one-shot APC/IOCP resources. Object comparison succeeds only for the same canonical object and otherwise returns `STATUS_NOT_SAME_OBJECT`. |
| `K-vm` | 7 | Extended allocation/map/section calls capture and validate every parameter record; count zero may share the canonical operation. Mapped-file comparison distinguishes unmapped, private, different-file, and same-file views. Unmap accepts only documented placeholder/boost flags. Process write-buffer flush is a real cross-CPU barrier. |
| `K-process` | 3 | Process/thread enumeration follows canonical live object order and ends with `STATUS_NO_MORE_ENTRIES`. CreateUserProcess implements the complete `PS_CREATE_INFO` state machine and `PS_ATTRIBUTE_LIST`, publishes both handles atomically, and reports failure-state fields before rollback. |
| `K-io` | 6 | Cancellation selects real live IRPs by file/thread/IOSB and drains the selection before return. DeleteFile uses open-for-delete and filesystem share/disposition rules. FlushBuffersFileEx validates flag-specific input. IOCP Ex calls preserve packet order, counts, timeout/APC behavior, and reserve-object consumption. |
| `K-config` | 9 | Multi-key notification and multi-value query use one coherent registry snapshot. QueryMultipleValueKey owns buffer length in/out, offsets, types, and required length. Rename is atomic under one parent. SetInformationKey supports exact-size `KeyWriteTimeInformation`; user flags are not stored, so that class and the others return `STATUS_INVALID_INFO_CLASS`. Transacted calls wait for a real config/KTM transaction view. |
| `K-lpc` | 3 | Read/WriteRequestData validate port, message/client provenance, data-info index, bounds, and cross-process copy. ReplyWaitReceivePortEx combines reply and receive in order and honors timeout without consuming an unrelated message. |
| `K-alpc` | 6 | Create, connect, accept and send/wait/receive are implemented: our ntdll calls them on `ALPC_SSN_BASE` (0x700), native ingress routes them to the port service before the service table, and they share the classic-LPC port core without ever falling back to LPC. DisconnectPort keeps its LiberNT extension number and is routed the same way; it severs the connection, loses parked replies, and posts one `LPC_PORT_CLOSED` to the server when the client disconnects. ImpersonateClientOfPort is routed from its LiberNT number too: the port service reports the exact sender (process, thread and both activation generations) of the request the server holds, the port must carry `ALPC_PORFLG_ALLOWIMPERSONATION`, a recycled sender is `STATUS_INVALID_CID`, and the client's dynamic token is installed through the classic-LPC impersonation steps; static-QoS connections answer `STATUS_NOT_SUPPORTED` until connect captures their token. The 17 other ALPC services are reserved services the dispatcher answers with `STATUS_NOT_SUPPORTED` until each lands (#657). |
| `K-nls` | 2 | Initialize maps authoritative system NLS data and returns base/default LCID/size. Section lookup caches the requested real type/id mapping and reports unknown types or IDs exactly. |
| `K-time` | 6 | UUID allocation persists monotonic time/sequence/node state. Timer query supports only exact-size `TimerBasicInformation`. Resolution calls expose actual scheduler increments, maintain per-process requests, and recompute global resolution; a clearing process with no request gets `STATUS_TIMER_RESOLUTION_NOT_SET`. Profiling and auxiliary-counter conversion must affect real clock domains or return a defined unsupported status. |
| `K-system` | 6 | CurrentProcessorNumber reports the current logical CPU. Initial SystemInformationEx classes are logical-processor relationships, CPU sets, idle cycles, and supported architectures with class-specific length failures. Firmware variables come from the real platform store: on a PC the one variable is `LastKnownGood`, kept in CMOS, and every other name fails with `STATUS_UNSUCCESSFUL`. Debug requires privilege and per-command sizes. ETW/trace needs real session/event state and never drops work with success. |
| `K-ktm` | 3 | Create/commit/rollback operate on typed transaction and participant state with timeout, legal transitions, isolation, prepare/commit/rollback, and wait semantics. Fake handles and dropped success are prohibited. |
| `K-arch` | 1 | Native x64 SetLdtEntries returns `STATUS_NOT_IMPLEMENTED`, as Windows and Wine do. Descriptor validation is added only with a real WOW64 LDT contract; fake success is not compatibility. |

Twenty-seven names retain their ReactOS `sysfuncs.lst` SSNs:

```text
4 AccessCheckByTypeAndAuditAlarm     13 AlertResumeThread
14 AlertThread                       17 AllocateUuids
20 AreMappedFilesTheSame             30 CompareTokens
65 DeleteFile                        118 NotifyChangeMultipleKeys
168 QueryMultipleValueKey            169 QueryMutant
179 QuerySystemEnvironmentValue       183 QueryTimer
184 QueryTimerResolution              193 ReadRequestData
200 RenameKey                         204 ReplyWaitReceivePortEx
229 SetEventBoostPriority             235 SetInformationKey
240 SetIntervalProfile                242 SetLdtEntries
254 SetTimerResolution                264 SystemDebugControl
269 TraceEvent                        286 WriteRequestData
290 OpenKeyedEvent                    294 GetCurrentProcessorNumber
295 WaitForMultipleObjects32
```

`NtCreateThreadEx` already has argc 11 and an executive mechanism, but the self-test-private SSN
`0xA5` collides with the fixed ReactOS table and must be retired. Allocate public post-ReactOS
services from a named project extension range. The routed ALPC services use the separately
reserved `ALPC_SSN_BASE` range (0x700), below the 0x1000 win32k shadow table; DisconnectPort and
ImpersonateClientOfPort are routed from their LiberNT extension numbers. Never reuse Wine
ordinals.

Strongest local sources are NT5 timer/mutant/config/LPC implementations, ReactOS
`ntoskrnl/sysfuncs.lst` and typed prototypes, and Wine's newer API tests. ReactOS registry, x64 LDT,
and trace stubs are gaps to implement, not behavior to preserve.

## Rtl slices

| group | count | ownership, behavior, and failure boundary |
|---|---:|---|
| `U1-context` | 19 | Extend the existing dynamic-function and unwind cores. Growable tables enforce allocation and monotonic count/max. Extended contexts validate architecture/XSTATE masks and return invalid-parameter, not-supported, or buffer-overflow as appropriate. VirtualUnwind2 preserves handler filtering and bad-table/access failures. `RtlIsEcCode` is exported (no host test yet): ARM64EC code exists only in a process an ARM64 system hosts, and this personality runs x64 natively on AMD64. |
| `U2-sync` | 6 | WaitOnAddress supports sizes 1/2/4/8 only, compares before parking, and has real wake-one/all and timeout races. Barriers cap the spin count, are cyclic, return true only to the last entrant, ignore undocumented flags as Wine's tests require, and make deletion wait only for entrants that passed `0x10000`. |
| `U3-security` | 6 | Implement trust-label ACE validation, SHA-1 service SIDs, SHA-256 capability SIDs, SD creation/inheritance, and secure-memory callback registration from NT5. Only user-security-object creation needs token queries. `RtlAddProcessTrustLabelAce` is exported (only its validation is host-tested): `rtl::security::check_process_trust_label_ace` validates the type and the `winnt.h` valid mask, then the shared known-ACE append. |
| `U4-property` | 13 | A pure mapped-stream property-set implementation supports read/write/create/create-if/delete, simple/non-simple values, GUID/name conversion, enumeration/query/set/delete, and flush failures. `RtlSetPropertyClassId` remains absent pending an ABI oracle. |
| `U5-nls` | 14 | UI-language state and list parsing are process/thread-local and validate flags/syntax. Full IDN/normalization waits for authoritative NLS sections and validates forms, UTF-16, flags, labels, output sizes, and mapping availability. Do not copy ReactOS's unconditional locale success. `RtlConvertDeviceFamilyInfoToString` is exported (only the names are host-tested): it names the family and form `RtlGetDeviceFamilyInfoEnum` reports, with Wine's both-sizes `BUFFER_TOO_SMALL` contract. |
| `U6-path` | 5 | Implemented. `RtlGetFullPathName_U`/`_UEx` share one UTF-16 port of Wine's `get_full_path_helper`/`collapse_path`, pinned by Wine's Windows-verified `ntdll/tests/path.c` table (trailing dot/space trimming, separator collapsing, UNC and `\\.\`/`\\?\` roots, `\\.\<device>` without a file part, per-drive `=X:` directories, zero for empty or blank names, exact byte lengths); a bare `X:` drops the trailing separator as ReactOS' Windows-run apitest pins. The same core now backs every DOS-to-NT conversion. `RtlGetSearchPath`/`RtlGetExePath` build Wine's order (image directory, `.`, System32/System/Windows from `NtSystemRoot`, `PATH`) into a process-heap string `RtlReleasePath` frees; safe mode moves `.` after the system directories and `RtlGetExePath` honours `NoDefaultCurrentDirectoryInExePath`. `RtlSetSearchPathMode` keeps process-wide state that rejects invalid flags and denies changes after a permanent enable, as Wine's `kernel32/tests/path.c` pins. Safe mode starts enabled (the Windows default); the `SafeProcessSearchMode` registry override is not read. |
| `U7-heap` | 6 | Add a real process heap registry and committed/reserved/protection metadata. Enumeration is concurrent-safe and callback-stoppable. Usage/backtrace/lock data is reported only when real; invalid heap and protection transitions remain observable. Skipped, no defensible implementation yet: `RtlExtendHeap` adopts caller memory as a new heap segment, which the `Heap`/`Backing` model (one owned region plus peer heaps) cannot represent; `RtlUsageHeap` needs NT5's allocated/added/removed entry ledger kept in `Usage->Reserved` across calls. ReactOS leaves both unimplemented and no LiberNT binary imports them. |
| `U8-bitmap` | 6 | Implement backward/longest/set-run scans and a separate NT5-quality range-list module. FindRange must honor shared/conflict/callback rules; Wine's zero-return semantic stub is not sufficient. `RtlDeleteRange`, `RtlDeleteOwnersRanges` and `RtlFindRange` are skipped: the catalog has no user-mode range-list creator (`RtlInitializeRangeList`/`RtlAddRange` are not Wine exports), so these would act only on lists nothing in ntdll builds. Driver range lists are the executive's (`nt-compat-exports::range_list`). |
| `U9-pe-rb` | 3 | PE lookup rejects absent, zero-RVA, and forwarder entries. A new intrusive red-black tree maintains parent/color bits, root/min, rotations, and invariants; the existing AVL tree is not a substitute. `RtlRbInsertNodeEx`/`RtlRbRemoveNode` are implemented in `rtl::rb_tree` (Wine's algorithm on the `ntdef.h` node layout), with every red-black, parent, colour-bit and minimum invariant checked after each insert and remove. |
| `U10-misc` | 14 | Time wrappers use real system/performance sources. RegistryValuesEx is an exact alias/wrapper over the existing query engine. NtUser PFN tables validate sizes, initialize once, reject pre-init retrieve/reset, and publish synchronized stable tables. Package/placeholder identity needs honest process state. RemoteCall needs suspend/context/remote-stack primitives. `RtlIsCurrentThread` is implemented over `rtl::current_object` (shared with `RtlIsCurrentProcess`): the pseudo-handle, or a `ThreadBasicInformation` query that reports the caller's thread id. Skipped: `RtlQueryPackageIdentity` (the token model has no package claims to read, and Wine's unconditional `STATUS_NOT_FOUND` would answer without reading one) and `RtlQueryProcessPlaceholderCompatibilityMode` (our PEB is the NT 5.2 layout and the executive uses the page tail; no placeholder field at PEB+0x7b0 is modelled or set). |
| `U11-wow64` | 17 | Pure CPU-layout and lock-free offset-list helpers may land first. Native-only queries may report AMD64 and guest unsupported. Context/APC/emulator calls remain absent until WOW64 TEB/CPU-area, ThreadWow64Context, guest-machine, LDT, and APC contracts exist. No fake native WOW64 success. |

NT5 is the authority where Wine/ReactOS mark security, property, heap, range, remote-call, or WOW64
rows as stubs. Wine supplies the stronger wait/barrier, XSTATE, path, IDN, language, red-black tree,
and modern-process contracts. The checked manifest still records bare Wine-stub ABI as `-`; the
catalog names the stronger source or blocks the export.

## Thread-pool slices

All 35 `Tp*` routines are user-mode ntdll policy over existing thread, wait, timer, event, mutant,
semaphore, duplicate-object, file-completion, and IOCP primitives. They must be implemented as one
coherent object/lifetime model over `nt-rtl-work-item` and `nt-rtl-timer-wait`; partial independent
exports would create unsafe cleanup and refcount behavior.

| group | count | required contract |
|---|---:|---|
| `T1-pool` | 6 | Implemented in `rtl::threadpool`, after Wine's `threadpool.c`: three priority queues, min/max workers (default max 500), busy accounting, stack reserve/commit from the image, environment versions 1/3 (others and bad priorities fail with invalid-parameter; an activation context is refused as unsupported). Each pool starts its own workers with `RtlCreateUserThread`; an idle worker leaves after 5 s above the minimum, or when its pool has no objects. One process-wide critical section guards the bookkeeping; callbacks run outside it. |
| `T2-cleanup` | 3 | Implemented: members are detached and referenced, optionally cancelled, waited for until no callback runs, given one cancel callback on the releasing thread unless they were released or finished as simple callbacks, then released. |
| `T3-work` | 5 | Implemented on the Wine-design pool (replacing the `RtlQueueWorkItem` adapter): each post is a pending unit, objects with several posts take turns, waits optionally cancel pending posts and wait for associated callbacks, and simple posts run once then release. |
| `T4-timer` | 5 | Implemented after Wine's `timerqueue`: one thread waits on an absolute and a relative `NtCreateTimer` notification timer, each armed with `NtSetTimer` for its list's next due time (absolute due times run on the system clock, relative ones and periodic rearms on the performance counter). Due order is exact (ties keep arrival order); a periodic timer rearms one period after its due time, never at or before now; a zero due time submits at once; a null due time disarms; overlapping windows coalesce into one wake; the thread leaves when the last timer is released. |
| `T5-wait` | 4 | Implemented after Wine's `waitqueue`: buckets of `MAXIMUM_WAIT_OBJECTS - 1` waits, each with a thread in `NtWaitForMultipleObjects` over duplicated handles plus a synchronization update event. A wait fires once per `TpSetWait`, as `WAIT_OBJECT_0` on a signal or `WAIT_TIMEOUT` once its system-clock due time passed; a signal from a round begun before the handle changed is ignored; cancellation drops queued signals with their count. Empty buckets exit after 5 s. |
| `T6-io` | 5 | Implemented after Wine's `ioqueue`: one process port (`NtCreateIoCompletion`); each object binds its file with `NtSetInformationFile(FileCompletionInformation)` keyed by the object, which the executive supports for hosted Files (`exec_hosted_file_set.rs`, delivered by `post_file_completion_packet`). One thread removes packets; a packet for a started operation queues one callback, cancelled operations become skipped packets, and a released object goes once nothing more is owed. |
| `T7-callback` | 7 | Implemented: completion actions run after the callback and its finalization callback in Wine's order (critical section, mutex, semaphore, event, DLL), first registration wins, and a failed release skips the rest. MayRunLong grows a busy pool or reports `STATUS_TOO_MANY_THREADS`; it and Disassociate ignore a call from another thread. Disassociate releases object waits but not cleanup-group waits. |

## Loader, CSR, and compatibility slices

| group | count | required contract |
|---|---:|---|
| `A1-apiset` | 2 | A bounds-checked immutable `PEB.ApiSetMap` view shared by queries, imports, and forwarders. PresenceEx rejects dots, distinguishes schema membership from resolvable presence, and returns success with false outputs for absence. Remove pseudo-DLL loading fallback. |
| `L1-search` | 6 | Implemented. `loader::dll_search` holds the process `DllSearchState` (the `LdrSetDllDirectory` directory, `LdrAddDllDirectory` user directories newest first, default flags) and ports Wine `LdrGetDllPath`, pinned by Wine `kernel32/tests/{path,module}.c`. `LdrLoadDll` honours its `DllPath`, or the `LdrGetDllPath` order for a null path or low-bit-tagged `LOAD_LIBRARY_SEARCH_*` flags; process-init static imports use the default order. A `SearchPlan` maps each entry to an NT directory, keeping the System32/System/Windows directories as their exact `\SystemRoot` names, and every static, dependent and runtime load searches it; a System32-redirected name opens only in System32. State lives under the loader lock; cookies are opaque, never reissued, and stale/double removal returns invalid-parameter. An image found outside the system directories records its DOS path as `FullDllName`. Remaining: module identity and found paths stay lowercase ASCII (non-ASCII fails the load); no KnownDLLs section lookup. |
| `L2-resolve` | 2 | FullName uses the live module table and exact buffer lengths. Delay resolution loads, resolves name/ordinal, atomically patches IAT once, then invokes DLL reason-4 or system failure hooks; unresolved work is never synthetic success. |
| `L3-data` | 1 | Publish and populate writable SystemDllInitBlock only when its dispatcher entries, including RtlUserThreadStart, are real. |
| `W1-user-proc` | 4 | Call the dynamically installed A/W user32 proc tables and preserve exact LRESULT. Land with the NtUser PFN trio, then remove executive callback-result stamping only after end-to-end proof. |
| `S1-winsqm` | 3 | Disabled telemetry has a complete observable void/no-mutation contract. These are user-mode no-ops, not NTSTATUS stubs or kernel services. `WinSqmSetIfMaxDWORD` is exported as that no-op, cataloged `exported-unsupported`. |
| `C1-csr` | 5 | ABI blocked. Once a native oracle exists, implement user-mode capture/marshal wrappers over the existing real CSR LPC transport. Never add per-name kernel operations. |
| `D1-data-tls` | 2 | `_errno()` returns stable per-thread storage from an explicitly reserved loader-private TEB TLS slot. `_fltused` is 32-bit writable data `0x9875`. |
| `J1-jump` | 3 | One x64 assembly/SEH slice saves/restores nonvolatile GPRs, XMM6-15, control state, stack/frame/RIP; zero longjmp value becomes one and non-null frames unwind finally handlers. |

## CRT slices

| group | count | required contract |
|---|---:|---|
| `C2-integer` | 11 | Implemented. Secure conversions leave a null or zero-sized destination untouched (`EINVAL`), clear `str[0]` for an invalid radix (`EINVAL`), and on `ERANGE` store the reversed low digits after the sign slot before clearing `str[0]`, as Wine's Windows-verified msvcrt tests and the ReactOS CRT do. `_wcstoi64` shares `_wcstoui64`'s scan: invalid bases leave `endptr` untouched, Wine's Unicode zero blocks fold to digits, whitespace follows this DLL's `iswspace`, and overflow saturates toward the sign. Like Wine's ntdll and ReactOS' `_LIBCNT_` build, the ntdll forms do not write `errno`. |
| `C3-path-case` | 8 | Implemented over one narrow/UTF-16 core. `_splitpath_s` rejects a null path or any mismatched pointer/size pair with `EINVAL`, shares `_splitpath`'s component split (including its `\\?\` prefix skip), and plans before publishing: on `ERANGE` it clears every supplied output and writes nothing else. `_makepath_s` follows Wine's ntdll step for step, which reproduces the partial outputs and aliased-buffer results Wine's msvcrt tests pin on Windows. The `_s` case conversions require a terminator within `size`, otherwise clear `str[0]` and return `EINVAL`, then apply the same mapping as the matching non-`_s` export. |
| `C4-printf` | 12 | Secure and counting forms implemented over `nt-printf` through one narrow/UTF-16 buffer core (`_vscprintf`, `sprintf_s`, `swprintf_s`, `vsprintf_s`, `vswprintf_s`, and the `_sn[w]printf_s`/`_vsn[w]printf_s` family). Counts exclude NUL. Secure forms render at most `min(count, size - 1)` units and always terminate; overflow returns -1, keeping the truncated text for a smaller `count` or `_TRUNCATE` and clearing `dst[0]` when `size` alone is too small, as Wine's ntdll `_snprintf_s` and msvcrt `_vsnwprintf_s` tests pin on Windows (Wine's own `_TRUNCATE` exact-size result is not copied). `vsprintf_s`/`vswprintf_s` are the secure form with `count == size`. `_vswprintf` is the unbounded wide form. `sscanf` has Wine's ntdll grammar: no floating-point conversions, `-1` only for an empty input. |
| `C5-classify` | 4 | Implemented over the existing static Latin-1 `_wctype` table (no locale state): `iswalnum`/`iswgraph`/`iswprint` return the matching alpha/digit (+punct, +blank) bits, not a normalized one, and zero above U+00FF; `iswascii` is Boolean `wc < 0x80` over the whole `wint_t`, as in Wine, not ReactOS' byte-truncating `__isascii`. The exports take the 16-bit `wint_t`. |
| `C6-memory-string` | 15 | Implemented through one narrow/UTF-16 core that follows Wine's ntdll contracts, pinned by its Windows-verified msvcrt/msvcr90 tests. `memcpy_s` tolerates overlap and clears the whole destination on a null source or oversized count; `memmove_s` leaves it untouched. String copies clear only `dst[0]` on failure and copy forward over overlapping buffers, a zero size is `EINVAL` without writes, `_TRUNCATE` returns `STRUNCATE`, and an unterminated `strncat_s` destination is `EINVAL`. `_s` tokenizers keep only caller-owned context, and no routine writes `errno`. Legacy `wcstok` is `wcstok_s` over a per-thread TLS slot (index 17) that `LdrpInitializeProcess` reserves in `PEB.TlsBitmap` with index 0 and the CRT `errno` slot (16), as Wine's msvcrt keeps it in per-thread data; Wine ntdll's process-global state is not copied. |
| `C7-sort` | 2 | Implemented. `qsort`/`qsort_s` and `bsearch`/`bsearch_s` share one raw-array core: a zero width, missing comparator, null base with elements or overflowing `count * width` sorts nothing or finds nothing; secure comparators receive the context first. Sorting is a stable in-place insertion sort; search probes Wine's inclusive midpoint so duplicates resolve to the same element. |
| `C8-math` | 6 | Use a proven no_std libm core with IEEE signed-zero/NaN/infinity behavior, argument reduction, ULP tests, and per-thread errno/domain/range plus floating exceptions. Do not extend the existing cosmetic small-range approximation. |

## Implementation order

1. Land pure low-risk Rtl bitmap/range, PE lookup/red-black tree, growable table, path, time/registry
   aliases, NtUser table, WinSqm, `_fltused`, and per-thread `_errno`.
2. Add secure integer/path/string/classification/sort CRT, then formatter/scanner and libm. Land the
   three x64 jump routines atomically.
3. Implement WaitOnAddress/barrier and security SID/SD helpers in host-testable crates.
4. Implement fixed legacy native services whose object/timer/config/file/LPC mechanisms exist,
   preserving the fixed SSNs, exact information classes, and real failures.
5. Build the complete user-mode thread-pool model and wire it only after lifetime/cancellation tests
   cover every object type.
6. Add loader search state with the Rtl path prerequisites and remove ignored/hardcoded search
   machinery; then ApiSet, FullName, delay resolution, and SystemDllInitBlock.
7. Publish CreateThreadEx on a project extension SSN, then ALPC, I/O/IOCP Ex, extended VM/section,
   process enumeration, and CreateUserProcess through shared typed ABIs.
8. Complete NLS mappings, system-information classes, firmware, transactions, LowBox, profiling,
   tracing, and worker factories only with their real mechanisms.
9. Implement WOW64/emulator calls only after an explicit guest-architecture contract. Resolve the
   six blocked ABIs from a native oracle before admitting those exports.

Each slice needs host behavior tests first, target DLL wrappers second, the serialized PE verifier,
and finally a genuine ReactOS desktop boot. No slice may introduce a kernel policy shortcut, Wine
host syscall number, synthetic result, fake handle, ignored parameter array, or fallback path.
