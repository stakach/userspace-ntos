# Lessons

## Preserve ReactOS Empty Object-Name Semantics
- `ObpCaptureObjectName` in `references/reactos/ntoskrnl/ob/oblife.c` accepts a non-null `UNICODE_STRING` with `Length == 0` as an empty captured name, even with a null Buffer. `ObInsertObject` then treats its null captured name buffer as unnamed (`obhandle.c`). Distinguish this valid empty case from odd nonzero length, nonzero length with null Buffer, and names beyond the provider's bounded capacity.
- The same capture path rejects a null `ObjectName` pointer with a nonzero `RootDirectory` (`oblife.c:570-592`). Model root and name presence together; a non-null zero-length name remains valid and unnamed even when root is nonzero.
- For a native boundary with shared permissive probes, add a focused pure classifier and behavioral tests before wiring the boundary. Keep unrelated probes' parsing behavior unchanged.
- Check the native type initializer before inferring `SecurityRequired` from a hosted static's default fields. ReactOS `ExpWin32kInit` sets it for WindowStation and reuses the initializer for Desktop, so unnamed WindowStation insertion still requires security assignment.
- Descriptor inheritance needs the resolved parent Directory, not an ASCII conversion of the final object leaf. Keep the leaf in UTF-16, convert only supported parent components, and validate absolute versus relative names against the supplied root.

## Clean Worktrees Without Losing Shared Git Objects
- On finishing each worktree, reclaim its disk space as part of closeout. Verify the merge and preserve unique edits, commits and active validation evidence before removal. Recheck the worktree list and free space afterwards.
- Classify every dirty source file against its issue, PR, and current reproduction before preserving it. Remove abandoned edits after confirming their intended behavior is obsolete; retain a relevant uncommitted regression with its exact owner and next validation step.
- Before deleting an inactive worktree, check its source status, submodule status, open file handles, and whether any surviving submodule object store names it in `objects/info/alternates`. A clean checkout can still be an object source for another checkout.
- Audit every dirty path before cleanup. Keep a reference link or edit only when its purpose and current owner are known; remove obsolete generated or local edits after confirming they are unused. Check the parent and submodule status again after switching branches so a stale gitlink does not masquerade as a source edit.
- If a removed alternate is already missing, restore reachable objects from an independent remote clone, verify `git fsck --connectivity-only`, then remove the dead alternate. A normal fetch can fail with unresolved deltas while it trusts the missing alternate.
- Local branch names do not need to survive disk cleanup when they are merged into the current mainline, unoccupied by a worktree, and have no open PR. Keep branches with unique commits or active work.

## Prove A Visual Target Is Geometrically Covered
- A missing expected pixel at a click point proves the target is not visible there; it does not prove another window covers that coordinate. Compare the actual window bounds and detect the target surface before naming occlusion.
- OCR of a foreground window title establishes that window is present in the frame, not that it overlaps the click point or caused a missing panel. Keep absent-menu, covered-target, and scene-change rearm decisions separate, and preserve the original interaction deadline.
- When a neutral cursor lies inside the target's change search, its disappearance can make a genuine new target arrow look like a broad scene repaint. Authenticate the old cursor's exact vanished silhouette before excluding its footprint from the repaint bound; keep the new arrow, ambiguity and two stable receipts as independent click requirements.

## Prove A GUI Wrapper Reached Its Callback
- ReactOS `rundll32` tries `W`, then `A`, then the unsuffixed export. W/A lookup misses alone do not show that the unsuffixed export failed or that the callback ran.
- For a zero-argument NT syscall, use a source-built caller with an exact import and call, and require a native route receipt. Keep the caller in an isolated image profile so production LiberNT binaries and the accepted disk remain unchanged.

## Read The Exact Interaction Receipt Before Naming A Failure
- A completed-step count names the last success, not the failed step. Read the next action and checkpoint receipts before reporting which visual gate failed.
- A missing framebuffer cursor can be a rendering state even when the visible target is valid. Keep strict measured clicks where the cursor is visible; for a text edit where it is absent, make the effect observable through the exact typed query and result before sending Enter. Never accept a blinking caret as cursor proof.

## Check VideoPort's Child List Lifetime
- `VideoPortEnumMonitorPdo` may return an allocated empty sentinel before BusRelations has created a parent child row. Validate the live FDO, then preserve that empty result; only a populated list requires per-child references and cross-domain projection. Check the pinned source before treating an absent parent row as synthetic success.

## Project The Caller Core, Not The Service Core
- A native syscall handled by the executive observes the executive TCB if it executes CPUID there. `NtGetCurrentProcessorNumber{Ex}` must use the exact guest caller's generation-checked TCB and SC placement; an executive-local APIC read cannot report a migrated caller's CPU.
- Keep a physical placement owner with the published runtime. Record an attempted SC migration before invocation, expose a core only when its effect is known, and retain uncertain effects without replay or retirement. A driver callback may observe its own executing core, but that does not identify an unrelated user caller.
- `NtGetCurrentProcessorNumber` returns a `ULONG`, so a placement refusal cannot be encoded as an NTSTATUS in its result register. Preflight a known caller core, then make the worker read its exact active loan and compare it with that preflight value. Retain errors and mismatches without a guest Reply; a cached value echoed by the worker is not an independent physical-read proof.

## Trace The Executed Thread API Path
- An application call to `CreateThread` does not identify which NT thread syscall the staged `ntdll.dll` uses. Reconcile the exact serial trace, ntdll export and service number, and native dispatch before designing a diagnostic or regression. In the pinned LiberNT installer, `CreateThread` reaches legacy `NtCreateThread` (SSN 55), not `NtCreateThreadEx`.
- Match the source call shape before writing a reproduction. The installer creates three workers with flags 0 and then runs shard 0 inline; it does not explicitly call `ResumeThread`. Observe each creation's terminal result and the original caller's retained Reply before attributing a missing inline shard to lost continuation.

## Keep Independent Root Events Independent Of A Held Provider Reply
- A queued hosted Call can be asynchronous even when it is selected to unblock a nested provider pump. Decode its actual syscall and trace its Reply owner before choosing a parent-child settlement barrier. `NtReadFile` can park with an independent Reply; holding a Win32k parent until that File Call settles can create a dependency cycle.
- A bounded root-event preemption needs an exact event checkpoint: the selected Call has either acknowledged and freed its Reply or durably parked it with its own owner. Restore the provider parent only after that checkpoint. Do not treat a numeric Reply, a timeout, or an uncertain park as proof.
- Audit work before the apparent receive boundary. Post-syscall redrives, finalizers, timers, and IRQ paths can enter providers before a receive macro runs. Separate event-local publication from global progress before admitting a root event under a held parent.
- Give delegated code work the exact checkout and HEAD. Agents share the filesystem and default to the main checkout; verify their target before editing, then check both checkouts before committing.
- The root-ingress owner that implemented these rules was never wired to a producer and was deleted in #676. The scenario (an independent root event while a provider parent is held) is now a requirement for the #382 executor stage-2 design: https://github.com/stakach/userspace-ntos/issues/382#issuecomment-7529735422

## Recover From Retired Hosted Runtimes
- A missing hosted-process runtime during asynchronous ingress or cleanup is a lifetime mismatch to reject or retain under its exact process and Reply owner. Do not add a panic-only diagnostic or synthetic fallback; make runtime lookup fallible at the boundary, record the missing identity, and return a real terminal status only when the effect is known.
- Before changing admission, reproduce the stale-runtime path with a focused regression and trace the caller so cleanup and pending delivery cannot reuse a retired layout. A debug assertion may document an impossible internal state, but it must not be the guest-facing recovery policy.

## Delegate Bounded Boot Monitoring
- A class worker can be an entered HOOK or CONNECT owner before its source becomes an exact parked CONNECT. Narrowing a blanket class wait rule to `parked_source_channel` alone can suspend that entered worker, fault the FSD service lane, and strand AddDevice. Distinguish the authenticated worker purpose and phase from ordinary CREATE, then test all three states before changing `service_wait_yields`.
- For a full LiberNT executive validation, run the repository-root `./run.sh --build-only`; `scripts/run.sh` builds the minimal root task and its microtest, so its green result does not validate `ntos-executive` changes.
- A zero count in the static provider/LPC pending slots does not mean a provider wait has finished. Inspect the component suspension frame: `Resuming` remains an unsettled owner and makes `fresh_dispatch_busy()` true. If an inline child effect is needed for the resume pump to return, a post-return capture cannot unblock it; checkpoint the exact parent page, Reply, and continuation before entering the nested work.
- One hour is an absolute safety ceiling, not a useful default run length. If a short probe shows unchanged substantive boot markers and no meaningful guest work, stop within minutes, capture the owner state, and investigate before another boot. Diagnostic serial output alone is not progress.
- Treat an hour-long boot that is still in device installation as a performance defect even when counters and progress text move. Require measured throughput and a specific diagnostic question before another long run; use short bounded probes to localize the cost, then a RED regression and source fix before repeating full acceptance.
- Assign a read-only agent to monitor each long graphical boot and report only new frontier or failure evidence with log lines and timing. Keep one owner for QEMU, builds, tests, and disk images.
- Diagnostic code running inside an isolated provider pump may read only pump-owned state. A root-owned heap-backed lookup, even for logging, can page fault the provider; carry bounded metadata across the ownership boundary or correlate receipts offline.
- A repeated installer INF scan is not by itself durable progress. Have the boot monitor correlate each helper with its exact device job, per-job success event, registry WAL publication, and the no-pending-install event. Do not stop merely because numeric section handles, addresses, or view sizes repeat: first verify backing file identity, view and section generations, and matching map/unmap results. A flat NtRead census does not imply a stalled helper when section maps or attribute probes continue; a capped trace's silence is not evidence of inactivity.
- If a diagnostic filters concurrent installer helpers, it must verify each live worker through its own process generation and service-parent chain. The bounded grace policy intentionally remembers only the latest INF-probing worker, so using that single owner as a trace filter can silently miss another helper's section activity.
- Verify a new diagnostic emits at the first known live event before waiting for a late boot frontier. If an existing trace already covers the operation, enrich that same observation without adding an unrelated ownership filter; record optional identities rather than suppressing the event when metadata is unavailable.
- For a slow boot, keep one read-only monitoring agent on event and process transitions while the build owner investigates the next contract. Require a reproducible stationary state or failing result before altering behavior, and keep the run within its one-hour bound. Record and correct a disproved hypothesis in the issue rather than repeating a boot with another speculative filter.
- Before a long boot comparison, record host memory pressure and competing VMs. During the run, compare guest milestones and QEMU swapped memory with the prior run; stop early when the projected one-hour cap cannot reach the specific comparison frontier. Do not attribute that shortened run to a guest regression.
- Stop a boot once a failure makes its acceptance result unusable. Preserve its trace and disk tail, then require a focused regression or new diagnostic question before repeating the run.
- Match guest object paths case-insensitively and inspect the actual operation receipt before reporting an absent event. The native trace normalizes `Global` names to lowercase; a case-sensitive monitor missed successful setup opens of the PnP completion event.
- Distinguish a guest reboot API request from a machine reset. Require a second firmware, loader, and kernel-init sequence before claiming a reboot; a setup process can request reboot and exit while the current kernel continues running.

## Check Census Bucket Semantics Before Naming an Owner
- The final `hot-badge` slot aggregates every badge above the census limit. Read the bucket definition before attributing its time or event count to a process; use exact process samples and syscall traces to identify a hotspot.

## Check The Pinned Storage Provider Before Encoding CDBs
- ReactOS references can lag the pinned LiberNT release. ReactOS storahci lacks READ CAPACITY16, READ16/WRITE16, and SYNCHRONIZE CACHE, while LiberNT commit `8e478a22a1e8f8a22bab17131f3184a7b4548c3d` implements all of them plus an ATA FLUSH CACHE path. Inspect the exact release source before restricting or submitting a command.
- A reusable SRB builder does not establish live provider support. Match its command set to the pinned driver source, then verify retained native completion and flush durability before mounting writable storage.

## Keep The Kernel-Facing DLL When Changing Userspace Media
- An installed distribution supplies the user-mode image and drivers, but this project's
  source-built `ntdll.dll` is the interface to its NT kernel personality. Stage our DLL
  in the generated image and leave the release archive and its `acpi.sys` untouched.
- Compare the built DLL's named exports and ordinals with the distribution DLL before
  booting. Gate on missing names; report ordinal differences separately when the pinned
  installed binaries import by name. Scan the whole installed PE tree for ntdll ordinal
  imports before accepting different ordinals; the pinned LiberNT tree has none. Generate
  import fixups against the DLL actually staged, and fail on gaps.

## Stage The Whole Public Export Chain
- Before committing a tested crate change, inspect `git diff --cached` for every module
  re-export between the new type and the crate root. Local tests can pass from uncommitted
  files while CI's clean checkout fails to compile. Validate the staged tree as the unit
  being pushed, then check exact-head CI.

## Resume Completed Agents Explicitly
- A message to a completed agent does not start another turn. Use `followup_task` for
  implementation approval after its final response, then confirm the agent resumed.

## Shell Metadata Is Not JSON Input
- JSON string quoting is not shell quoting. Backticks and dollar expressions in a GitHub body
  still execute inside a double-quoted shell argument; pass prose through a structured input or
  correctly escaped single-quoted argument instead.
- Verify the stored issue or PR text after updating it. A successful CLI exit alone does not
  prove that the body, commit IDs and code identifiers survived shell interpretation.

## Error Logs Are Not Submitted I/O Receipts
- Trace status initialization and every diagnostic producer before attributing a native read
  failure. ReactOS input threads can print unchanged initial failure statuses when device opens
  never succeeded; that is not proof a READ was submitted or that the thread spins.
- Require actual open/read ownership receipts and wait behavior before claiming polling cost
  or choosing a performance fix. Keep missing driver-stack support distinct from scheduling.

## Cleanup State Does Not Identify Failure Phase
- Follow every producer of a retained failure bundle. A completed constructor can become
  retained again when publication or activation fails; the shared cleanup state is not proof
  that construction failed.
- Record failure phase and actual result before ownership moves into reconciliation. Use absent
  boundary records to narrow the path, not to infer an unobserved native operation.

## Decode The Producer's Hive Format
- Follow the actual image producer before choosing a registry decoder. The installed REGF
  source and composed core SYSTEM transport are distinct encodings of related data.
- Test bootstrap policy reads with the real composed-image encoder and a non-default selected
  control set. Missing policy may use its NT initial value; invalid data must remain an error.

## AST Regression Bindings
- Use distinct names for collected calls and parsed expression nodes; a local named `calls`
  can hide the collector function, and reusing `owned` can hide an earlier call list.
- A compilation failure is not a behavioral RED. Consume the actual failed exit, fix setup,
  and reproduce the intended assertion before changing production behavior.

## Serialize Parser Tests Too
- A yielded Cargo session is still active. Do not launch even independent Python fixture/parser
  tests until its actual exit is consumed; single-owner validation includes every test suite.

## Observations Do Not Admit Execution
- Retained Section bytes and native handle rights admit process creation. An expired observational
  catalog association may refuse attribution, but must not reject an otherwise valid executable.
- Test File-close-before-process creation: observer registration can retire before its retained
  Section source, so validating both against the same lifetime silently couples policy to tracing.

## Runtime Ownership Is Not A Thread Role
- Resolve GUI TEB aliases from the published executable runtime and retained logical caller,
  including the exact process and thread generations. A worker badge's slot encoding is not
  authority for its role; dynamically registered CSRSS workers can share that slot geometry.
- Record main-thread aliases from the constructor's checked mapping, not a later process-name
  or role reconstruction. Revalidate the same owner and alias after operations that may pump.

## Bootstrap Authority Precedes Public Readiness
- DriverEntry can legitimately reference canonical objects before its completion publishes
  the provider's public ready state. Authenticate projections through the retained ingress
  source and registered VSpace owner, not a later readiness atomic. Keep exact route,
  dispatch, Reply, physical lane and generation checks intact.

## Shared Locks Across Suspended Provider Lanes
- A root-side yield loop cannot acquire a lock held by an execution-held provider lane.
  Inspect live syscall return addresses and execution holds, not only the last fault RIP.
- Root lease revalidation must defer on contention without dropping ownership. For packet
  effects, distinguish known zero-effect Busy from uncertainty; after a committed ACK,
  retain readback/retirement phases and never replay the original command to retry cleanup.
- Every hosted thread has CPU0 affinity below root's priority, so a plain root yield never runs
  a preempted component holder either: any root wait on a component-held word is a permanent
  hang. Root attempts once, hands the processor only to the exact registered holder TCB
  (`tcb_yield_to`, which the kernel refuses for held/suspended/blocked threads), and otherwise
  returns a no-effects refusal. Tag shared lock words with their holder so a refusal names it.
- Executive image `.data`/`.bss` statics are physically shared by every hosted VSpace; a
  "component-private" static lock is one word across all drivers.
- A DPC-reachable export (ExFreePool, IoCompleteRequest, ...) must never wait on a component
  lock that a PASSIVE lane holds across a root Call. Root drives the DPC to completion before it
  answers that Call, so the IRQ lane yield-spins forever (boot 44963863150: `s_ex_free_pool` ->
  `owns_allocation` -> `component_device_reply_lock`, held by IoGetDeviceProperty). For a stall
  with a busy CPU0, read RCX (user RIP) and RDX (syscall number, -11 = yield) at `syscall_entry`
  samples and disassemble that site in the evidence `rootserver.elf`.

## Build / verification
- **build.sh silently leaves a STALE rootserver.elf if `cargo build` fails** (documented in
  MEMORY too). A non-ASCII char (em-dash `—`) inside a `b"..."` byte-string literal is a HARD
  compile error — but build.sh's tail still prints "staged: rootserver.elf" from the PRIOR build,
  so the boot runs stale code. ALWAYS verify `rust-micro/.tmp/rootserver.elf` mtime > your edits
  after `./build.sh`, and `grep -E "error\[|error:"` the build output. Keep byte-string literals
  ASCII-only (use `-` not `—`); em-dashes are fine in `//` comments.
- SYNCHRONOUS foreground boots only. The harness may auto-background a foreground `run_specs.sh`;
  don't poll it — arm a single Bash `run_in_background` `until grep -q <terminal marker>` waiter
  and act on the ONE completion notification. Terminal markers: "microtest sentinel matched",
  "All specs passed", "ntos-exec summary", "terminating on signal" (timeout).

- **Run the native frame gate on every PR that touches the executive.** Crate tests and
  `cargo check` never measure stack frames; KVM's image build runs
  `scripts/check_native_root_stack_frame.py` and fails before boot (#759: 368 bytes over the
  top-16 budget from one field added to a batch that large root frames move by value). Build the
  release ELF (`cargo +nightly build ... --target triplet.json --release` in
  `components/ntos-executive`) and run the gate with `--elf
  components/ntos-executive/target/triplet/release/ntos-executive`. Fix a growth by moving the
  new state out of the moved value (box it once, keep it in place), never by raising the budget.

## seL4 invocation error-hiding
- `SYS_SEND` invocations (page_map / paging_struct_map / untyped_retype / copy_cap /
  tcb_write_registers / tcb_set_space) HIDE all errors. When a failure would be silent (a thread
  that won't run, a map that may have collided), use the `_r` / SYS_CALL variants
  (`page_map_r`, `untyped_retype_r`, `copy_cap_r`) which return the real error label (0 = success).

## Hosted-thread multiplex
- The per-thread multiplex idiom = a NAMED slot per server thread: a badge constant + dedicated
  target-VSpace VAs (stack/teb/tramp/ipcbuf, distinct per running thread) + executive-side
  env-scratch + stack-mirror (MUST be globally distinct) + a `spawn_*_thread` wrapper over
  `spawn_hosted_thread` + branches in the loop's badge sub-select (`is_*`, pi resolution,
  active stack base/mirror, `current_tid`) + `mirror_ctx_for` + `owner_top_badge` +
  `hosted_thread_tcb_cell`. Generalizing to a dynamic worker = one more named slot with a
  dynamic badge (next free after the last listener badge).
- **The BATCH-35 "3rd running hosted thread faults at cr2=0" was NOT a kernel bug — it was an
  executive VA COLLISION masked by an error-hiding SYS_SEND (BATCH 36 root-cause).** `SCM_WORKER_ENV_SCRATCH_VA`
  (the executive-side 3-page env/trampoline scratch) was set to 0x107C, which is ALSO **winlogon's
  process-spawn `scr_base`** (`spawn_sec_image` for winlogon). Winlogon's spawn maps its TEB/TEB2/tramp
  frames at 0x107C_0000/1000/2000 and NEVER unmaps them. When `spawn_hosted_thread` later did
  `page_map(tramp, scr+0x2000, …)` for the SCM worker at the SAME VA, the kernel returned
  `seL4_DeleteFirst` (8, leaf PTE busy) — but that map used the **fire-and-forget `page_map` (SYS_SEND)**,
  so the error was INVISIBLE. The trampoline bytes were written into winlogon's stale env frame; the
  worker's REAL trampoline frame stayed ZERO and was mapped into services' VSpace, so the worker executed
  `00 00` (`add [rax],al`, rax=0) at entry → the reproducible `cr2=0` READ (err=4) fault at the tramp VA.
  RIP was correctly AT the trampoline; the frame was just zero. **Diagnosis technique that cracked it:**
  convert the spawn-path maps to `page_map_r` + read the target frame back through a FRESH independent
  alias and compare to what was written — `exec_map=8`, `via_fresh_alias=0xDEAD…` ≠ `wrote=…48b9…`
  named the collision in ONE boot. **Lesson reinforced:** when a hosted thread runs zeros/garbage, audit
  EVERY executive-side scratch/mirror VA for a collision with an already-mapped (never-unmapped) region
  BEFORE blaming the kernel — and use the `_r`/SYS_CALL map variants on the spawn path so a DeleteFirst
  can't hide. lsass's 3 listeners worked only because their scratch VAs (0x1079/107A/107E) happened to be
  genuinely free; the "3rd thread" framing was a red herring. Fix = one-line VA change (0x107C → 0x1075,
  a real free gap), pure executive, no rust-micro change.

## BATCH 39 — diagnose a NULL-deref CHAIN at the actual null, not the "obvious" pointer
Symptom: winlogon crash-parks at user32 `GetThreadDesktopWnd` (RVA 0x50009, `mov rax,[rax+0x10]`,
cr2=0x10). The instruction reads `[pDeskInfo+0x10]`, so it LOOKS like `pDeskInfo` (TEB+0x820) is NULL.
I seeded pDeskInfo — the fault PERSISTED. A **fault-time read-back diagnostic** (read the pointer via
the executive's persistent TEB alias, print it, then RESUME) proved pDeskInfo was ALREADY my seeded
value, so it was NOT the null. The real null was ONE call earlier: `GetThreadDesktopInfo()` returns
NULL when its guard `GetW32ThreadInfo()` (`[TEB+0x78]`=Win32ThreadInfo) is NULL — SHORT-CIRCUITING
before it ever reads pDeskInfo. So `rax==0` at the fault. LESSON: for a `mov rax,[rax+off]` NULL-deref,
`rax` is the RETURN VALUE of the preceding call — trace THAT function's control flow (it may return NULL
from an early guard on a DIFFERENT field), don't assume the field named in the faulting instruction is
the null one. A one-line fault-time readback of the suspected pointer disproves the wrong hypothesis in
a single boot. Fix = seed BOTH TEB.Win32ThreadInfo(+0x78) AND CLIENTINFO.pDeskInfo(+0x820).

## BATCH 39 — win32k's IntSetThreadDesktop ELSE branch actively CLEARS client CLIENTINFO
A spawn-time TEB seed of Win32ThreadInfo/pDeskInfo is not enough: win32k's real `IntSetThreadDesktop`
(desktop.c:3456), run KeStackAttachProcess'd to the client during `NtUserProcessConnect`, takes its
ELSE branch (client `pti->rpdesk==NULL` in our host) and sets `pci->pDeskInfo=NULL` — clobbering the
seed. Reliable fix = LAZILY REPAIR at the exact fault (scoped to `rip==<site> && cr2==<off>`) via the
executive's persistent alias of the client's TEB frame (env-scratch base `0x…107C_0000`, never unmapped
after spawn) + `reply_recv_badge` to re-run the faulting instruction. Idempotent, source-faithful.

## BATCH 39 — a SUCCEEDING RPC changes thread lifecycle → lifecycle-observing specs must be re-anchored
Specs that COUNT live self-exits of server threads (SCM worker/listener) were implicitly asserting the
BROKEN-RPC teardown. Once the RPC succeeds those threads PERSIST as servers → the count drops → the
specs go red. Re-anchor them to a DIRECT throwaway create→terminate self-test (same real mechanism:
`resolve_terminate_thread_handle`/`terminate_thread`/`exit_thread`/`can_reclaim_thread`), decoupled from
the RPC lifecycle. Keep the spec NAMES (gate count stable) but assert the mechanism, not the trajectory.

## BATCH 39 — route-ON needs a "driving-process crash → quiesce" so the boot reaches the gate
When the top interactive process (winlogon) crash-parks at its GUI/login frontier, the remaining live
top-level processes are just idle RPC servers (SCM/LSA) with no client left — the loop blocks in `recv`
forever → timeout. Add: `pi==2 crash && LSA signalled -> mark crash_parked + stop + break` so the gate
runs cleanly. This is the "break-on-winlogon-crash quiesce."

## BATCH 58 — "it got slower" is a HYPOTHESIS; timestamp the log on the HOST before believing it
A boot that blows the TCG budget (`RUNEXIT=124`) is NOT evidence of more/slower work. Batch 57
attributed it to "post-logon UI work grew ~2.5x" from a LINE COUNT (788 -> 1744) and shipped a
working feature disabled for "time". It was a **deadlock**: host-side timestamps
(`timeout 555 ./scripts/run_specs.sh 2>&1 | perl -ne 'BEGIN{$|=1;$t0=time()} s/\x00//g;
printf("[%04d] %s", time()-$t0, $_)'`) showed **zero output for the last 245 s** and a final
`SSN 0x1006 (dispatch)` with no reply. Rules:
- **Timestamp on the HOST, not the guest.** A guest clock is a suspect in exactly the scenario you
  are investigating (this batch spent one boot on a false "the HPET froze" lead; the host timestamps
  killed it in one).
- **Line counts and per-op averages computed from a truncated log are worthless.** Compute the RATE
  from real timestamps, and check whether the tail is slow or ABSENT.
- **A periodic census beats a final one.** `print_progress_census` only ran at quiesce, i.e. only on
  the boots that did not need diagnosing. It now dumps every 30 s — and the clock is a STATIC ticked
  from the win32k dispatch arm too, because that arm runs a NESTED pump and can spend minutes
  without the service-loop top ever being reached (which is why the first periodic census still
  stopped at dump #6 and looked like a frozen clock).
- **Cover BOTH service tables in any per-SSN histogram.** `SSN_HIST_N = 512` collapsed every win32k
  SSN (`0x1000+`) into one bucket, so "the win32k work grew" was unmeasurable by construction.
- **Count vs COST are different questions with different fixes.** Attribute wall-clock between two
  consecutive dispatch entries to the SSN in between (`W32_SSN_TIME_100NS`), the same technique the
  per-badge census uses at the loop top.

## BATCH 58 — a blocking win32k call in a single-threaded host is a SYSTEM-WIDE deadlock
`NtUserGetMessage` (`0x1006`) on an empty queue does not block one thread — the executive drives
win32k synchronously, so it blocks everything, INCLUDING the loop-top stall watchdog, so the boot
cannot even quiesce to the gate. Never dispatch a blocking win32k service speculatively: ask the
NON-blocking half first (`NtUserPeekMessage` with `PM_NOREMOVE`) and park on empty. Per-window
special cases do not generalise — the next dialog nobody anticipated (here: userenv's error
MessageBox) walks straight into the wall.
Corollary: **whose park ends the boot matters.** Quiescing on a WORKER thread's park cut a
still-advancing `CopyDirectory` off mid-tree; only the process's MAIN thread running dry is a
terminal condition.

## BATCH 58 — the executive's stack floats right after its image; do not put big values on it
`NtAllocateVirtualMemory`/`NtFreeVirtualMemory` copied a whole `VmRegionMap` onto the stack TWICE per
call. Raising `VM_REGION_CAPACITY` 64 -> 256 (a control experiment, ~10 KB per copy) killed the boot
instantly with a `#PF err=6` in the executive one page past `.bss`. Snapshot/rollback state belongs
in a STATIC scratch (the executive is single-threaded). A `#PF` whose cr2 is just past `.bss_end` is
a stack overflow into the guard page, not a bad pointer.

## BATCH 58 — a truncating staging buffer is silent until a bigger structure arrives
`NtSetInformationFile` staged the caller's payload into `[0u8; 32]` and passed `&payload[..32]`;
`FILE_BASIC_INFORMATION` is 40, so the volume correctly rejected it and `CopyFileW` failed with a
DOS error (24) that named nothing. Size staging buffers by the LARGEST class the handler serves, and
trace `class` + `length` next to the status.

## BATCH 59 — "resource exhausted" is a HYPOTHESIS; make the failing STEP name itself
`STATUS_INSUFFICIENT_RESOURCES` out of a multi-step helper says nothing about WHICH step failed.
`vm_map_private_page` has five failure points (page-table retype, frame acquire, `page_map`, alias
map, registry insert) and collapsed all five into one status. A per-step counter plus the seL4 error
LABEL named the real one in a single boot: `page_map_r` → **label 8 `seL4_DeleteFirst`**, i.e. a leaf
PTE that was already occupied — a VA collision, with 89 MiB of the boot Untyped still free. Rules:
- **Count the sub-steps, print the label.** A helper that maps a status onto several distinct causes
  must carry a per-cause counter, or every diagnosis of it is a guess.
- **Measure the pool before raising it.** The census said Untyped 64 %, registry 59 %, VAD 31 %,
  free list 16/4096 — no pool was near its cap, which is what falsified the whole framing.
- **A bounded map/unmap WATCH over the one suspect VA** (`[vm-watch]`, `VM_WATCH_LO/HI`) gives the
  life of that address — who mapped it, who released it, with which frame cap — in one boot.

## BATCH 59 — seL4 `Page::Unmap` needs the VSpace to have an ASID, or it silently does NOTHING
`decode_frame_unmap` finds the vspace via `pml4_paddr_for_asid(frame.asid)`; a PML4 retyped out of an
Untyped has `asid == 0`, and that lookup returns "no vspace" — so the unmap clears no PTE **and
returns `seL4_NoError`**. The root task must call `X86ASIDPoolAssign` on every VSpace it creates.
Until it does, every unmap in a hosted VSpace is a no-op whose only symptom is a `DeleteFirst` on the
next map at that VA, arbitrarily far away in time. **Assign the ASID at PML4 creation, before
anything is mapped**, and prove unmap with a commit → decommit → **RE-COMMIT** self-test — the only
assertion that goes red when the unmap is a no-op.

## BATCH 59 — a suppressed log line is a diagnostic hole; key the LOG on the thread, the STATE on the process
`park_and_log!` printed `[parked] pi=… fault=…` only if the PROCESS's crash bit was clear. A worker
thread's earlier milestone park already set that bit, so a genuinely new fault on the MAIN thread
printed **nothing** and the boot quiesced with no fault line at all. Per-process STATE with a
per-thread LOG key is the right split.

## BATCH 59 — a crash park latches the process as a DEAD win32k callback client
`park_and_log!` calls `unwind_dead_client_user_callbacks(pi)`, which sets the whole `pi` dead. Every
later callback for that process then fails closed with `STATUS_THREAD_IS_TERMINATING`, which disarms
the post-quiesce injections `exec_user_callback_dead_client_unwind` and
`exec_win32k_transport_call_nested` — they go red with `proof=0x00`, and the reason is invisible
unless you look for `[user-callback] callback not redirected … status=0xc000004b`. **Any new fault
arm on a process that has passed a real milestone must take the MILESTONE park** (guarded by
`!client_has_active_callback_frames(pi)`), never `park_and_log!`.

## BATCH 59 — fixing a wall MOVES the boot; budget for the next wall before turning it on
The ASID fix let `CopyDirectory` complete, which took winlogon into kernel32 code that ASSERTs on a
TEB field win32k clobbers, whose `int 3` crash-parked winlogon and cost two protected specs;
repairing THAT field took winlogon into an MS-RPC wait that deadlocks the single-threaded loop
(`RUNEXIT=124`). Land the fix plus a **milestone park** at the new frontier, and ship the next
repair only with the machinery its own frontier needs. Do not ship a repair that is measured to hang.

## BATCH 60 — "it looks like X's data" is NOT attribution; make the accused's access COUNTABLE
Two batches attributed a clobbered client TEB page to win32k because the bytes contained
`0x00c8d0d4` (`COLOR_BTNFACE`) and win32k is the component that owns system colours. It was wrong.
The refutation took three cheap, independent measurements, and every one of them is a counter, not a
narrative:
- **Map the accused's view READ-ONLY and count its store faults.** Zero faults = the accused never
  wrote it. The same mapping doubles as the fix if the accusation had been right (copy-on-write into
  a private shadow), so the experiment costs nothing to keep.
- **Count whether the accused was ever even handed the page** (`ro-maps`). It was not — the page is
  *registered* as reachable but no fault ever asked for it. "Registered" is not "accessed"; without
  this counter, "zero store faults" is unfalsifiable.
- **Scan for a FRAME ALIAS.** A second registration of the same frame cap under another key would
  make a write anywhere else land in this page. There was none.
- **Sample the invariant at EVERY boundary and report only the TRANSITION**, with a tag naming the
  call site: before/after every dispatch (at the one funnel nested dispatches also use), after every
  serviced syscall, and at the service-loop top. The transition only ever appeared across the window
  in which the CLIENT runs — which is the whole answer.
Then, to name the writer, protect the page **in the suspect's own address space** and log the RIP of
every store. The flood from one legitimate high-frequency writer (`RtlNtStatusToDosError`'s
`TEB.LastStatusValue` store) is handled by EMULATING that one instruction — write the value through
the executive's alias and step the client past it — so the protection stays continuously armed
instead of being torn down and re-armed thousands of times. Arm such a watch from the SUSPECT'S
SPAWN: arming it at the milestone nearest the symptom was measured to be one second too late.

## BATCH 60 — an "unserviceable" RPC is usually a REFUSED resource, so read the client's own error
The `\pipe\lsarpc` deadlock looked like a park/wake correlation gap (both sides parked, nothing to
signal). It was not: rpcrt4 printed its own diagnosis into the log — `rpc_server.c:631 failed to
create thread, error=5aa` — i.e. `RPCRT4_new_client`'s `CreateThread` was refused
STATUS_INSUFFICIENT_RESOURCES, so the connection was released and nobody ever read the bind PDU.
A per-connection server needs one worker PER CONNECTION; a single NAMED slot serves exactly one, and
a server thread never frees it. Before inventing a new named slot, check whether the generic
`(pi, slot)` hosted-thread layout already has a free one — it is fully general (badge, target VAs,
mirror, env scratch, multiplex sub-select), so an extra connection worker can be one `else if` arm.

## BATCH 60 — the only place a single-threaded loop can be watched is the place it BLOCKS
A wall-clock stall watchdog at the service-loop top cannot see a deadlock, because a deadlock is
precisely "the loop top is never reached again". Put the check inside the ONE blocking primitive
(`recv_full_r12`) and give it a deadline that joins the existing delay-timer `min()`, using the
bound notification that can already cancel any `Recv`. Two rules keep it from becoming the next
interrupt storm: every comparator write must be strictly AHEAD of the main counter, and the
trigger-type bit is never an arm control. Count a watchdog delivery as WORK, or it inflates the
"woke nothing" metric that exists to detect a storm. A nested pump that merely LATCHES the tick must
also re-arm + Ack it, or a deadlock inside a dispatch gets exactly one tick and can never trip.

## BATCH 61 — DISASSEMBLE THE FAULTING INSTRUCTION BEFORE THEORISING ABOUT THE FUNCTION
A fault reported as "`RtlEnterCriticalSection+0x14` — our code" produced a whole candidate list
(`DebugInfo == -1`, NULL `LockSemaphore`, a wrong field offset, an uninitialised CS). Objdump on the
staged DLL answered it in one command: `+0x14` is `lock incl 0x8(%rcx)`, the FIRST dereference of the
structure. Everything on the list is downstream of an instruction that never ran, so the function was
never a suspect — only its ARGUMENT was. Rules:
- **`objdump -d --start-address=<base+rva>` the artefact you actually shipped.** The symbol name plus
  an offset is not a diagnosis; the instruction is.
- **Read the exception VECTOR, not just "it crashed".** seL4 label 3 carried `exc# = 13` (`#GP`) with
  `code = 0`. In long mode a memory operand only `#GP(0)`s when the effective address is
  NON-CANONICAL — a `#PF` would mean unmapped/read-only. That single bit says "the pointer is
  garbage", not "the memory is bad", and it eliminated half the hypotheses for free.
- **A label-3/label-6 fault message carries IP/SP only; recover the GPRs.** `tcb_read_regs20` plus
  `[rsp + <frame size from the prologue>]` gives the argument AND the caller's return address, which
  named the module and the exact call site (`rpcrt4+0x4d97e`) in the same boot.

## BATCH 61 — WHEN A FIELD IS WRITTEN CORRECTLY AND LATER WRONG, WATCH THE FIELD, NOT THE SUSPECTS
The `TEB.ReservedForNtRpc` slot went `0 -> <real heap pointer, stored by rpcrt4 itself> -> garbage`.
An 8-byte watch on that ONE address — sampled at every service-loop event and on both sides of every
win32k dispatch, reporting only TRANSITIONS with the neighbouring 0x30 bytes — turned "who corrupts
the TEB" into "the neighbourhood 0x1680..0x16A8 fills with structured data while the CLIENT runs".
That is what made the answer findable: it was gdi32's deferred-GDI batch writing at
`TEB + 0x300 + Offset`, with `Offset` unbounded. Three batches had blamed win32k for the same class.
**Corollary: an unbounded producer with a bound the CONSUMER is supposed to reset is a clobber
engine.** When a client-side buffer has a "the kernel empties this" contract (`GdiTebBatch`,
`GdiBatchCount`), the host MUST implement the emptying step, or the buffer walks whatever follows it.

## BATCH 61 — A BUG CAN BE LOAD-BEARING; CHECK WHAT THE BROKEN STATE WAS ACCIDENTALLY BUYING
Bounding `GdiTebBatch.Offset` correctly LOST drawing: `ExtTextOutW`/`PolyPatBlt` fall through to the
real win32k system call **only when the batch record would not fit**, so the runaway `Offset` was the
only reason those calls reached win32k at all. Fixing it silently converted a memory-corruption bug
into a lost-rendering bug (`exec_msgina_credentials_entered` went red, `gdi-readbacks` 1 -> 0). Rules:
- **After a root-cause fix, diff the SPEC LIST, not just the symptom.** The spec that goes red is
  telling you what the bug was propping up.
- **Re-anchor an observation to the data, not to the transport.** The credential read-back moved from
  a dispatched `NtGdiExtTextOutW` to a `GdiBCTextOut` batch record — the same live `EDITSTATE.text`.
  Asserting the CONTENT (with the walk in a host-tested crate) survives the transport change; asserting
  the SSN did not.
- **A "clean" total fix can be worse than a scoped one — measure it.** Disabling gdi32 batching
  outright (a non-HDC sentinel in `GdiTebBatch.HDC`) looked more correct and was measured at
  **226/99 with 27 FAILs**. One control boot beat a plausible argument.

## BATCH 61 — "CLAIMED A SLOT" IS NOT "GOT A THREAD"
Batch 60 shipped `exec_lsarpc_deadlock_guarded` asserting the extra RPC connection worker was
*claimed*; the claim succeeded and `NtCreateThread` still answered STATUS_INSUFFICIENT_RESOURCES,
because the pre-created ETHREAD pool behind the slot was empty (`used-mask = 0x1f`, all 5). It stayed
invisible for a batch because the process then crashed for an unrelated reason before it could
deadlock. Assert the RESOURCE the caller receives, and make every "insufficient resources" refusal
print WHICH pool and how full — a status code that several distinct causes collapse onto is a
diagnosis-free failure.

## Explicit Completion Scope
- When asked to continue until a GitHub issue is complete, verified prerequisite commits are
  checkpoints, not stopping points. Continue through live integration, removal of superseded
  paths and acceptance evidence; do not substitute passing adapter tests for native completion.

## Serialized Validation
- Polling a build/test session is not proof it exited. Check `exit_code` before launching the
  next validation command; a returned `session_id` means the exclusive validation slot is busy.

## Reply Recycling Boundaries
- A native Reply ACK does not retire the wait/APC owner that sent it. Keep the capability
  excluded until that owner records semantic retirement; perform fallible recycling at a later
  receive checkpoint, outside memory-only retirement transactions.
- Nested worker startup needs the same parent execution hold as nested dispatch. Do not restore
  the parent after failed startup until the child has acknowledged stop and completed its drain.

## Verify microkernel semantics before tightening them
- An occupied same-size x86 page leaf is not necessarily an illegal map. Upstream seL4 permits a
  different frame cap to replace a 4 KiB PTE, and rust-micro tests that behavior. When two services
  disagree about a shared frame after a map, audit the executive's VA allocation and frame ownership
  first; do not change the microkernel's map contract based on the collision symptom alone.

## Revalidate after the last edit
- A successful build only proves the exact source tree it compiled. Even a readability-only patch
  can match a neighboring function and move a binding to the wrong scope. Inspect the final diff
  and rerun the native compile after every post-build source edit, before pushing or merging.

## Shared Images Are Not Shared Heaps
- A shared executable's mutable static must not contain a `Vec`, `Box`, or other private-heap
  pointer used from multiple VSpaces. Keep its ownership anchor in component-local mapped
  metadata; workers in that VSpace may share it, but the executive must use authenticated wires.
- Diagnostic tables obey the same rule as kernel state. RPC tracing once corrupted the
  executive allocator and token SID metadata by sharing a private-heap vector header.

## Accepted Work Needs Nested Progress
- Bound pre-reply continuation drains to their starting admission sequence. A polling worker's
  newly rearmed wait belongs to the next pass; draining to global emptiness can starve a completed
  caller forever. A validation watchdog must not abandon an already admitted Call before dispatch.
- Fixing an admission rejection can expose a masked deadlock. Every retained service accepted
  during a synchronous component pump needs a ready/step path that does not depend on returning
  to the outer service loop. Exclude pending, uncertain, and delivery-only states from busy retry.
- Publish completion data, retire source backing, and then expose the completion signal. A Reply
  acknowledgement is neither source retirement nor permission to wake a caller into reused IRP
  storage. Stopped cleanup also requires the exact broker safe point, not just a stopped TCB.
- Readiness predicates must not call helpers that pump, claim, cancel, or acknowledge work. Inspect
  exact immutable readiness first; perform effects only after parking the parent execution lane.
- Reply acknowledgement does not prove the resumed origin has recorded its pending token. Use an
  authenticated pending-armed receipt before sibling completion delivery, rather than guessing
  from a private phase or repeatedly invoking a no-effect terminal callback.

## Cleanup Proof Must Execute Cleanup
- Queuing a last-handle release does not prove that CLEANUP ran. A retained-file regression must
  drive and observe the lifecycle transition before reading through the independent reference.
- Sharing admission and FILE_OBJECT body ownership have different lifetimes. Release sharing at
  CLEANUP, but retain metadata and position until CLOSE; reuse the existing independent-reference
  contract rather than duplicating file state in a second table.

## Reservations Are Address-Space Ownership
- Expanding a demand-backed heap reserves virtual addresses and page-table coverage even before
  physical pages commit. Check neighboring arenas against the full reservation, not initial pages.
- Successful callbacks and drawing calls do not prove scanout. Verify assigned device backing and
  framebuffer pixels; never let generic anonymous fault fill manufacture a device aperture.
- Stack routing is not pointer authority. Attaching an upper driver must not revoke a producer's
  independently anchored, generation-checked projection of the same canonical device.

## Test Layout Without Instantiating It
- Check maximum-schema type sizes in a function that does not instantiate the type. A large local
  array can overflow the test thread's stack in its prologue, before the intended size assertion.
  Exercise growth and lifetime behavior with smaller fixtures that still cross the old limit.
- A syntax visitor does not expand macro token bodies. Boundary tests that inspect `matches!`
  must parse and visit its expression and pattern, rather than report absent paths or change
  production code to accommodate an incomplete visitor.

## Separate Pointer Fields From Referenced Bytes
- Validate an ABI pointer field at its full stored width, but validate its target against the
  actual referenced byte span. An appended zero-length or short blob does not contain a pointer
  word. Derive that span once from the source ABI and reuse it at capture and transfer boundaries.
- Decode native syscall histograms against the current service constants before naming a hot
  operation. A saved return instruction and elapsed loop interval do not establish a CPU spin.

## Materialize Security Before Publishing Keys
- A data-only configuration overlay is not yet an admitted NT registry tree. Assign real
  container security to newly created keys under their actual secured parents before publication;
  never repair missing authority with an access-time default ACL or a fabricated readiness event.
- Validate the imported bytes before choosing a security fix. A stack scan can label pointers into
  `.rdata` as callers; confirm executable sections and the actual call instruction first.
- Audit setup composition and later live creation separately. Normalize path creation into exact
  descriptor-bearing child operations during preparation, and retain those same operations for
  journal replay, live commit, and projections; an in-memory fix alone is not durable security.

## Registry Identity Precedes Alias Policy
- Preserve native key-kind metadata through import, snapshots, and overlays before resolving
  aliases. A key named `Current`, or containing `SymbolicLinkValue`, is not necessarily a link.
  Verify enumeration followed by an exact retained relative open, not just a path-string rewrite.
- Follow only admitted link authority. Invalid, cyclic, or unsupported targets must not expose a
  link's literal body or fall back to a mutable selector.

## IRQ Services Use Their Own Arena
- Decode a WALL label and message words against the current transport and staged ELF before
  calling it a timeout or CPU fault. A legitimate kernel service can expose a routing gap.
- Route IRQ/DPC kernel services through retained arena transactions, not the parked component's
  ordinary request bank. Share effect policy after exact lane/domain/grant authentication;
  never impersonate a primary thread to reuse its admission path.

## Retained Ingress Must Not Depend on Slot Order
- Reusable queue slots are storage, not arrival order. Select eligible retained Calls by their
  immutable admission ordinal so recurring requests cannot overtake an older fault indefinitely.
  Selection does not replace exact live-thread, generation, or physical Reply authentication.
- Confirm reciprocal Reply ownership and the actual thread-state field before diagnosing a lost
  fault. A retained fault awaiting dispatch needs fair scheduling, not cancellation or replay.

## Native Context and Diagnostics Need Exact Backing
- Resolve a fault PC against the actual loaded module map before attributing an ABI failure.
  Publish each successfully unwound non-target CONTEXT; restoring the initial inner frame loses
  the target's nonvolatile registers. Do not publish the target frame's already-unwound caller.
- A reserved virtual range or arithmetic mirror is not resident memory. Diagnostic stack scans
  must read exact process-generation backing and stop at an unavailable word, not fault the
  executive or substitute zero-filled or backing-image bytes.
- Different address spaces can place unrelated images at the same numeric address. Match the
  faulting process's loaded image and staged binary before using any symbol table.

## Mapping Replacement Retires the Old Effect First
- A mapped frame capability owns an ASID/address/physical leaf. Deleting an old alias after
  mapping the same frame at that address can remove the new leaf. Acknowledge exact old mapping
  retirement before replacement, or remap the original retained capability.
- Cache membership and a mapping catalog are not physical page residency. A failed PageMap
  cannot become success merely because those records exist.
- Equivalent projections in one VSpace must share one retained physical leaf with distinct
  exact owners. Rollback releases only its owner; the last owner deletes the mapped cap after
  acknowledgement. Repair through a surviving context must use that retained cap, not a retired
  source alias. Resource-window faults must never fall through to anonymous RAM backing.
- A numeric resource VA band is scoped to its authenticated physical domain. Another VSpace
  can legitimately use the same address for client backing; classify retained source authority
  before applying reservation policy, rather than exempting a named driver or guessing by VA.

## Loader Entry Uses Process-Owned Identity
- Reserved startup arguments cannot select the executable or permit skipped initialization.
  Read the primary image from the current PEB; distinguish fresh process initialization from
  thread attachment before requiring arguments that only process initialization consumes.

## Await Artifact Writers Before Consumers
- A yielded shell call has not completed its filesystem effects. Wait for the actual exit of
  copies as well as builds, image updates and VMs before any consumer or writer touches the
  same artifact. Update a private image from an immutable backup and verify its bytes before
  publishing it; never use file existence as copy-completion evidence.

## Audit Both Ends of Lifecycle Transitions
- When resource revocation starts retaining identity, audit the next grant installer as well as
  STOP and final retirement. An existing empty canonical row is authoritative absence of grants,
  not a collision or permission to import a mutable shared projection.
- Exercise revoke, reassign and terminal removal together. A function-scoped ownership check
  does not prove that adjacent lifecycle consumers still agree on the state transition.

## Journal Contracts Must Match Live Producers
- Replay tests must use paths produced by the live hive, including its single root separator,
  rather than only hand-written unrooted examples. Preserve complete child metadata and reject
  malformed empty components without rejecting the producer's canonical representation.
- A complete invalid journal record is not a torn tail. Propagate strict replay failure before
  publishing restored/clean state; a partially restored sentinel can suppress real initialization.

## Object Type Is Independent of GUI Conversion
- A successful Ps lookup can return a referenced process or thread that has never acquired a GUI
  context. Classify its exact canonical identity through the authenticated manager, not a GUI
  context table, address range, or guessed object header.
- Distinguish an authenticated negative classification from failed transport or authority. A
  rejected query must stop, not route the pointer to another object's retirement service.

## Execution Identity Is Independent of GUI State
- The last exiting thread can run a process's Win32 callout without having THREADINFO. Preserve
  its exact retained canonical ETHREAD and real execution TEB; optional GUI state must never
  become a NULL current thread, fabricated GUI row, or substituted actor.
- Validate execution identity before publishing context, and retain the body until the callout
  returns. Nonexecuting finalization is a separate boundary, not a process-only execution mode.

## Observe Durable Progress Across Every Provider
- A runnable thread copying a registry tree is not stalled merely because it maps no new image
  pages. Observe acknowledged durable publications through one sealed observer for both brokered
  and mounted-hive paths; do not infer progress from reads, timer churn, or filesystem snapshots.
- Resolve the actual saved PC and retained IPC state before changing watchdog policy. Keep the
  strict desktop gate and hard boot limit; a successful test-harness exit is not desktop proof.

## Referenced Bodies Do Not Reenter Handle Admission
- Capture access and retain the exact File body before reentrant user-memory probes. Continue
  through that retained route even if the originating handle closes or is reused.
- A later operation-start transition must consume referenced-body authority, not repeat a
  live-handle requirement. Keep fresh admission strict and exclude cleanup-only or counted
  serializer references from the retained-body proof.

## Match Evidence to Executed Observations
- A fixture's completed-group count does not identify every check it reached. Verify each
  claimed native case against its actual log record; do not promote host coverage or a later
  source assertion into guest execution evidence.

## Preserve Capture Timing Across Blocking
- A user pointer retained in a retry frame is not the value captured before a wait.
  Keep captured scalars and exact referenced objects with the parked request; a
  reused handle must not redirect an already-admitted operation.
- Preserve NT's distinct early probes and late buffered copies. A late copy
  exception releases acquisition ownership without publishing an I/O completion;
  moving every copy early can conceal a bug while changing observable semantics.

## Address Windows Are Not Mapped Backing
- A grown stack can overlap a historical heap address window. Numeric containment
  does not prove an executive alias exists; copy through the exact registered
  frame and its acknowledged alias, or its retained source capability.
- Demand-fill history is an observation, not replacement backing after retirement.
  A failed exact backing lookup must not fall through to a computed mirror.

## Verify The Regression Failure Point
- Inspect the full failure, not just the test count or exit code. A fixture
  rejected at admission does not reproduce the later behavior it claims to test.
- Give retained-owner fixtures valid reservation identities before testing
  output ordering, and keep setup failures separate from behavioral evidence.
- Direct kernel invocation fixtures must name the actual source CPtr in the
  invocation arguments. A matching typed capability snapshot alone is not source
  authority; never relax admission to compensate for an incorrect fixture.

## Consume Validation Exit Before Starting Another
- A session ID means validation is still active, including quiet executable startup
  or a pending artifact lock. Consume its final exit before launching any other
  build, test suite, image generation, or guest run against shared artifacts.
- An exact test filter must name the complete test. A zero-test success is not
  regression evidence; check the executed count and the actual failure assertion.

## Preserve Media Startup Policy
- Trace the imported registry values through their actual composition and query
  paths before diagnosing a missing shell. Kernel-written installed-state flags
  can suppress the media's genuine setup process and make downstream credentials
  or shell configuration look like the cause.
- Return the shared mounted registry state to every caller. Do not fabricate
  setup phases by executable identity or perform user-mode setup transitions in
  kernel bootstrap; implement the NT APIs the real setup process invokes.

## Finish The Requested Acceptance Scope
- When the user requests completion of a named issue, verified refactors are
  intermediate increments, not a stopping point. Continue through its remaining
  implementation and acceptance, including fresh native or desktop evidence.
- Close the issue only after its actual checklist is proven. Keep source tests,
  crate tests, native builds and desktop proof distinct throughout the work.

## Bound Every Storage Layer
- Available aggregate memory does not guarantee a contiguous allocation. Compare
  the refused request with the largest reusable span, and reproduce the exact
  allocation boundary before diagnosing a leak.
- Bounded leaves need bounded directories and indexes too. Reducing a chunk size
  can move the same failure into its pointer directory; test growth beyond the
  observed live population while preserving stable identities and generations.
- A dormant helper is not a live allocation path. Trace actual callers and
  same-run receipts before changing mapping policy or claiming causation.

## Distinguish Refusal From Uncertainty
- A raw error status cannot certify that an IPC effect did not occur. Require a
  checked outcome bound to the exact target and actors before settling refusal.
- Definitive no-enqueue refusal is a terminal state, not successful delivery and
  not permanent uncertainty. Retain the reference until its separate release ACK;
  missing or malformed outcomes remain owned and must not be replayed.

## Scratch Addresses Are Not Test Ownership
- Moving a destructive native selftest to a real user's mapping geometry also
  requires exact vacant-VAD acquisition and owned cleanup. Process identity
  alone does not authorize unmapping an arbitrary test address.
- Exercise an actual extracted native boundary for the focused regression when
  no safe native test reservation exists; do not call host execution native proof.

## Preserve Reservation Overflow Admission
- Replacing a contiguous vector with segmented storage must retain its immediate
  rejection of impossible logical byte extents. Checked element-count addition
  alone does not prevent an enormous allocation loop.
- Test refusal before directory construction, generators, identity publication or
  journal effects. Aggregate host memory pressure is not a substitute for this check.

## Correlate Native Frontiers Exactly
- Absence of an error before a timeout is not passage of its former failure point.
  Correlate the exact operation, owner and mapping receipt across runs; line counts,
  helper counts and unrelated snapshot generations are not substitutes.

## Prove Interrupt Delivery Per CPU
- A finite busy window on one CPU does not prove another CPU received interrupts.
  Verify the actual timer or IPI routing before using that window as native coverage.
- Require an observation from the live target branch, not merely a successful helper
  roundtrip. Generate test wakeups through ordinary owned kernel operations rather
  than synthetic counter increments or test-only interrupt injection.

## Separate Refusal From Abort
- No terminal allocation abort does not imply that all fallible allocations succeeded.
  Inspect refusal receipts and diagnostic suppression before declaring a memory frontier passed.
- Identify the owning operation before interpreting an allocation size. Remove proven unused
  reservations before increasing capacity; total free bytes do not certify a contiguous span.

## Provider Teardown Owns Private Storage
- A provider may legitimately clear and free its private context before a later CLOSE. Follow
  canonical File projection identity and actual contexts, not a cached numeric provider file ID.
- Pool bounds, structure tags and zeroed fields do not authorize repair. Never rewrite provider
  queues to avoid a historical spin; preserve the real driver result and retained ownership.

## Check Generated Patch Escaping
- When constructing a patch through JavaScript, inspect the resulting Rust byte strings. A log
  newline must be `b"\n"`, not a double-escaped literal backslash followed by `n`.

## Separate Physical Provenance
- A source allocation's domain is physical provenance and must match its source arena. A device
  projection may name a different logical domain; retain the authenticated allocator separately.
- One source ticket names one immutable allocation lifetime. Changed address, extent or generation
  under the same ticket is a contradiction, not a new packet or ownership transfer.

## Classify Optional Native Tickets Before Requiring Them
- A pending IRP node can legitimately be ticketless. Prove which path issues a root source ticket
  before imposing that invariant on a shared completion claim.
- Treat a zero/zero ticket pair as ordinary, a complete valid pair as root-issued, and a half-set
  pair as corrupt. Preserve the existing node-generation CAS for both valid paths.

## Respect Canonical Device Binding Cardinality In Tests
- The I/O Manager permits one hosted pointer binding per canonical device. To test a wrong
  registration, create a second device rather than binding the original device twice.

## Fix Upstream Source Instead Of Patching Vendor Binaries
- When a pinned ReactOS binary has a source-level defect, prepare an upstream source pull request
  with the native reproduction and reference accounting. Do not alter the binary locally.
- Treat load-time instruction rewrites as binary modification too. When hosted code executes a
  privileged instruction, implement an exact fault/continuation contract in source instead of
  assuming a fixed image RVA or patchable instruction length in a new release.
- Keep strict acceptance failed until an official fixed build is integrated and the native fixture
  passes. Track the upstream dependency separately from already-proven desktop acceptance.

## Resolve Next-Issue Scope From The Active Issue List
- When a user asks to continue with the next issue, check the current open issue list and explicit
  dependency status before choosing it. A failure already waiting on an upstream pull request is
  not a new implementation target unless the user names it.
- If several independent issues remain and the user's ordering is unclear, ask which one they
  mean before committing to a new implementation target.
- If the user corrects that choice, record the excluded issue and continue the remaining requested
  issues without reopening the dependency as a local binary patch.

## Keep CI Contracts Independent Of Unstaged References
- `references/` is an ignored research checkout; crate CI fetches only a sparse pinned subset.
  Read other reference files to derive a contract, but do not use compile-time `include_str!` or
  `include_bytes!` from paths that CI does not stage.
- Verify new source tests in the same sparse-checkout conditions as CI before calling a head ready.

## Verify Live Input Before Requesting Desktop Interaction
- A visible Winlogon frame does not prove that keyboard input reaches i8042 and kbdclass. Send a bounded QMP key event and verify the IRQ and class callback before asking a person to type credentials.
- When replaying a shorter accepted persistence tail into a larger reserve, clear the entire reserve first. Stale bytes in the unused half can change recovery and invalidate the boot comparison.

## Keep The Kernel Interface In Our Ntdll
- For a replacement userspace release, stage this project's source-built `ntdll.dll` as the kernel interface and retain the release's unrelated drivers, including `acpi.sys`.
- Compare exported names against the pinned release `ntdll.dll` and check installed PE imports before boot. Export coverage is an admission gate; live calls and desktop behavior need separate proof.
- Treat named export coverage as the DLL compatibility requirement when the installed binaries import by name. Audit ordinal imports separately; differing export ordinal numbers alone do not require replacing the source-built kernel interface.

## Test Native Boundaries Through Their Domain Contracts
- A source-string assertion that only repeats the intended implementation is not a useful regression. Prove filtering, generation, ownership, and selector behavior in the relevant domain or protocol tests, then verify native wiring with a build and boot.

## Preserve The RED Checkpoint With A Sole Test Owner
- When another agent is the sole build and test owner, save the reproducing regression and stop editing until that agent reports the RED result. Implementing immediately can turn the requested RED checkpoint into an unobserved test.

## Complete Native Contracts Before Closing The Issue
- Treat a successful callback entry or a boot that advances one frontier as a checkpoint. Close the issue only after its live acceptance criteria, reboot evidence, exact-head CI, and final review pass.
- When projecting a native interface, validate every supported argument and preserve each handle, alias, and uncertain effect through exact retirement. Fence unsupported operations explicitly; a convenient success result creates hidden debt.

## Restore Suspended Native Lane Metadata As One Owned Context
- When a native lane's Ps thread is correct but a shared callback or request header names another dispatch, trace the suspension and resume owner before changing callback policy. Keep the cross-process guard.
- Retain and restore the exact per-dispatch shared metadata at each yield boundary. A failed native hypothesis must be reverted before changing the next path; focused tests alone do not establish live ownership.

## Validate Initialization Callbacks Without Inventing Published Objects
- Win32k callouts may suspend before their Win32 objects are published. Retain the exact active callout phase, stack activation, generation, and Ps object pair across a permitted callback or wait; an ordinary dispatch still requires both published Win32 objects.
- A callout may publish its object before returning. Revalidate the current real publication at each resume instead of assuming every callback in that phase sees zero. Treat later root ingress failures as separate ownership failures until the typed receive error is known.

## Separate Initial Thread Targets From Their Creating Callers
- An initial-thread Ps callout executes for the dormant target, while `NtCreateThread` holds the creating caller's Reply. Capture the target's authenticated provider context before publishing the creation guard, then retain both identities across a provider wait and finish creation only after exact completion.
- A callback redirect cannot transfer the creating caller's Reply into the target TCB. Require an explicit dual-identity contract before supporting that path; fail closed rather than treating a callback yield as an ordinary wait.
- A bounded boot that advances to the next process is still a checkpoint. Identify the specific wait object, selection and resume eligibility before changing wake behavior, and keep genuine Explorer and reboot evidence as closure gates.

## Commit Verified Increments During Long Native Bring-Up
- A missing symbol or compilation error is not a behavioral RED. First run an existing behavioral path that exposes the wrong observable result or lost ownership, then add the new contract and prove its corresponding GREEN. Label compilation checks separately.
- When the user asks for commits as work proceeds, isolate each proven contract and commit it after its focused tests and native integration evidence, before exploring the next boot frontier.
- Review staged paths and diff before every commit. Keep diagnostic traces and unrelated edits out; push a changed submodule commit before recording its pointer in the parent.
- A workspace test can pass against unstaged native source while the committed tree fails CI. Before pushing a partial commit, check each source file read by its regressions against the staged snapshot and include all native call sites needed by the contract.
- For a selectively staged shared Rust file, parse the staged blob itself before commit. A valid working tree can hide a constant or binding spliced into the middle of another expression in the committed snapshot.

## Keep Long Acceptance Runs Quiet When Requested
- If the user asks for a completion-only update, continue the authorized validation and repair loop without routine progress messages. Report the full evidence after the issue is actually closed; surface a question only when work cannot continue without an answer.

## Keep DMA Broker Allocations Authoritative
- A missing native allocation record is not proof that a DMA buffer was freed. A driver can clear shared memory without completing the root Free operation. Reject `PutDmaAdapter` while the root manager still owns a buffer or mapping; do not silently revoke those rows to make retirement succeed.
- Forward an exact, authenticated Free to the root while the native record is still live. If allocation and Free happen before the next replay, first register the exact bounded buffer with the root, then free it. Clear the local record only after a confirmed root receipt; an uncertain reply retains ownership and stops the provider.

## Resolve The Active Worktree Before Editing
- Print the Git worktree path before a multi-worktree task. Pass that exact path as `workdir` on every read, edit, and validation command; never rely on the chat's default checkout.

## Keep Native Boot Loops Evidence Driven
- Treat expected guest process retirement, Reply cancellation, provider refusal, and uncertain native effects as recoverable states in the userspace NT personality. Record the exact generation and physical owner before each effect; return a typed refusal or retain the owner for reconciliation. Reserve assertions for impossible local invariants after their ownership has been proved, and test the refusal path before replacing a boot panic.
- For an owned IPC call that can retain request or completion bytes across a callback, enter durable allocation at the transport method itself. The first submit, each poll, and detached cleanup may run under different scratch frames; a durable guard only at the original syscall entry does not cover them. Prove queue and transport growth before starting another boot.
- Treat the one-hour boot limit as a hard ceiling, not a default duration. Define meaningful progress before each probe (phase transition, new accepted device/process, advancing installer work, or sustained disk completion). Check the frontier within minutes; if it has stopped advancing and no measured throughput predicts a near-term transition, stop the run, collect the last serial/QMP evidence, and fix its cause before retrying. Never spend an hour waiting on a stationary boot.
- Distinguish a started driver's FDO device ID from the bus PDO that owns its BusRelations query. Correlate the exact PDO pointer, parent, child registration, and IRP before declaring a relation undispatched.
- Treat the exact no-signaler quiesce gate and a refused shutdown hive durability fence as terminal boot outcomes. Detect them across split serial writes, capture QMP CPU state and framebuffer immediately, then reap the private QEMU process group; do not spend the rest of a long bound sampling an already ended guest.
- Assign a read-only monitor to long boots so the build owner can investigate the next failure without repeatedly consuming the boot log. Record a specific failing observation and a focused regression before changing source, then compare the next bounded boot against that observation.
- When boot progress feels slow, compare phase-specific guest time, disk commands, sectors, snapshot generations, and installer completion across two bounded runs before choosing a kernel change. An aggregate timer or disk count alone cannot identify the active bottleneck; measure the live route and preserve one serial validation owner.
- When a released dependency fails import resolution, audit its complete pinned IAT against the resolver that actually loads that dependency before another boot. A separate registry or primary-image-only resolver is not proof of dependency coverage. Make one regression report the full missing set so validation does not discover one import per boot.
- A newly visible warning is not necessarily the current blocker. Track whether the boot advances past it before redirecting implementation work.
- For QEMU performance comparisons, clone and verify the entire writable disk image before the first run, then restore that full image before each variant. Restoring only a persistence tail leaves FAT32 writes behind and invalidates the comparison.
- `./run.sh --build-only` recreates the disk from the release tree and resets its snapshot reserve. A native WAL experiment must stage the newly source-built boot payloads into a cloned, verified native-route disk and prove route publication before interpreting fold or latency data. A fresh image's fast MemFs setup is a different lane.
- Once a controlled comparison has measured a change, resume the newest healthy full end disk for acceptance instead of repeatedly resetting to an older setup baseline. Preserve the baseline and its log for reproducibility, and require WAL replay and exact mount checks after a bounded stop before trusting continued setup progress.
- Authenticate a continued writable disk by its exact producing run, source/build identity, own generated-image receipt, final size and digest. Simpleboot seeds GUIDs and FAT timestamps at creation, so two fresh images built from one source head can differ byte-for-byte; do not require their baseline hashes to match across runs. Keep rollback disk replacement separate from writing its receipt so a failed receipt write cannot overwrite the restored baseline.

## Fold A Requested Pull Request Without Losing Its Contracts
- When the user asks to merge one open PR into another, merge its committed branch into an isolated clean checkout of the destination. Preserve both parents and the original dirty worktrees; never treat closure alone as integration.
- Resolve conflicts at the behavior boundary, then check auto-merged ownership paths as carefully as textual conflicts. Keep the source PR open until the combined head has focused tests, native validation, and exact-head CI; close it with a link to the destination only after its work is represented there.
- Inspect the last serial record and its source location before labeling a quiet boot a performance stall. A retained executive panic may leave QEMU consuming a core until the bound; phase-varied QMP RIP samples can overrepresent VM exits and cannot override an explicit ownership assertion. Separate a proven hot-path cost from the terminal boot blocker.
- Treat a boot as stalled when serial progress and sampled CPU state remain stationary for a short, measured interval. Use a bounded probe to identify the retained Call, Reply, and active I/O owner; the one-hour limit is a ceiling, not a target duration. A final driver log can precede an unrelated held user fault or storage operation, so assign blame only after checking exact owner evidence.
- Cap routine comparison boots to a few guest minutes, with a named milestone and an early stationary-state detector. Increase that cap only when measured guest work and throughput predict a specific near-term transition; an hour without that evidence is already a performance failure.
- A boot watchdog must timestamp the last observed change in completed disk work. Bytes accumulated just after an older serial milestone are stale at a later idle deadline; timer ticks, retry logs, and periodic censuses do not prove forward progress. Require a recent owner or disk transition before extending a bounded boot.
- Before pushing a change to a workflow-triggering path, inspect which CI and KVM jobs will start automatically. Schedule them under one validation owner; cancel an unintended queued or building KVM job before starting another build or test.
- A push to `main` supersedes an in-progress crate CI run. Keep a verified next commit local until that run finishes, then push once and verify the new exact-head CI; otherwise the older head loses its result even though its native build passed.
- A long GitHub tool-install step is not necessarily stuck. Inspect the completed or live package log for advancing downloads before cancelling; headless KVM validation should avoid QEMU's optional GUI and multimedia packages.
- If an active GitHub runner hides its package log, elapsed time alone cannot prove an install stall. Do not cancel it on a guessed deadline: let a declared step timeout produce a log, then diagnose the failure. Keep manual KVM dispatch serial with exact-head crate CI.
- A larger diagnostic sample cap can expose names that were already reached in an earlier boot. Compare like-for-like counters and terminal milestones before calling those names new progress; a completed mounted CREATE is not proof that its SEC_IMAGE was loaded.
- A sampled trace line is not necessarily the final operation. Record the total and latest request label, operation, and Reply at a periodic census before inferring a blocker from a sparse trace. A shared hosted-thread table can contain both SystemThread and DispatchWorker records; classify their physical kind before changing route selection. A dispatch worker's parked READY `0x771` Call can be normal reusable capacity.

## Keep Failed Capability Slots Retained
- A failed capability copy does not prove its destination slot stayed empty. Record the slot and entered copy before the call; retain both on any ambiguous error, and recycle only after a separate exact observation proves the slot vacant or the copied cap has been safely deleted.
- A client constructor shared by process creation before role commit and teardown after process exit cannot fetch a Running-only role internally. Validate each caller's exact process identity and pass its phase's role explicitly; test both callers when changing that shared boundary.

## Keep Isolated Service Diagnostics Off Shared Image Statics
- Object and Configuration Manager services map the shared root image read-only. A new atomic trace counter in `.bss` can pass a native build yet fault on its first isolated-service write. Keep per-service diagnostic budgets on private stack or owned heap state, and use a focused read-only-image regression before a boot.
- An existing root helper can also write shared state: `monotonic_time_100ns()` records calls in a root static before reading the clock. Audit every helper invoked from an isolated service, including diagnostic helpers, for hidden static writes; use service-local data or serial ordering instead.
- A successful ELF PT_LOAD write flag does not prove that an isolated service maps that shared page writable. Identify the executing VSpace and its actual mapping policy before changing the rootserver loader.

## Treat Partial Receipts As Samples, Not Complete Retry Histories
- A gap between two traced CM acknowledged-BUSY outcomes is not a gap between all registry retries. Cross-check the work-row refusal census, transport phases, and checkpoint owner before claiming a missed wake or avoidable latency.
- A missing process-wait trace does not prove the caller never waited when another native wait route may exist. Correlate the exact pipe payload, child work, event signal, and process retirement before assigning a blocked owner.

## Identify Every Caller Before Treating A Missing Marker As A Stall
- A function-level trace may come from a nested caller that never passes the expected outer wrapper. Map the exact return chain in the boot artifact before inferring a blocked syscall or missing wrapper return. In the Hook investigation, the stage-7 record came from the shared pump's nested File runner; the main-loop wrapper was never entered.
- A saved return address proves the current call site, not that the call returned. Put a bounded marker after the call and after parent restoration before claiming the receiver advanced to its next blocking operation. Keep diagnostic gates independent of trace IDs that can be cleared by an earlier phase.
- Apply a trace's target-state predicate before spending its capped record budget. A Hook receive marker counted twelve earlier receive-loop passes before the File pump became suspended and hid the one return it was meant to observe.

## Distinguish Last Timer Selection From Live Wake Demand
- `LAST_REARM_SOURCE` and `LAST_REARM_DEADLINE` remain as historical values after an Idle rearm disarms the physical shot. A final receive log with `shot=0` and a selected source does not prove that source still has a deadline. Capture the actual preflight outcome, current producer state, and shot authority on both sides of the receive trace before assigning a missed wake.

## Count Native References Before Sending Their ACK
- VideoPort allocates a monitor array even when its child list is empty, but creates no per-array reference row for that case. Free the exact empty allocation without a provider reference ACK. For populated arrays, transfer each canonical caller reference first, free the source allocation, then ACK the provider's counted references.
- Classify transferred ownership from the exact completing FDO, not a driver-wide initialized flag. A driver may serve more than one device with different roles; bind the ACK choice to the same canonical device identity that produced the array.
- Parse caller-visible monitor entries once at admission. After publication, the caller may change those entries; exact free and retirement must validate the immutable recorded metadata offset and physical allocation generation rather than rescan mutable PDO bytes.

## Hoist A Macro-Heavy Loop Body Without Changing It
- A `macro_rules!` body resolves locals at its definition site and other macros at its use site. Before a loop-local becomes a field or a rebinding, move every macro that names it below the new binding, or it silently keeps the old one.
- Before moving an owned local into a state struct, search for raw pointers to it (`&mut x as *mut _` stored in a context). Borrow it from the frame that owns it instead; the same applies to the struct itself once a context records an address inside it.
- A hoisted call borrows the whole state, while inline code holds per-field rebindings. Hoist from the end of the body backwards, so no inline code runs after a call.
- Decide which `break` and `continue` target the outer loop with a nesting classifier, check it against an independent inventory, and let the compiler find the misses: moved code has no enclosing loop. Only an inner-loop exit wrongly turned into `return` is silent.
- A value a macro argument read late (the Reply slot after a prepare step) must stay late in the function form; pass it as a closure. Check that every other argument is a plain read before evaluating it eagerly.
- Rename a common local (`result`, `badge`) with a scope-aware pass and remove the old binding from scope, so a missed use fails to compile and a stale copy cannot be read after the loop.
- An RAII guard declared in a hoisted section must be returned to the caller that owns the turn, or it drops when the section returns.

## Count Every Holder Before Reusing An Identity
- Before an index that names an object may be reused, enumerate every place the bare index is stored or carried, starting from each function that turns a handle into the index, not from the reference counters that already exist. A holder nobody counts (a pending I/O row's completion Event index) turns a stuck delivery into a signal on an unrelated object.
- A reuse delay is a margin, never the argument. For each path state why it holds with a delay of zero: a lease, a counted reference, or an identity re-check after any call that can run other work (user-memory copies included).
- Ask for the independent review before pushing a lifetime change, and wait for it; do not report a safety argument that only its author has read.

## Bound A Receipt By The Window In Which It Can Be Presented
- A table that authenticates a repeated acknowledgement must not keep one record per completed operation until teardown. Find who can send the repeat and what that sender must do before it can move on, then key the receipt by the thing it reuses (the provider's pending node), so the table is bounded by concurrency and not by throughput.
- Do not key the receipt by instance or by thread without checking who else can acknowledge in between. Other provider threads and callbacks nested in the first acknowledgement can complete any number of other operations before the repeat arrives.
- Reserve the receipt where the operation is admitted. An allocation refused there fails one request; refused at the acknowledgement it leaves a provider that has already freed its memory with nothing to do but bugcheck.
- A failing allocation's `scope=` names the syscall that was running, not the owner of the memory. Match the size to a doubling series and a workload counter before choosing a fix.

## A Dispatch Arm Is Not Live Until Its Major Is Registered
- A kernel-registered backend receives only the majors its driver registered; the I/O Manager fails every other major with `STATUS_INVALID_DEVICE_REQUEST` before the backend runs. The mounted volume dispatched SET_INFORMATION and FLUSH_BUFFERS for months without registering either, and a source-text test of the two `match` arms reported the path as working. Keep the served majors in one list next to the dispatch, and prove a new arm through the device stack (the per-boot volume probe), not by its text.
- Before diagnosing which information class or option a backend rejects, check that the major reaches it at all. A status that matches the hypothesis (`NOT_SUPPORTED` versus `INVALID_DEVICE_REQUEST`) is the cheap discriminator; trace it.
- A handle to the same file can be a different object kind on a different route. A service that resolves one kind (`OverlayFile`) must be checked against the kind the live route mints (`RoutedFile`) before a fix that depends on it is called complete.
- A restored disk can already hold what a removed bootstrap used to write. Removing provisioning does not remove its output from a continued volume; check the restored state as well as the fresh one.

## Follow A Stored Value To Its Reader
- The mounted volume updated a synchronous File's position after every transfer and answered `FilePositionInformation` from it, but no READ or WRITE consumed it: the executive turned a missing ByteOffset into 0, so a sequential copy re-read offset 0 forever. A query that echoes a store proves nothing about the operation that should use it.
- Before calling an information class served, name the operation that depends on it (`SetFilePointer` then `ReadFile`, `FileDispositionInformation` then the last close) and read that operation's path too.

## A Projected Field's Offset Belongs To The Binary That Reads It
- The executive published `KTHREAD.Win32Thread` at 0x250, the offset of an earlier win32k image, and bound `PsGetThreadWin32Thread` to a side cell. The pinned LiberNT win32k reads `[ETHREAD + 0x1c8]` itself (`IntSetTimer`, `NtUserPostThreadMessage`, the inlined current-thread form), so every window timer was created with a NULL owner and the first one to expire asserted in `ProcessTimers` (#392). The export binding hid the mismatch for every path that calls the kernel.
- When the hosted image is re-pinned, re-derive every directly read Ps field from its disassembly (`mov reg, gs:[0x188]` and the loads after `PsLookupThreadByThreadId`), not from the header profile the projection was first written against. Record the RVA beside the constant and lock it with a test in the layout crate.
- Keep one definition of each offset. A second private constant in the consumer is the copy that goes stale.

## A Running Provider Lane Cannot Be Handed Back
- A lane that scheduler-yields is still executing and still holds the running token that
  serializes the component's shared window and publication. Root can only receive on it again;
  "return the job to the service loop" exists only for a lane stopped in a Call (captured wait,
  service wait). Check whether the lane is blocked or executing before proposing a runner exit.
- A provider primitive that waits for another owner must therefore issue a captured wait.
  Yield-polling, and a fail-closed `park()`, look identical from root: a lane that never sends.
  Make each such site name itself, because every capped trace will already be spent.

## A Dispatch Needs A Handoff Before It May Suspend
- The root flushed a returned callback's GDI batch as its own win32k dispatch, from inside
  `NtCallbackReturn`. That path has no handoff, so when the flush issued a service wait its
  yield record stayed in the pending set. Winlogon stalled there in one boot; in the next, an
  unrelated process's first GUI syscall found the record beside its own user callback and the
  executive panicked (#398).
- Work NT does on the calling thread inside a continuation (`KeGdiFlushUserBatch` in
  `KeUserModeCallback`) belongs in the provider continuation, on its lane. A second
  root-issued dispatch for it has no owner for a wait.
- Before issuing a win32k dispatch from the root, name the code that admits its suspension.
  A pending record is the publishing dispatch's; a handoff admits only its own and fences any
  other. Read the pending-record set as owned state, not as "whatever the last pump left".
- Check the earlier boots for the same marker before blaming the newest commit: the stalled
  boot printed the same `callback-return flush suspended` line three commits earlier.

## Read A Test Run By Its Failure Lines
- `grep failed` over cargo test output matches the `0 failed` in every passing summary, and a
  `head` then hides the real `... FAILED` lines behind them. Three source-text tests failed
  locally, were read as green, and went red on `main` (#405). Select `\.\.\. FAILED`,
  `^error: test failed` and `could not compile`, and require the count to be zero.
- Before wrapping or renaming a function, search `crates/nt-compat-exports/tests` for its name;
  a test that parses it by name keeps passing only while the body stays under that name.

## A Registration Script Is Not A Registered Class
- A `.rgs` resource inside a DLL is not proof that the DLL serves the class. ATL's
  `DllRegisterServer` writes only the scripts of classes in its object map, and its
  `DllGetClassObject` answers only those. ReactOS shell32 carries `rebarbandsite.rgs` without an
  `OBJECT_ENTRY` for `CLSID_RebarBandSite`; seeding the class to shell32 made combase report
  `CLASS_E_CLASSNOTAVAILABLE` instead of a missing export.
- Before seeding a COM class on behalf of setup, find the module whose object map implements it
  in the pinned release (ReactOS `browseui.cpp` -> LiberNT `explorerframe.dll`) and confirm its
  exported `DllGetClassObject`; the INF registration order alone does not decide it.

## Released Images Can Come From Wine, Not ReactOS
- LiberNT's comctl32 6.0 is Wine's: its `DllMain` registers no classes, and `RegisterClassNameW`
  registers one class by unversioned name when user32 asks. Read the released binary's strings
  and exports before assuming the ReactOS source of the same DLL describes it.

## Stage Named Paths, Never `git add -A` Over Known Untracked Files
- `git add -A components crates` swept a known, failing, untracked test into a pushed commit.
  When the tree holds untracked files that must stay out, stage the changed paths by name
  (`git add -u` plus explicit new files) and read `git status --short` before committing.

## Delete Invalidated Source-Text Checks, Never Repoint Them
- When a change invalidates a source-text check, delete that check (or the whole test if nothing else is left in it). Do not repoint it at the new text. A repointed check pins the new implementation's spelling and proves nothing about the behaviour. The behaviour belongs in a policy test, such as a crate test of the rule itself.

## Read The Test Output Before Every Push
- 0aa3d266 was pushed with a failing nt-compat-exports test, because the test command and the push
  were chained in one step and the output was only read afterwards. Run the suites, read their
  result lines, and only then commit and push, as separate steps.
- When a change alters what a behavioural test exercises (here the admission-error observer's
  first-sighting budget), update that test's expectations. Delete it only if it is a source-text
  check.

## Delete Source-Text Assertions a Change Invalidates
- When a change breaks an existing source-text check (a pinned call name or ordering in another
  test), delete that assertion; do not repoint it at the new spelling. Carry the behavioural
  guarantee in the test that pins the new design, so each guarantee has one owner.

## Local ARM Runs Miss x86_64-Only Specs
- Some crate tests compile only on x86_64 (for example the `extern "win64"` export fixtures in nt-compat-exports). A green local run on an ARM host does not prove CI will compile them; main stayed red on an unnamed generic delay type that only the x86_64 build instantiates.
- After every push, wait for the CI run that contains your exact commit and read its result. Do not report a slice as verified until that run is green; an earlier red run on main is still a blocker to investigate, not background noise.

## Drive Service Tests With The Production Buffer Shape
- 8e15b92a rejected every send-only ALPC call with `!out_buf.is_empty()`, and its tests passed
  `&mut []`. The real `lpc_server` always dispatches with the ring's whole `REP_DATA_LEN` reply
  frame. The executive then ACKed a terminal the service never recorded and parked the
  CSRSS request thread in `InvalidTerminal`. CSRSS stopped serving, so every later GUI exit
  stalled before its final NtTerminateProcess. Before validating a service request against
  a buffer, read how the transport sizes that buffer, and make tests use the same shape.
- Absence of an error print is not evidence that a call never ran. Once the refusal was
  "fixed", the missing `CSRSS: Error while replying` line hid a new rejection. Find the
  stuck caller (here, SSN 0x703 rows in the ingress census) before blaming the most
  recent lifetime change.

## Report Ids From Tool Output, Never From Memory
- Report ids by pasting them from tool output in the same turn; never from memory. Several
  CI run and issue-comment ids sent to the coordinator were retyped or guessed and were wrong
  (one was a 404). Write the message only after the tool call that prints the id has returned,
  never in the same batch, and copy the exact string from that output.
- Look ids up from the hash when a script needs them
  (`gh run list ... --jq '.[] | select(.headSha|startswith("<hash>")) | .databaseId'`), instead
  of typing a run id into a wait loop.

## Match Fixture Replies To The Transport Contract
- A DMA regression fixture returned raw seL4 MessageInfo `4` from a mock named `call_on5`,
  while production `call_on5` returns the decoded label (`reply_info >> 12`), normally zero.
  The new common-buffer path then rejected a successful registration, returned NULL to
  LiberNT StorPort, and caused storahci to assert during native boot (#482).
- When a caller needs to authenticate reply length, use a transport that preserves raw
  MessageInfo. Execute the production decoded wrapper in a fixture and model raw and decoded
  replies separately; a mock with the right name but the wrong return contract conceals bugs.

## Search The Entire Timer Collector Before Declaring A Wake Missing
- A read-only #401 review stopped at `timer_deadline.rs:117` and incorrectly reported that
  mutable-hive work had no canonical deadline; its source was registered at line 125. Search
  the whole collector for the exact symbol and check its callers before changing timer wiring.
- Trace the producer of each physical command before assigning its delay to a retained row.
  The hive row's `Poll` phase cannot advance intermediate WAL or anchor I/O; the native
  executor claims those commands autonomously after each terminal. The row needs a wake
  when the final anchor makes its receipt ready, while between-command latency is a
  separate mounted-executor measurement.

## Apply Replacement Repository Instructions Before Choosing A Workflow
- When the user supplies replacement `AGENTS.md` instructions, follow that version and align
  the on-disk file before delegating. A stale checkout can inject old workflow text into a
  child as if it were a fresh instruction; check history and communicate the authoritative
  user-supplied version explicitly.
- When the user replaces that workflow again, change the repository instructions and active
  integration path before starting another increment. The former direct-main workflow recorded
  plans and verification on milestone issues, tested before a fast-forward push, then checked
  exact-head CI. Preserve unrelated edits when changing workflows.
- The user later supplied a worktree path and a replacement PR workflow while the active
  implementation had been using a separate runner checkout with a stale direct-main file.
  Check the supplied cwd, branch ancestry and both copies of `AGENTS.md` before delegating or
  committing. Follow the latest user-supplied workflow, align the active checkout instructions,
  and keep independent runner WIP untouched while migrating only the relevant source. The
  current user-supplied workflow uses milestone issues, PR review sections and squash merges.

## Read The Pinned Guest Source Before Explaining A Boot Trace
- A current LiberNT branch used a different `cmd.exe` implementation from the pinned released
  image. Its external-command wait rule pointed at the wrong API. Resolve the release commit
  from the manifest and inspect that exact source or binary before attributing a guest wait.
- When a creator reads a suspended child's PEB, seed fields derived from the admitted PE before
  publishing the process. A correct PE section query does not imply the PEB exposes the same
  subsystem; test both the byte offset and the value the creator actually reads.

## Preserve Installed-Disk Submodule Ancestry Across Squash Merges
- An accepted installed disk records the exact `rust-micro` commit used to build it. A squash
  merge can preserve every source byte while dropping that commit from the new submodule
  history. If later kernel changes make the trees differ, authenticated disk migration
  correctly refuses the source even though the native build passes (#553).
- Before pinning a squash-merged kernel commit, compare its complete tree and ancestry with
  the accepted disk's recorded submodule commit. When the source tree is already present but
  ancestry was lost, use a reviewed zero-content merge commit that retains the source as a
  parent; preserve its parents when merging that PR. Never weaken the migration verifier or
  replace the accepted disk to hide a Git-history mistake.

## Verify emitted CRT memory exports before boot
- A weak ntdll `memset` or `memcpy` body written with `write_bytes` or `copy_nonoverlapping` can lower to its own intrinsic symbol. One native PE build emitted `jmp` to its own entry for both exports, and SMSS spun while resetting its module table; a prior build from identical source emitted working bodies.
- Inspect the generated PE entry bytes and the indirect call path, not just the Rust source or export names. Keep the ntdll memory symbols strong and omit the competing `compiler-builtins-mem` definitions in the ntdll build. Use intrinsic-free implementations and a PE verifier gate before staging the source-built DLL.

## Distinguish Handler Entry From User-Mode Return
- A serial line emitted inside `NtDisplayString` proves that the handler ran, but it does not prove its Reply reached the caller or that the caller entered the next syscall. Place the next fixture marker after the first call returns, and trace exact ingress before diagnosing the later route.

## Do Not Treat Missing GitHub Job Steps As An Inert Runner
- GitHub's jobs API reported zero steps and intermittent 502 responses for active CI and KVM workflows while tests, native build, disk migration, and guest boot were advancing. It still reported zero steps after CI succeeded, and a KVM evidence artifact appeared before the workflow finished. Cancelling on step count alone can interrupt a healthy boot.
- Before stopping a remote validation owner, check run artifacts and their timestamps, live logs when available, and any guest or host progress receipts. If the API is inconsistent, keep the owner reserved until a terminal verdict or a separate trustworthy stall signal; never use a fixed zero-step timeout as proof of inactivity.

## Read The Fatal Syscall Wall Before Classifying A Scalar Return
- A successful `NtUserGetThreadDpiAwarenessContext` return of `0x6011` did not explain Explorer's boot failure. The later `0x80000011` WALL on the same service number led directly to an unrecoverable unhandled-syscall park. Search the full boot trace for terminal WALL and park receipts before concluding that a sampled successful scalar is the final result.
- A numeric Busy status alone does not prove a provider was never entered. Carry a typed receipt from the exact pre-write branch, validate the dispatch identity and absent return/context, cancel each pre-entry lease, then revalidate the original physical Call and Reply before handback.
- If an issue plan calls a native diagnostic bounded, verify the actual print site has a sampling guard. An unconditional receipt in a retry path can flood serial output; sample the first few events and powers of two.
- A sampled refusal line still needs the exact caller identity and the outcome of physical handback. Record cleanup success separately from whether handback was attempted and succeeded, so a lease refusal cannot be mistaken for a stale ticket.
- For a failed desktop OCR checkpoint, compare the original PPM pixels before concluding that the target vanished. In KVM 47512230463 the Start menu anchors and uncovered result row were unchanged; the measured arrow alone covered the Command Prompt glyphs. A transient pointer mask can permit further bounded observation, but cannot authorize a click until the live result and target position are proven again.
- A successful native build does not enforce the executive static-layout rule. Run `scripts/check_executive_layout_statics.sh` before KVM validation; route-local diagnostic counters in `executor/` belong in `ExecutorLocal`.

## Prune Stale Git References After Worktree Cleanup
- Removing an inactive worktree does not remove its local branch. After confirming the branch is unoccupied, merged into the active history, and has no open PR, delete the stale local ref with `git branch -d`; preserve unique or unmerged work until its ownership is understood.
- A local branch is also disposable when its tip is byte-for-byte the same commit as an occupied, retained branch. Verify both object IDs before deleting that duplicate. A squash-merged branch may require `git branch -D` after checking the PR's merged state and its worktree; do not keep a stale name only because `git branch -d` cannot follow squash ancestry.

## Keep Win32k Page and Provider Service Identities Separate
- A Win32k `DispatchContext.dispatch_id` names the physical shared-page publication; a provider `LaneDispatchIdentity.epoch()` names a separate service dispatch. A Ps exit callout carried both, and equating them refused its valid parked source Work before page lending. Authenticate the service through its retained activation and exact wait, and authenticate the page through the checked physical lease transition. Do not join these namespaces by equal numeric IDs.

## Keep Missing Service-Wait Evidence Distinct From A Mismatch
- Acknowledgement of a retained ServiceWait is not proof that its holder can resume: the exact external token must be resumable and its route must retain a next Call. Check the full route, generation-bearing dispatch, Reply, and token before describing readiness.
- A failed identity read, missing exact row, or duplicate row is uncertain evidence. Report `WrongIdentity` only when a successfully read identity explicitly differs. A bounded native probe must also record a typed holder whose wait key or route fails authentication instead of silently omitting it.

## KVM Migration Sources Must Be Ancestors
- `migrate_run_id` only accepts a source run whose head is an ancestor of the new head.
  After a stacked PR is squash-merged, runs from the old stack heads no longer qualify for
  branches cut from main. Pick the source with
  `git merge-base --is-ancestor <run headSha> HEAD` over successful native-kvm-smoke runs
  before dispatching, instead of reusing the last green run.

## Run The Scoped Lint Gate Before Every Push
- `python3 scripts/ci_scoped_lints.py` (fmt + clippy over `scripts/ci_lint_scope.txt`) runs
  before the crate tests in CI and fails the job in under a minute. Crate tests passing locally
  says nothing about formatting. Run the gate on the exact tree being pushed, including
  delegated work: a subagent's "not in scope" judgement for one crate does not cover crates a
  later step edits.

## Removing An Ingress Gate Removes Every Deferral It Held
- A deferral to a hosted ingress row holds the Call only while some gate keeps
  `take_hosted_with` from delivering that row again. Before deleting or narrowing such a gate,
  list every `defer_hosted_delivery*` caller whose next step is a receive and check which gate
  still holds its row. One that none holds is a spin: defer, receive, redeliver, repeat. #382
  step C dropped the unsettled-callback gate and an AddDevice retained wait spun 2^24 times.
- Under a parked turn, apply the turn's Call policy (`parked_turn_call`) instead of deferring
  to the row; defer only for the root's own gates, which `take_hosted_with` also enforces.

## Format Only Fmt-Scoped Crates
- `cargo fmt -p <crate>` rewrites the whole crate. Run it only for crates listed in
  `scripts/ci_lint_scope.txt`; elsewhere keep edits hand-formatted, or the commit carries
  unrelated reformatting.

## A Parked Turn's State Can Move Before Its Receive
- The running-lane gate, and any Call a parked turn admits, may settle the owner the turn is
  parked on. A receive preparation that requires the turn still be parkable turns that
  progress into a fatal exit (#382 step C: `queued-callback-reply-receive`). Settle the owner
  once at the receive boundary and choose the receive from the result; exit only on a proven
  `Blocked` or a changed owner. Run the gate before any preparation that reads owner state.
- Read the exit receipt's site before accepting a diagnosis: this exit came from the receive
  preparation, before any Call was received, not from a lane admission refusal.

## Compare Branches In A Worktree, Not With Stash
- `git stash` on a clean tree stashes nothing, and the next `git stash pop` applies an older
  unrelated stash. To compare branches, use a separate worktree or `git show <rev>:<path>`.

## Audit Dirty Edits Before Removing An Inactive Checkout
- Read each dirty diff and compare its behavior with current `main` and active PRs. Discard
  only edits already integrated or superseded; keep the primary repository and active
  worktree evidence. Old branch names alone do not establish that a dirty edit is stale.

## Focused Tests Do Not Prove A Commit
- Native code can pass its focused fixtures and still break other checks. A function-local
  static under `executor/` fails the layout check. A new retain site breaks another fixture's
  count pin (#382 S3c, 543745541 and 1d5ce288c).
- Before reporting any commit as done, run `scripts/check_executive_layout_statics.sh` and a
  full `cargo test -p nt-compat-exports --locked --no-fail-fast`, and report their measured
  results. Do the same for work delegated to a subagent.

## The Coordinator Merges After KVM
- When a PR is waiting for KVM, do not merge it, even once crate CI is green. The coordinator
  merges after both KVM and green CI (#735). A merge instruction applies only to the PR it
  names, and only after the evidence it names.
- To find the last catch-all of a kind, search every function that classifies the same value,
  not only the paths a pin already lists. #671's `pump-failed status=0x103` outlived
  Stage B in `classify_ordinary_gui_copyout_result`, which the catch-all pin never covered.

## rustfmt --check On Stdin Always Exits 0
- `git show HEAD:<file> | rustfmt --check` prints a diff but exits 0, so `&& echo clean`
  reports every file as clean. That false "clean" nearly let a file that was never formatted
  be reformatted wholesale, and in #763 it hid a new over-long line (#753 1b).
- To check whether a file is clean at HEAD, test for empty output instead:
  `[ -z "$(git show HEAD:<file> | rustfmt --edition 2021 --check 2>&1)" ]`. After running rustfmt,
  run `git diff --stat` to confirm that only your own hunks changed.

## Leave Room For Desktop Interaction After Seal
- The KVM `boot_seconds` limit includes desktop interaction and the runner stops QEMU about
  15 seconds before that limit. On run 49098470359, a 600-second bound left only about
  55 seconds after seal and about 18 seconds of Start cursor observation. A genuine WAIT
  cursor in that interval does not prove it persists for the normal 90-second gate.
- Use the measured seal time plus the full interaction deadline when choosing a bounded
  acceptance run. Classify the soft-limit QMP reset as a harness stop, not a guest crash.

## Resume Only An Exact Workflow Head
- `resume_run_id` requires the source run's `head_sha` to equal the workflow head. After changing
  interaction or boot code, use `migrate_run_id` and its attempt instead; that route verifies
  ancestry, the source manifest and disk hashes, and rolls back a failed candidate.

## A Green Desktop Gate Does Not Clear A New Access Check
- KVM 51518912466 passed 8/8 on both boots while a new Event check stopped the Workstation
  service: NETWORK SERVICE was refused `\Security\LSA_AUTHENTICATION_INITIALIZED` (#753). When a
  check is added, compare the `[access-denied]` lines and service failures with the baseline run
  and trace each new refusal to its creator before merging.
- A new refusal can expose an object the kernel should have created. NT pre-creates that Event
  with `SePublicDefaultSd`; here LSASS had been creating it with SYSTEM's default DACL.

## Two branches that each pass their boot can still fail together

- #1191 (volumes start) and #1203 each passed their own KVM pair. Merged, main stopped at boot.
- When two open PRs both change what happens at boot, join them and run the pair on the joined tree before merging the second.
- A capped trace that goes quiet proves nothing. Print what each held wait is waiting for before guessing at the cause.
