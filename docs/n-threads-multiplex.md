# N-threads-per-process multiplex + the SCM svcctl RPC round-trip

> **Historical diagnosis.** The per-process listener badges, stacks and spawn functions named below
> were removed by #1118. `NtCreateThread` now builds every additional thread of every process in the
> next free worker window (`create_local_thread` in `exec_handler.rs`); its badge comes from
> `tp_worker_badge(pi, slot)`.

**Status:** Phase-1 diagnosis + design (checkpoint before implementation).
**Frontier:** winlogon's `OpenSCManager` connects to `\??\pipe\ntsvcs` (services.exe =
SCM), writes its `RROpenSCManagerW` request, but never gets a reply →
`RPC_X_BAD_STUB_DATA (0x6be)`. The desktop paint (`exec_win32k_desktop_painted`,
768/768 @ `0x003a6ea5`) is *after* this RPC in winlogon's login flow.

All file:line refs are under `components/ntos-executive/src/` unless noted.

---

## 1. How the current multiplex actually works

The executive runs ONE service loop (`service_sec_image.rs:12`
`service_sec_image()`) that receives on a single fault endpoint `fault_ep` and
multiplexes **all** hosted threads by the **badge** on the message. The badge
selects which process/thread's state to load.

### Threads are already per-thread, not one-per-process

Contrary to the task framing ("multiplexes PROCESSES by badge, one context per
process"), the per-thread infrastructure **already exists**. Every hosted thread
faults/syscalls through a fault-EP cap minted at its own badge:

- Process **main** threads: `CSRSS_BADGE=2`, `WINLOGON_BADGE=4`,
  `SERVICES_BADGE=6`, `LSASS_BADGE=8` (`main.rs:607,624,629,634`). smss = badge 0.
- **Listener / worker** threads have their OWN badges:
  `SVC_LISTENER_BADGE=7` (services' SCM RPC listener), `LSASS_LISTENER_BADGE=9`,
  `LSASS_LISTENER2_BADGE=10`, `LSASS_LISTENER3_BADGE=14`,
  `WINLOGON_WORKER_BADGE=11/12/13` (`main.rs:327,345,360,368,289,300,308`).

The listener's fault EP is minted off the SAME `fault_ep`:
`rendezvous.rs:428` `let listener_ep = mint_badged(main_fault_ep, SVC_LISTENER_BADGE);`
so **the listener's events already arrive in the one loop and are selectable by
badge.** The loop sub-selects at `service_sec_image.rs:485-495` (`is_svc_listener
= badge == SVC_LISTENER_BADGE`, …) and resolves badge → owning `pi`
(process index) at `:545-559` (`SERVICES_BADGE || is_svc_listener → pi 3`).

### Per-thread state is real

Each listener gets its own dedicated VAs, all passed to `spawn_hosted_thread`
(`rendezvous.rs:418-451`): its own TEB (`SVC_LISTENER_TEB_VA`, GS base = TEB),
stack + **stack mirror** (`SVC_LISTENER_STACK_MIRROR_VA`), IPC buffer, trampoline,
env scratch. The loop switches the **active stack mirror by badge**
(`service_sec_image.rs:585-620`, `is_svc_listener → svc listener's own mirror`) so
the listener's syscall out-params land on ITS stack, not the process main thread's.
`current_tid` is resolved per-thread (`:1388-1404`).

### The svc listener IS alive and resumed

services.exe's first `NtCreateThread` (its SCM RPC listener) is recognized in the
handler (`exec_handler.rs:2381`), which pops a pool ETHREAD, sets its TEB, and
sets `svc_listener_spawn = true`. The loop then spawns it **RESUMED** into the
multiplex (`service_sec_image.rs:2003-2028` → `spawn_svc_listener_thread(...,
resume=true)`, `rendezvous.rs:418`). Boot log confirms:

```
[svc-thread] spawned + resumed tcb=0x0001d7db (runs into the main multiplex, badge 7)
[svc-listener] multiplex event #0 label=0x2 m1=0x0 (N-threads sub-select: pi 3 listener)
```

So the listener runs at least once. (winlogon's RPC listener is the exception —
spawned **SUSPENDED**, `service_sec_image.rs:1930-1994`; it only needs a queryable
TEB to unblock `StartRpcServer`. The svc + lsass listeners are resumed/live.)

### Cross-thread wakeups the loop already models

The loop already handles cooperative parks and cross-thread wakeups for **events**:
`NtWaitForSingleObject`/`MultipleObjects` park a caller (withhold the reply cap),
and a later `NtSetEvent` from another thread wakes it (`wait_parked` bitmask,
`service_sec_image.rs:296-303,560-562`; `[wait] … -> WOKE 1 parked waiter(s)` in
the log). This is the rpcrt4 two-thread handshake mechanism (main thread
`SetEvent` wakes the worker parked on a wait-array).

### The npfs data plane is REAL

`\pipe\ntsvcs` is served by the **real ReactOS npfs.sys** driver, launched as an
isolated component (`driver_launch.rs`). Client/server pipe ops become **real
IRPs** dispatched to npfs's own `NpFsdCreate*`/`NpFsdRead`/`NpFsdWrite`/
`NpFsdFileSystemControl` (`driver_launch.rs:run_irp` @ `:870-997`;
`npfs_route_raw` @ `exec_handler.rs:766`). The two pipe ends are matched by name
through npfs's real Unicode prefix table (`driver_launch.rs:354-416`).
`NtFsControlFile`/`NtReadFile`/`NtWriteFile`/`NtSetInformationFile` all route to
npfs (`exec_handler.rs:1931,4040,3966-ish,4098`). npfs returns **STATUS_PENDING
(0x103)** on a read/listen with no queued data, and the executive stores it in a
`PENDING_IRPS` table (`driver_launch.rs:969-981`) with an `IoCompleteRequest`
trampoline (`:328-352`) to reclaim it — but see §2, nothing re-drives it.

**Summary: the "N-threads multiplex" is largely BUILT. Per-thread badges, EPs,
TEB/GS/stack-mirror, resume-into-loop, event-based cross-thread wake, and a real
npfs pipe data plane all already exist.** The stall is NOT missing thread
scheduling.

---

## 1a. Milestone parks + the quiesce predicate (authoritative catalog)

The boot is SINGLE-THREADED at the executive: ONE `service_sec_image()` loop
`recv`s on `fault_ep` forever. For the spec **gate** to run + `qemu_exit` to fire,
the loop must eventually `break` — i.e. the boot must **QUIESCE**. It quiesces when
no live top-level process can make forward progress (every one is parked and no
runnable thread remains to wake a waiter). A process/thread is *parked* when the
loop does a **`recv`-next WITHOUT replying** (its seL4 TCB stays blocked at a
proven-advanced state; its TEB/stack/ETHREAD stay mapped). This is behaviour-
preserving: the parked thread was going to block forever anyway (an unserviced
blocking server syscall, an unsignalled wait, a crash, or a login-wait we don't
service headless).

**★ These parks + the quiesce logic are LOAD-BEARING. Moving a park's location,
changing its trigger condition, or altering the quiesce predicate can make the boot
hang (never quiesce → boot timeout, gate never runs) or quiesce EARLY (miss specs /
skip the desktop paint). Treat all of this as a behaviour-preserving contract.**

### The two quiesce state bitmasks (`service_sec_image.rs:303,312`)

- **`crash_parked`** — top-level process badges (0/2/4/6/8) that hit an
  UNRECOVERABLE crash (bad fault / unhandled syscall). A crash-parked process can
  never run again.
- **`wait_parked`** — top-level badges cooperatively parked in a WAKEABLE wait
  (event / array / pipe / delay). A wait-parked process CAN be woken by a running
  process's `NtSetEvent`/peer pipe write, so it stays "live" — UNLESS every live
  process is now parked, in which case no signaler remains → deadlock → quiesce.
  Cleared at loop-top when the owner produces an event (it's running again).

`live_top_badges()` = the set of top-level processes that have been spawned. The
core quiesce test is `(live_top_badges() & !(crash_parked | wait_parked)) == 0`.

### The two consolidated park helpers (already the ONE mechanism)

- **`park_and_log!(pi, label, ip, cr2)`** (`:320`) — the generalized UNRECOVERABLE-
  fault park. Logs `[parked] pi=.. fault=..` once per process (the `already`
  guard), sets its `crash_parked` bit, flushes fault bookkeeping, then quiesces if
  every live top-level process is crash-parked, else `recv`-next-without-reply +
  `continue`. **Every** crash park routes here: cpu-exception(3) `:719`,
  debug-exception(4) `:859`, null-deref `:981`, vmf-out `:1155`, fault-cap `:1164`,
  unhandled-syscall `:3393`, other-fault `:3646`.
- **`mark_wait_parked!(pi, ip)`** (`:369`) — records a WAKEABLE cooperative wait in
  `wait_parked` and breaks to the gate ONLY at true all-parked deadlock. Called by
  every cooperative-park site (event/array/pipe waits + the server-listener park).

The bespoke `wait_park` / `wait_park_multi` / `pipe_wait_park` / `delay_park`
functions do the reply-cap-steal + re-drive plumbing; each then calls
`mark_wait_parked!`. This IS the unified park mechanism the design aimed at.

### Catalog of every park site

| # | Thread (badge)                     | Trigger (SSN / condition)                                        | Kind          | What it stands in for |
|---|------------------------------------|------------------------------------------------------------------|---------------|-----------------------|
| 1 | any hosted thread                  | unrecoverable fault / unhandled syscall (`park_and_log!`)         | crash-park    | OS fault isolation: one process crash doesn't halt the kernel |
| 2 | smss main (0)                      | `NtRaiseHardError(190)` = `SmpTerminate` (`:3363`)               | terminal-park | smss finished spawning csrss+winlogon; real NT then waits on subsystem handles |
| 3 | svc/lsass/scm/wl listener+worker   | blocking/unserviced server syscall (`:3309`)                    | wait-park     | a server thread reached its RPC/LPC receive loop (blocks forever waiting for a client) |
| 4 | any top-level (2/4/…)              | `NtWaitForSingleObject` on unsignalled event (`wait_park :3467`) | wait-park     | thread blocked on an event; a peer `NtSetEvent` wakes it |
| 5 | any top-level                      | `NtWaitForMultipleObjects` unsignalled (`wait_park_multi :3497`) | wait-park     | rpcrt4 two-thread wait-array handshake |
| 6 | any top-level                      | pipe read/TRANSCEIVE returned STATUS_PENDING (`pipe_wait_park :3533`) | wait-park | npfs pipe read with no data yet; a peer write re-drives it |
| 7 | any                                | `NtDelayExecution` timed sleep (`delay_park :3400`)             | wait-park     | timer-woken sleep (never deadlocks) |
| 8 | winlogon main (4)                  | `UserSetLogonNotifyWindow` (0x127c) after SAS HWND (`:3269`)     | milestone-park| InitializeSAS complete; winlogon enters its SAS message loop (infinite `NtUserGetMessage`) |

### The "special" quiesce break-sites (per-process steady-state predicates)

Beyond the generic all-parked test inside the two helpers, a handful of sites
`break` directly on a **per-process steady-state predicate**. These are NOT
duplicates of each other — each encodes a different terminal condition with
ordering constraints, so they are intentionally left as distinct, heavily-
commented arms:

- **winlogon SAS-window milestone** (`:3289`): park #8 quiesces once
  `WINLOGON_KEY_OPENED && LSA_RPC_SERVER_ACTIVE_SIGNALLED` (winlogon crossed msgina
  GINA init AND lsass signalled its RPC-server-active event), but only if no
  pre-user-shell top-level hosted work remains runnable. Desktop proofs must not
  terminate just because winlogon's queue reached its steady blocking
  `GetMessage`; while `userinit.exe` has not spawned and SCM/service work can still
  run, the gate is deferred to the next real progress or the 45s watchdog dump.
- **winlogon WinMain event-wait** (`:3458`): winlogon's worker parked + its main
  parked on an event, **guarded by `LSA_RPC_SERVER_ACTIVE_SIGNALLED != 0`.** ★ This
  guard is the load-bearing paint-ordering invariant: winlogon `WaitForLsass`
  BEFORE `InitializeSAS → SwitchDesktop → the desktop paint`. If we quiesced while
  LSA was unsignalled we'd stop the loop before lsass's `SetEvent` can wake
  winlogon into `SwitchDesktop` → **the `exec_win32k_desktop_painted` 768/768 spec
  would never paint.** So while unsignalled we fall through to a WAKEABLE `wait_park`
  (never quiesce).
- **winlogon SCM-RPC read-park** (`:3576`): the `scm_server_live` predicate — while
  the SCM server listener is signalled AND running AND not terminated/parked,
  winlogon's SCM read-park is re-drivable (don't quiesce); once the listener is
  gone it's terminal → quiesce.
- **winlogon post-OpenSCManager crash** (`:972`), **SCM listener exit while
  winlogon read-parked** (`:1676`), **server-listener steady state** (`:3341`) —
  each a distinct terminal condition, all gated on the same
  `LSA_RPC_SERVER_ACTIVE_SIGNALLED` steady-state flag so they never fire during
  live bring-up.
- **45s wall-clock progress watchdog** (`:390`): the backstop — if no
  load/fill/event/paint happens for 45 s of wall-clock (TCG is slow: ~1–2 loop
  iters/sec), forward progress is impossible → quiesce. Catches any missed edge.

### Why this is documented, not further unified

The two park HELPERS (`park_and_log!`, `mark_wait_parked!`) already ARE the single
consolidated mechanism; every generic park routes through them. The residual
direct-`break` sites are heterogeneous per-process steady-state predicates whose
ordering (especially the `LSA_RPC_SERVER_ACTIVE_SIGNALLED` paint guard) is
individually load-bearing. Collapsing them behind one predicate would risk the
exact quiesce-ordering / paint-timing regressions this contract protects, for
marginal tidiness. This catalog IS the consolidation: the mechanism is now legible
in one place.

---

## 2. The evidenced stall (boot log `/tmp/boot_fix2.log`)

Exact timeline (line numbers in that log):

```
2727 [svc-listener] multiplex event #0 label=0x2 m1=0x0 (N-threads sub-select: pi 3 listener)
2728 [svc-listener] blocking server syscall SSN=... -> PARK thread (reached its RPC receive loop / unserviced); boot continues
...
2740 [nt-create-file-frontier] pi=2 ... name="\??\pipe\ntsvcs"      (winlogon opens the pipe)
2741 [nt-create-file-winlogon] status=0x0 info=1                    (open OK)
2743 [fsd-data-result] major=4 length=72 status=0x0 info=72         (winlogon WRITE 72 bytes OK -> npfs)
2745 [fsd-data-result] major=3 length=16 status=0x103 info=0        (winlogon READ -> STATUS_PENDING, no data)
2749 [bp-diag] int3 rva=0x5882 ...
2750 [bp-diag] EXCEPTION_RECORD code=0x6be ...                      (RPC_X_BAD_STUB_DATA)
...  [parked] pi=2 badge=4 ... -> PARK process (unrecoverable)
```

- **Client thread:** winlogon main (badge 4, pi 2). It writes the 72-byte
  `RROpenSCManagerW` request PDU into `\pipe\ntsvcs` (delivered to npfs OK), then
  reads the reply → npfs returns **STATUS_PENDING** (no reply queued) → rpcrt4
  sees an empty/garbage receive buffer → raises `0x6be` and the process parks.
- **Server thread:** services' SCM listener (badge 7, pi 3). It ran event #0 and
  then **PARKED at its "blocking server syscall"** — the
  `service_sec_image.rs:2990-3005` arm: when a listener thread makes a syscall the
  loop can't service/fake (its RPC-receive loop syscall — `NtFsControlFile
  FSCTL_PIPE_LISTEN` / `NtReplyWaitReceivePort` / `NtReadFile`), the loop does
  `recv WITHOUT replying` → the listener's seL4 thread stays blocked forever.

### Why the listener never dispatches — the root cause

It is **(c) + a data-plane gap**, not (a) or (b):

- Not (a): the listener's faults/syscalls **are** selected by the loop (it printed
  `multiplex event #0`).
- The listener reaches its RPC receive/listen syscall **before winlogon ever
  connects** (line 2728 fires before 2740). At that instant npfs has no client and
  no data, so a real `FSCTL_PIPE_LISTEN`/`NtReadFile` returns **STATUS_PENDING**.
  The current loop does not know how to hold a server thread on a pending pipe
  receive and **re-drive it when the client later writes** — so it takes the
  shortcut `blocking server syscall -> PARK thread` and drops the listener.
- Consequently, when winlogon writes at line 2743, **there is no live server-side
  reader** and **no re-drive of the parked listener's pending read.** winlogon's
  own read (2745) also goes PENDING and is likewise never re-driven → `0x6be`.

**The gap = pipe-pending-read re-drive across threads.** A `STATUS_PENDING`
pipe read/receive must (i) leave the requesting thread cooperatively parked
(reply withheld, exactly like an event wait), and (ii) be **completed/re-driven
when the peer writes matching data to the other end of the same npfs pipe
instance**, at which point the loop replies to the parked reader with the bytes.
npfs already queues the write data and pairs the ends by name; the executive is
missing the "peer write → complete the peer's pending read → wake that thread"
edge. Today `io_signal_event` only signals an *event object* on a completed
(non-pending) I/O (`exec_handler.rs:3960,4070`); it does nothing for a read that
returned PENDING.

**Corroborating detail (independent trace).** The live pipe path is a fully
*synchronous* IRP RPC: `npfs_dispatch_irp` (`driver_launch.rs:1492`) does one
`ep_send(FSD_DISPATCH_LABEL)`, drives npfs to re-park, and reads back the result —
**one caller syscall == one complete IRP round-trip.** Real npfs on an empty
blocking read *correctly* queues the read as a pending ReadEntry and returns
STATUS_PENDING (`references/reactos/drivers/filesystems/npfs/read.c:126-149`); the
executive stashes the IRP in `PENDING_IRPS` (`driver_launch.rs:969-981`) and
`s_io_complete_request` (`:328-352`) reclaims it when a later peer write completes
it *inside npfs* — **but nothing on the caller side is parked or resumed.** The
`0x103` return only means "don't copy / don't signal the completion event"
(`exec_handler.rs:4054,4068`); the status is written to the IOSB and returned
*directly to the reader's syscall*, and the reader is never resumed with the bytes
when a writer arrives. The genuine block-then-wake machinery
(`main.rs:854-933`, `WAITER_EVENT_IDX`/`WAITER_REPLY_CAP` +
`NtSetEvent → send_on_reply(stolen_cap, WAIT_0)`) is keyed **exclusively on an
obj_ns event index** — there is **no pipe-handle/file-id-keyed waiter and no wake
trigger from a pipe write.** (Note: `crates/nt-io-manager/src/pipe.rs` is a
host-tested passive NPFS model with no wait/wake logic and is NOT on the live path;
the live path is the real `npfs.sys` binary.)

---

## 3. Design: minimal-first — pipe-pending completion, not a multiplex rewrite

The multiplex itself needs **no redesign**. The minimal change is to make a
pending pipe receive a first-class cooperative park (like an event wait) and to
re-drive it on the peer write. Concretely:

### 3a. Park a pending pipe receive (both client and server sides)

When `NtReadFile` / `NtFsControlFile(FSCTL_PIPE_TRANSCEIVE)` /
`NtFsControlFile(FSCTL_PIPE_LISTEN)` on a tracked npfs pipe handle returns
STATUS_PENDING for the **current thread** (any badge — svc listener OR winlogon
main), record a **PipeWaiter**: `{ badge, pi, tid, npfs_file_id, buffer_va,
buffer_len, iosb_va, reply_cap }` and **withhold the reply** (park the thread),
reusing the existing wait-park machinery (`park_wait_event`/reply-cap park). This
REPLACES the `blocking server syscall -> PARK (drop)` shortcut for pipe receives
on the listener path (`service_sec_image.rs:2997-3005`), so the listener parks
*recoverably* (re-drivable) instead of being abandoned.

### 3b. Re-drive on peer write

On `NtWriteFile` to a tracked pipe handle (after npfs queues the bytes), look up
any **PipeWaiter blocked on the PEER npfs file-id of the same pipe instance**.
npfs already pairs the two ends and holds the queued data, so re-issue that
waiter's read against npfs (`npfs_route_raw(IRP_MJ_READ, peer_fid, …)`), copy the
bytes into the waiter's buffer/IOSB (cross-AS via the waiter's `pi`), and
**reply to the parked waiter's reply cap** so its seL4 thread wakes with
STATUS_SUCCESS + the data. This is the same shape as `NtSetEvent -> WOKE parked
waiter`, generalized to pipe data. Do it symmetrically for
`FSCTL_PIPE_LISTEN`/`TRANSCEIVE` so the server's listen wakes on the client
connect/write.

### 3c. Selection over all threads is already correct

No change: the loop already receives on the one `fault_ep`, and both the client
(badge 4) and the listener (badge 7) already arrive there. The only new thing is a
**PipeWaiter table** (a small fixed-capacity static, like `PENDING_IRPS`) and the
write→peer-read completion edge, plus routing the listener's pending receive into
it instead of the drop-park.

### Why this is minimal and correct (not a fake)

- Both processes keep running the **real rpcrt4.dll** over the **real npfs pipe**;
  we only schedule the real reads to complete. No hand-rolled RPC.
- It reuses the existing reply-cap park + wake mechanism and the existing npfs
  routing and `PENDING_IRPS`/`IoCompleteRequest` graph.
- It generalizes: it unblocks **every** multi-threaded pipe server (services' SCM
  listener now, lsass' LSA thread, csrss) — the same edge serves all of them.

### Follow-ups (only if evidence demands after 3a/3b land)

- If the listener's server receive is `NtReplyWaitReceivePort`/an ALPC/LPC receive
  rather than a raw `NtReadFile` on the pipe, route it through the same
  PipeWaiter edge keyed by the connection instead of raw pipe fid.
- npfs message-mode framing (`FILE_PIPE_MESSAGE_TYPE`, set at create,
  `driver_launch.rs:918`) — ensure a single 72-byte write is delivered as one
  message read (npfs handles this; verify the completed length == 72).

---

## 4. Honest depth assessment — is real MSRPC NDR servicing needed?

**Most likely: NO extra MSRPC NDR code in the executive.** Both ends run the real
`rpcrt4.dll` (client marshals `RROpenSCManagerW`, server's svcctl stub
unmarshals + dispatches + marshals the reply). The executive's job is to be the
**transport** — deliver the client's request bytes to the server's pending read
and the server's reply bytes to the client's pending read. Once 3a/3b re-drive the
reads with the real bytes, the real svcctl NDR on both sides does the rest.

**Risks that could add a batch:**
1. **MSRPC connection-oriented bind sequence.** Before `RROpenSCManagerW`, MSRPC
   does a `bind`/`bind_ack` PDU exchange over the pipe. If the client's first
   72-byte write is the bind (the prefix `0x05 0x00 0x0b 0x03` in the log =
   MSRPC version 5.0, PTYPE 0x0b = **bind**), the server must read it, and rpcrt4
   auto-generates the `bind_ack` — still just transport, but it's a
   **multi-round-trip** (bind→bind_ack, then request→response), so the re-drive
   edge must survive several read/write cycles, not one. The PipeWaiter table must
   support re-parking after each reply. (The log confirms: the 72-byte write is
   PTYPE 0x0b bind, not the request yet — so at minimum bind + request = 2 round
   trips.)
2. **Server-side listen/accept semantics.** The listener must have actually posted
   its `FSCTL_PIPE_LISTEN` and a follow-up read; if it parked at a *different*
   syscall (e.g. it hadn't reached the read yet), we must let it run PAST the
   listen to its first read before parking it — i.e. service the listen
   (return the connect) rather than drop-park it.
3. **Message vs byte mode / partial reads.** rpcrt4 may read a header then the
   body (two reads per PDU). The re-drive must handle a read smaller than the
   queued message.

**Batch estimate to the paint:**
- **Batch 33:** PipeWaiter table + park-pending-pipe-receive + peer-write re-drive
  (3a/3b). Get the bind→bind_ack round trip flowing (listener reads the bind,
  rpcrt4 replies bind_ack, winlogon reads it).
- **Batch 34:** carry it through the `RROpenSCManagerW` request→response round trip
  (re-park after bind_ack, re-drive on the request write, deliver the response).
  `OpenSCManager` returns a real SC handle → winlogon proceeds past the SCM wall.
- **Batch 35 (likely):** winlogon's next SCM calls in its login flow (e.g.
  `OpenService`/`StartService` or a `QueryServiceStatus`) reuse the SAME edge —
  probably no new mechanism, but 1 batch of shaking out the login-flow calls that
  gate `SwitchDesktop`.
- **Paint:** once winlogon's login flow passes the SCM gate, its natural
  `NtUserSwitchDesktop → co_IntShowDesktop → IntPaintDesktop` reconverges the
  768/768 `0x003a6ea5` paint (the gate is already wired, `service_sec_image.rs:2886`).

**Realistic: 2–4 batches**, with the risk concentrated in the MSRPC
multi-round-trip (bind then request) rather than in thread scheduling. If the
bind/request turns out to be a clean single request→response after all, it's 2.

---

## Recommended plan

1. **Batch 33 (this design's core):** add the `PipeWaiter` table + park-on-pending
   + peer-write-re-drive edge; replace the listener drop-park for pipe receives.
   Verify the bind→bind_ack round trip in the boot log
   (`[fsd-peer-complete]` on both fids, no `0x6be`).
2. **Batch 34:** carry the RROpenSCManagerW request→response; confirm winlogon gets
   a real SC handle.
3. **Re-check** whether winlogon's login flow reaches `SwitchDesktop`; if a further
   SCM call gates it, batch 35 reuses the same edge.

No multiplex rewrite. No fake RPC. The listener thread already runs — it just
needs its pending pipe reads to complete when the peer writes.
