//! Executor-local context: the ambient state of one thread running executive code.
//!
//! Each field is read without naming an owner ("the IPC buffer", "the hosted Call being
//! served"), which is only sound while one thread runs executive code. Stage 1 of issue #382
//! adds passive executor TCBs, and each then needs a private copy of exactly this state.
//!
//! There is one executor today, the root TCB, and therefore one block. [`local`] is the single
//! place that changes when an executor gets its own: the block's address is then published
//! through the TCB's FS base and read back here. Resolve [`local`] at each use. The reference
//! belongs to the calling executor and must not be stored in shared state.
//!
//! The block is an ordinary image static, with the same mapping as the statics it replaces:
//! writable in the root executive and visible read-only, as root's values, to spawned components
//! that share the image. State a spawned component must write does not belong here.
//!
//! A block is built only here: root's static by [`ExecutorLocal::root`], every other executor's
//! by [`ExecutorLocal::member`] from a [`MemberSeed`] that names each seeded input (#382 step
//! 2a). A private field keeps a struct literal out of every other module, so a member without
//! its IPC buffer, its client or root's parked-turn signals cannot be written down.

use core::num::NonZeroU64;
use core::ops::Deref;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering};

pub(crate) const RECEIVE_TRACE_DEPTH: usize = 8;

/// Diagnostic-only stack of entered shared receives. The route is published last and cleared
/// first, so a sampled frame never claims authority over a Reply or provider continuation.
pub(crate) struct ReceiveTraceFrame {
    pub(crate) route: AtomicU64,
    pub(crate) tcb: AtomicU64,
    pub(crate) reply: AtomicU64,
}

impl ReceiveTraceFrame {
    const fn new() -> Self {
        Self {
            route: AtomicU64::new(0),
            tcb: AtomicU64::new(0),
            reply: AtomicU64::new(0),
        }
    }
}

/// Fields are atomics so the block is `Sync` without `unsafe`. Exactly one executor runs at a
/// time, and each call site keeps the ordering it used before the state moved here.
#[repr(C)]
pub(crate) struct ExecutorLocal {
    /// `%fs:0` holds this exact block's stable address. Install before publishing the block as
    /// a TCB's FS base; retain a worker's boxed block until that physical TCB is retired.
    pub(crate) self_anchor: AtomicPtr<ExecutorLocal>,
    /// VA of this executor's seL4 IPC buffer. Message registers 4 and above, and the extra-cap
    /// words of an invocation, are staged here. A member's is seeded at construction; root's is
    /// zero only until boot publishes the BootInfo address ([`publish_root_ipc_buffer`]).
    pub(crate) ipc_buffer: AtomicU64,
    /// Reply object slot that identifies the hosted Call currently delivered to this executor.
    /// Zero means no hosted Call is delivered.
    ///
    /// The kernel has a single per-TCB `reply_to` stash that `finish_call` overwrites with the
    /// latest caller, so each caller is bound to its own `Cap::Reply` (receive with r12, then
    /// send on that cap). That resumes exactly the intended caller when a provider faults in the
    /// middle of another caller's syscall. Shared ingress owns the component Replies and rotates
    /// them independently of this slot.
    pub(crate) reply_main_slot: AtomicU64,
    /// Live `ComponentSchedulerScope` guards on this executor's stack. Nonzero means the
    /// executor is inside a retained component invocation.
    pub(crate) scheduler_depth: AtomicU64,
    /// Live shared pump receives on this executor's stack. Above one, the innermost receive
    /// was entered inside another pump's receive, which keeps the root off its own boundary.
    pub(crate) receive_depth: AtomicU64,
    /// Read-only evidence of the actual LIFO receive chain, bounded independently of depth.
    pub(crate) receive_trace: [ReceiveTraceFrame; RECEIVE_TRACE_DEPTH],
    /// Bounded NtUserRegisterHotKey diagnostics emitted by this executor.
    pub(crate) hotkey_registration_traces: AtomicU64,
    /// Bounded fatal dialog text receipts from this executor's Win32k input capture.
    pub(crate) fatal_dialog_text_receipts: AtomicU64,
    /// Sampled no-effect win32k Busy handback receipts from this executor.
    pub(crate) win32k_preentry_busy_receipts: AtomicU64,
    /// Bounded left-button messages published to any GUI client's message loop.
    pub(crate) gui_mouse_message_traces: AtomicU64,
    /// Bounded Explorer focus and caret syscall observations for this executor.
    pub(crate) explorer_focus_call_traces: AtomicU64,
    pub(crate) explorer_char_dispatch_traces: AtomicU64,
    /// Index of the hosted process whose event this executor is serving. Client copy-in and
    /// copy-out resolve user addresses against this process. The service loop sets it, with
    /// [`Self::scratch_base`], at the top of each iteration. A redrive that completes another
    /// thread's parked work switches both to that thread's process and restores them afterwards.
    pub(crate) client_pi: AtomicU64,
    /// Base of that process's demand scratch window: the executive VA range where its frames are
    /// aliased for a copy. It always belongs to the process named by [`Self::client_pi`].
    pub(crate) scratch_base: AtomicU64,
    /// This executor's rewindable allocation lane.
    pub(crate) transient: TransientLane,
    /// What the service loop's parked-turn owner publishes for readers without its state. One
    /// set for every executor: a member reads root's fences, never an empty copy of its own.
    pub(crate) parked_turns: &'static ParkedTurnSignals,
    /// Where root's signals live, so the executive keeps one static. Every block has the slot;
    /// only root's is ever named, and only through `parked_turns` and the publisher.
    parked_turn_storage: ParkedTurnSignals,
    /// The root turn this executor runs and may park, set by a pool member's worker loop for
    /// the turn's duration (#382 step 2c). Root's stays null: root never parks. Opaque here
    /// because the block is also built by host tests without the native turn types; the
    /// native connect turn alone stores and reads it.
    pub(crate) turn_park: AtomicPtr<()>,
    /// Root's count of driver-turn pool members released back to idle by an exact terminal
    /// (#382 T3). A turn waiting for an admissible member compares it in its wake record.
    /// Members never write theirs.
    pub(crate) member_releases: AtomicU64,
    /// Built only in this module.
    _sealed: Sealed,
}

/// The private witness that a block came from [`ExecutorLocal::root`] or
/// [`ExecutorLocal::member`].
struct Sealed;

/// The hosted process an executor's client copies resolve against, and its scratch window.
/// Process index zero is a real process, so the pair is always named, never defaulted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ClientContext {
    pub(crate) pi: u64,
    pub(crate) scratch_base: u64,
}

impl ClientContext {
    /// Before the first event is admitted, boot work addresses the first hosted process.
    pub(crate) const BOOT: Self = Self {
        pi: 0,
        scratch_base: crate::SMSS_SCRATCH_BASE,
    };
}

/// Everything a non-root executor's block is seeded with. Each field must be named: there is
/// no default, and the IPC buffer cannot be zero.
pub(crate) struct MemberSeed {
    /// The VA this executor's TCB is given as its IPC buffer.
    pub(crate) ipc_buffer: NonZeroU64,
    /// Its rewindable allocation lane.
    pub(crate) transient: TransientLane,
    /// The client it starts serving; each turn installs its own.
    pub(crate) client: ClientContext,
}

/// The one set of parked-turn signals, in root's block. Only root's service-loop owner writes
/// them.
fn root_parked_turn_signals() -> &'static ParkedTurnSignals {
    &ROOT_EXECUTOR_LOCAL.parked_turn_storage
}

/// What the service loop's parked-turn owner (`service_sec_image::parked_turns::ParkedTurns`)
/// publishes for readers outside the service loop. There is one set, a root static, and every
/// executor's block holds it as this read-only view: the fields are private and only getters
/// are visible, so a block cannot write a fence. Writes go only through
/// [`ParkedTurnPublisher`], which only `executor/parked_turns.rs` names.
///
/// Concurrency (#382 step 2a): every word is an atomic, and executive code runs on one executor
/// at a time. A pool member or typed worker is a passive TCB that runs only on the scheduling
/// context root donates through its private Call, while root is blocked in that Call until the
/// member's exact yield or terminal returns the run token (`ExecutorTable::resume` and
/// `accept_yield`). A fault supervisor has its own scheduling context but reads only its entry
/// arguments, never this set. Writers, all on the executor holding the run token:
/// - `add_device_exclusive`, `queued_callback_exclusive`, `queued_callback_admitted`: root's
///   service-loop owner only.
/// - `add_device_owner_drive`: the batch drive in progress (`StartAdmissionDrive`), saved and
///   restored LIFO around each drive.
/// - `start_deferred`: set by `start_device_admission` in a batch drive, cleared by root's
///   service loop.
///
/// Batch drives run only on root today. Defined here, as plain atomics, so this block stays
/// self-contained for its host layout test.
pub(crate) struct ParkedTurnSignals {
    add_device_exclusive: AtomicBool,
    queued_callback_exclusive: AtomicBool,
    /// Calls a parked queued-callback turn admitted, saturating. A receipt, not authority.
    queued_callback_admitted: AtomicU64,
    /// The batch drive in progress is the flat-root AddDevice phase's, which drives only the
    /// turn owner's batch. Saved and restored around every batch drive, so a nested drive
    /// never inherits it.
    add_device_owner_drive: AtomicBool,
    /// A StartDevice was deferred behind the AddDevice turn and is due once it is released.
    start_deferred: AtomicBool,
}

impl ParkedTurnSignals {
    pub(crate) const fn new() -> Self {
        Self {
            add_device_exclusive: AtomicBool::new(false),
            queued_callback_exclusive: AtomicBool::new(false),
            queued_callback_admitted: AtomicU64::new(0),
            add_device_owner_drive: AtomicBool::new(false),
            start_deferred: AtomicBool::new(false),
        }
    }

    pub(crate) fn add_device_exclusive(&self) -> bool {
        self.add_device_exclusive.load(Ordering::Acquire)
    }

    pub(crate) fn queued_callback_exclusive(&self) -> bool {
        self.queued_callback_exclusive.load(Ordering::Acquire)
    }

    pub(crate) fn queued_callback_admitted(&self) -> u64 {
        self.queued_callback_admitted.load(Ordering::Relaxed)
    }

    pub(crate) fn add_device_owner_drive(&self) -> bool {
        self.add_device_owner_drive.load(Ordering::Acquire)
    }

    pub(crate) fn start_deferred(&self) -> bool {
        self.start_deferred.load(Ordering::Acquire)
    }
}

/// The only writer of the parked-turn signals. See [`ParkedTurnSignals`] for who holds it.
pub(crate) struct ParkedTurnPublisher(&'static ParkedTurnSignals);

impl ParkedTurnPublisher {
    /// Root's writer. Only root holds a [`RootSchedulingWitness`], so no other executor can
    /// write a signal: a member reads root's fences, never sets them (#382 step 2c).
    pub(crate) fn for_root(_root: &RootSchedulingWitness) -> Self {
        Self(root_parked_turn_signals())
    }

    pub(crate) fn set_add_device_exclusive(&self, exclusive: bool) {
        self.0
            .add_device_exclusive
            .store(exclusive, Ordering::Release);
    }

    pub(crate) fn set_queued_callback_exclusive(&self, exclusive: bool) {
        self.0
            .queued_callback_exclusive
            .store(exclusive, Ordering::Release);
    }

    /// Count one admitted Call, saturating, and return the new total.
    pub(crate) fn note_queued_callback_admitted(&self) -> u64 {
        let admitted = self
            .0
            .queued_callback_admitted
            .load(Ordering::Relaxed)
            .saturating_add(1);
        self.0
            .queued_callback_admitted
            .store(admitted, Ordering::Relaxed);
        admitted
    }

    /// Enter a batch drive's standing; returns the enclosing drive's.
    pub(crate) fn swap_add_device_owner_drive(&self, turn_owner: bool) -> bool {
        self.0
            .add_device_owner_drive
            .swap(turn_owner, Ordering::AcqRel)
    }

    pub(crate) fn restore_add_device_owner_drive(&self, enclosing: bool) {
        self.0
            .add_device_owner_drive
            .store(enclosing, Ordering::Release);
    }

    pub(crate) fn defer_start(&self) {
        self.0.start_deferred.store(true, Ordering::Release);
    }

    /// Consume a deferred START's wake.
    pub(crate) fn take_start_deferred(&self) -> bool {
        self.0.start_deferred.swap(false, Ordering::AcqRel)
    }
}

/// Proof that root's executor is the one running. Root's block is selected only on root's TCB,
/// so the block the running thread resolves is root's exactly when root runs; while a member
/// runs a turn, root is blocked in its Call and holds no witness. It is built only here, is
/// neither `Clone` nor `Copy`, and is neither `Send` nor `Sync`, so it cannot be kept in a static
/// for another executor to find.
///
/// Why block identity rather than root's `RunToken`: the token is the table-level proof of the
/// same fact (root holds it exactly while no executor runs), but natively it lives inside the
/// worker owner, which the pool borrows `&mut` for the whole of a turn. Reading it from code
/// running on a member during that turn would alias that borrow. Only root's TCB selects root's
/// block, so the block the running thread resolves states the same fact without the alias.
pub(crate) struct RootSchedulingWitness {
    _sealed: Sealed,
    _this_thread: core::marker::PhantomData<*const ()>,
}

/// Root's witness, or `None` on any other executor: a pool member, a typed worker or a fault
/// supervisor.
pub(crate) fn root_scheduling_witness() -> Option<RootSchedulingWitness> {
    scheduling_witness_on(local())
}

fn scheduling_witness_on(block: &ExecutorLocal) -> Option<RootSchedulingWitness> {
    core::ptr::eq(block, &ROOT_EXECUTOR_LOCAL).then_some(RootSchedulingWitness {
        _sealed: Sealed,
        _this_thread: core::marker::PhantomData,
    })
}

/// The witness a member's block would get, for the host tests: none.
#[cfg(test)]
pub(crate) fn scheduling_witness_for_test(block: &ExecutorLocal) -> bool {
    scheduling_witness_on(block).is_some()
}

/// An executor's rewindable allocation lane: the arena the allocator routes to while a
/// `TransientAllocScope` guard is live on that executor's stack.
///
/// Scopes rewind the mark in LIFO order, which holds only for the guards of one stack, so the
/// mark and the scope depth belong to the executor and not to the heap. Only the root executive
/// has lanes; the allocator checks that before it reads this state. The root TCB's lane is the
/// transient reservation at the top of the root heap. A worker's lane is its own range, fixed
/// when its block is built, so two executors' scopes never carve the same bytes.
pub(crate) struct TransientLane {
    /// End of this lane's range. Zero selects the root heap's transient reservation, whose
    /// bounds only the allocator knows.
    top: usize,
    /// Bytes in this lane's range; unused while [`Self::top`] is zero.
    capacity: usize,
    /// Bytes consumed downward from the top of the lane: the rewind mark.
    pub(crate) used: AtomicUsize,
    /// Live transient scopes on this executor's stack. Zero routes allocations to the durable
    /// heap, which is also how a durable scope suspends an outer transient one.
    pub(crate) depth: AtomicUsize,
    /// Peak of [`Self::used`], reported by the heap census.
    pub(crate) high_water: AtomicUsize,
}

/// A transient block that does not fit below the lane's rewind mark.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TransientShortfall {
    pub(crate) used: usize,
    /// The block's start would be below address zero, not merely below the lane.
    pub(crate) overflow: bool,
    pub(crate) capacity: usize,
}

impl TransientLane {
    /// The root TCB's lane: the root heap's transient reservation.
    pub(crate) const fn root() -> Self {
        Self::with_range(0, 0)
    }

    /// A worker's lane over `[top - capacity, top)`.
    pub(crate) const fn private(top: usize, capacity: usize) -> Self {
        assert!(top != 0 && capacity <= top);
        Self::with_range(top, capacity)
    }

    const fn with_range(top: usize, capacity: usize) -> Self {
        Self {
            top,
            capacity,
            used: AtomicUsize::new(0),
            depth: AtomicUsize::new(0),
            high_water: AtomicUsize::new(0),
        }
    }

    /// `[start, top)` of this lane, given the root reservation's end and size.
    pub(crate) fn bounds(&self, root_top: usize, root_capacity: usize) -> (usize, usize) {
        if self.top == 0 {
            (root_top - root_capacity, root_top)
        } else {
            (self.top - self.capacity, self.top)
        }
    }

    /// Carve `size` bytes below the rewind mark, aligned down to `align`, and move the mark
    /// and peak. A block that would cross the lane's start changes nothing.
    pub(crate) fn carve(
        &self,
        root_top: usize,
        root_capacity: usize,
        size: usize,
        align: usize,
    ) -> Result<usize, TransientShortfall> {
        let (start, top) = self.bounds(root_top, root_capacity);
        let used = self.used.load(Ordering::Relaxed);
        let capacity = top - start;
        let shortfall = |overflow| TransientShortfall {
            used,
            overflow,
            capacity,
        };
        let Some(unrounded) = top.saturating_sub(used).checked_sub(size) else {
            return Err(shortfall(true));
        };
        let block = unrounded & !(align - 1);
        if block < start {
            return Err(shortfall(false));
        }
        let consumed = top - block;
        self.used.store(consumed, Ordering::Relaxed);
        if consumed > self.high_water.load(Ordering::Relaxed) {
            self.high_water.store(consumed, Ordering::Relaxed);
        }
        Ok(block)
    }
}

impl ExecutorLocal {
    /// Root's block, the only one whose IPC buffer is published after construction.
    const fn root() -> Self {
        Self::seeded(0, TransientLane::root(), ClientContext::BOOT)
    }

    /// Every other executor's block: a pool member, a typed worker, a fault supervisor.
    pub(crate) const fn member(seed: MemberSeed) -> Self {
        Self::seeded(seed.ipc_buffer.get(), seed.transient, seed.client)
    }

    /// A second root-shaped block for the FS probe, which selects it on root's own TCB before
    /// boot publishes anything, so it is seeded exactly as root's block is.
    #[cfg(feature = "executor-local-fs-probe")]
    pub(crate) const fn fs_probe() -> Self {
        Self::root()
    }

    const fn seeded(ipc_buffer: u64, transient: TransientLane, client: ClientContext) -> Self {
        Self {
            self_anchor: AtomicPtr::new(core::ptr::null_mut()),
            ipc_buffer: AtomicU64::new(ipc_buffer),
            reply_main_slot: AtomicU64::new(0),
            scheduler_depth: AtomicU64::new(0),
            receive_depth: AtomicU64::new(0),
            receive_trace: [const { ReceiveTraceFrame::new() }; RECEIVE_TRACE_DEPTH],
            hotkey_registration_traces: AtomicU64::new(0),
            fatal_dialog_text_receipts: AtomicU64::new(0),
            win32k_preentry_busy_receipts: AtomicU64::new(0),
            gui_mouse_message_traces: AtomicU64::new(0),
            explorer_focus_call_traces: AtomicU64::new(0),
            explorer_char_dispatch_traces: AtomicU64::new(0),
            client_pi: AtomicU64::new(client.pi),
            scratch_base: AtomicU64::new(client.scratch_base),
            transient,
            parked_turns: &ROOT_EXECUTOR_LOCAL.parked_turn_storage,
            parked_turn_storage: ParkedTurnSignals::new(),
            turn_park: AtomicPtr::new(core::ptr::null_mut()),
            member_releases: AtomicU64::new(0),
            _sealed: Sealed,
        }
    }

    /// Prepare the first word before a native SetTLSBase invocation can select this block.
    ///
    /// # Safety
    /// This address must remain stable and mapped for the entire lifetime of every TCB that may
    /// select it. Static blocks satisfy this; a worker block must be owned in its stable Box
    /// until exact physical TCB retirement.
    pub(crate) unsafe fn initialize_self_anchor(&self) {
        self.self_anchor
            .store(self as *const Self as *mut Self, Ordering::Release);
    }
}

const _: () = assert!(core::mem::offset_of!(ExecutorLocal, self_anchor) == 0);

/// The root executor's block.
static ROOT_EXECUTOR_LOCAL: ExecutorLocal = ExecutorLocal::root();

/// Publish root's IPC buffer from BootInfo. Only root's block is published after construction.
pub(crate) fn publish_root_ipc_buffer(ipc_buffer: NonZeroU64) {
    ROOT_EXECUTOR_LOCAL
        .ipc_buffer
        .store(ipc_buffer.get(), Ordering::Relaxed);
}

/// Install an executor-local block on the current root TCB. The invocation updates both the
/// live FS base and the TCB's saved base, so context switches preserve the same selection.
#[cfg(feature = "executor-local-fs-probe")]
#[inline]
fn select_current_tcb(block: &'static ExecutorLocal) -> u64 {
    // Root boot CSpace slot 1 is the current root TCB; selector 0 sets FS, leaving GS for TEB.
    unsafe { block.initialize_self_anchor() };
    unsafe { set_owned_tcb_fs_base(1, block as *const ExecutorLocal) }
}

/// Publish an already-owned stable block to the exact TCB capability. The caller records its
/// physical TCB and payload ownership before invoking this native effect. The complete reply
/// MessageInfo is returned, since a successful label with a nonzero payload is not an ACK.
///
/// # Safety
/// `target` must be the caller's retained physical TCB capability, and `base` must stay mapped
/// until that exact TCB is retired. The payload's offset-zero self anchor must already be set.
#[cfg(feature = "executor-local-fs-probe")]
pub(crate) unsafe fn set_owned_tcb_fs_base(target: u64, base: *const ExecutorLocal) -> u64 {
    let reply: u64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inout("rdx") crate::SYS_CALL as u64 => _,
            inout("rdi") target => _,
            inout("rsi") crate::LBL_TCB_SET_TLS_BASE << 12 => reply,
            inout("r10") base as u64 => _,
            inout("r8") 0u64 => _,
            inout("r9") 0u64 => _,
            in("r12") 0u64,
            in("r13") 0u64,
            lateout("r15") _,
            lateout("rax") _,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    reply
}

#[cfg(feature = "executor-local-fs-probe")]
pub(crate) fn install_root() -> bool {
    select_current_tcb(&ROOT_EXECUTOR_LOCAL) == 0
}

#[cfg(feature = "executor-local-fs-probe")]
pub(crate) fn probe_fs_selection(other: &'static ExecutorLocal) -> bool {
    let select_reply = select_current_tcb(other);
    let other_seen = if select_reply == 0 {
        local() as *const ExecutorLocal as u64
    } else {
        0
    };
    // Restore the root TCB before any result handling, including a failed selection.
    let restore_reply = select_current_tcb(&ROOT_EXECUTOR_LOCAL);
    let root_seen = if restore_reply == 0 {
        local() as *const ExecutorLocal as u64
    } else {
        0
    };
    crate::print_str(b"[executor-local-fs-probe] select-reply=");
    crate::print_hex_u64(select_reply);
    crate::print_str(b" other-seen=");
    crate::print_hex_u64(other_seen);
    crate::print_str(b" other-expected=");
    crate::print_hex_u64(other as *const ExecutorLocal as u64);
    crate::print_str(b" restore-reply=");
    crate::print_hex_u64(restore_reply);
    crate::print_str(b" root-seen=");
    crate::print_hex_u64(root_seen);
    crate::print_str(b" root-expected=");
    crate::print_hex_u64(&ROOT_EXECUTOR_LOCAL as *const ExecutorLocal as u64);
    crate::print_str(b"\n");
    select_reply == 0
        && other_seen == other as *const ExecutorLocal as u64
        && restore_reply == 0
        && root_seen == &ROOT_EXECUTOR_LOCAL as *const ExecutorLocal as u64
}

/// The calling executor's block.
#[inline(always)]
pub(crate) fn local() -> &'static ExecutorLocal {
    #[cfg(feature = "executor-local-fs-probe")]
    {
        let selected: *const ExecutorLocal;
        unsafe {
            core::arch::asm!(
                "mov {}, qword ptr fs:[0]",
                out(reg) selected,
                options(nostack, preserves_flags),
            );
        }
        if selected.is_null() {
            crate::print_str(b"[executor-local] missing FS self anchor; parking executor\n");
            crate::park();
        }
        // The native SetTLSBase ACK and retained static/boxed owner keep this address live.
        return unsafe { &*selected };
    }
    #[cfg(not(feature = "executor-local-fs-probe"))]
    {
        &ROOT_EXECUTOR_LOCAL
    }
}

/// Old-path name for [`ExecutorLocal::reply_main_slot`]. The crate root re-exports it so the
/// service loop and syscall handlers compile unchanged until the loop hoist ports them. Every
/// use still resolves the calling executor's block. New code names the field through [`local`].
pub(crate) struct ReplyMainSlot;

impl Deref for ReplyMainSlot {
    type Target = AtomicU64;

    #[inline(always)]
    fn deref(&self) -> &AtomicU64 {
        &local().reply_main_slot
    }
}

pub(crate) const REPLY_MAIN_SLOT: ReplyMainSlot = ReplyMainSlot;

#[cfg(test)]
mod tests {
    use super::*;

    fn member(transient: TransientLane) -> ExecutorLocal {
        ExecutorLocal::member(MemberSeed {
            ipc_buffer: NonZeroU64::new(0x4000_1000).unwrap(),
            transient,
            client: ClientContext::BOOT,
        })
    }

    #[test]
    fn root_and_boxed_probe_place_distinct_self_pointers_at_fs_offset_zero() {
        assert_eq!(core::mem::offset_of!(ExecutorLocal, self_anchor), 0);
        assert_eq!(
            core::mem::size_of::<AtomicPtr<ExecutorLocal>>(),
            core::mem::size_of::<usize>()
        );
        let probe = Box::new(member(TransientLane::root()));
        unsafe {
            ROOT_EXECUTOR_LOCAL.initialize_self_anchor();
            probe.initialize_self_anchor();
        }
        let root = &ROOT_EXECUTOR_LOCAL as *const ExecutorLocal as *mut ExecutorLocal;
        let probe_address = &*probe as *const ExecutorLocal as *mut ExecutorLocal;
        assert_eq!(
            ROOT_EXECUTOR_LOCAL.self_anchor.load(Ordering::Acquire),
            root
        );
        assert_eq!(probe.self_anchor.load(Ordering::Acquire), probe_address);
        assert_ne!(root, probe_address);
    }

    /// Two worker blocks over adjacent ranges, as two driver-turn executor cells are.
    #[test]
    fn two_worker_blocks_keep_disjoint_transient_lanes() {
        const LANE: usize = 0x1000;
        const ROOT_TOP: usize = 0x10_0000;
        let first = Box::new(member(TransientLane::private(0x8000, LANE)));
        let second = Box::new(member(TransientLane::private(0x8000 + LANE, LANE)));
        let (first_lane, second_lane) = (&first.transient, &second.transient);
        assert_eq!(first_lane.bounds(ROOT_TOP, LANE), (0x7000, 0x8000));
        assert_eq!(second_lane.bounds(ROOT_TOP, LANE), (0x8000, 0x9000));
        let a = first_lane.carve(ROOT_TOP, LANE, 0x100, 16).unwrap();
        let b = second_lane.carve(ROOT_TOP, LANE, 0x100, 16).unwrap();
        assert_eq!(
            (a, b),
            (0x7f00, 0x8f00),
            "each lane carves from its own top"
        );
        // Filling one lane neither spills into nor moves the other's mark.
        assert_eq!(first_lane.carve(ROOT_TOP, LANE, 0xf00, 16), Ok(0x7000));
        let refused = first_lane.carve(ROOT_TOP, LANE, 16, 16).unwrap_err();
        assert_eq!(
            refused,
            TransientShortfall {
                used: LANE,
                overflow: false,
                capacity: LANE
            }
        );
        assert_eq!(second_lane.used.load(Ordering::Relaxed), 0x100);
        assert_eq!(second_lane.carve(ROOT_TOP, LANE, 0x100, 16), Ok(0x8e00));
        assert_eq!(first_lane.high_water.load(Ordering::Relaxed), LANE);
        assert_eq!(second_lane.high_water.load(Ordering::Relaxed), 0x200);
    }

    #[test]
    fn the_root_block_carves_the_root_reservation() {
        let root = ExecutorLocal::root();
        assert_eq!(
            root.transient.bounds(0x10_0000, 0x1000),
            (0xf_f000, 0x10_0000)
        );
        assert_eq!(
            root.transient.carve(0x10_0000, 0x1000, 0x30, 64),
            Ok(0xf_ffc0)
        );
        let overflow = TransientLane::private(0x40, 0x40)
            .carve(0, 0, 0x80, 16)
            .unwrap_err();
        assert!(
            overflow.overflow,
            "a block below address zero is not a lane shortfall"
        );
    }

    #[test]
    fn boxed_worker_keeps_its_self_pointer_when_the_owner_moves() {
        let worker = Box::new(member(TransientLane::root()));
        assert!(worker.self_anchor.load(Ordering::Acquire).is_null());
        unsafe { worker.initialize_self_anchor() };
        let address = &*worker as *const ExecutorLocal as *mut ExecutorLocal;
        let owner = worker;
        assert_eq!(owner.self_anchor.load(Ordering::Acquire), address);
        assert_eq!(
            &*owner as *const ExecutorLocal as *mut ExecutorLocal,
            address
        );
    }
}
