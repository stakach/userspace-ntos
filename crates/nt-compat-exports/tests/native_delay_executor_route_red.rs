//! Execute the production native delay ingress against separate queue stores.
//! A hosted NtDelayExecution must enter CALLS' exact TimerCallId owner; a root Reply waiter
//! is an executable failure even if the legacy root due path could wake it. The tail decision
//! answers only a no-effect refusal on the still-selected Reply.

use std::process::Command;

const NATIVE: &str = include_str!("../../../components/ntos-executive/src/main.rs");

fn function(source: &str, declaration: &str) -> String {
    let start = source.find(declaration).expect("native delay function");
    let open = start + source[start..].find('{').expect("function body");
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return source[start..=open + offset].to_owned();
                }
            }
            _ => {}
        }
    }
    panic!("unterminated native delay function");
}

#[test]
fn native_delay_ingress_uses_timer_call_ownership() {
    // Compile the production function bodies. The surrounding fake owns only the
    // clock, Reply effect, and queue storage; the branch under test is native code.
    let mut source = String::from(
        r#"
        use std::num::NonZeroU64;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicU64, Ordering};

        mod nt_types {
            #[derive(Clone, Copy, Debug, Eq, PartialEq)]
            pub enum ProcessGeneration { Hosted(u64), Temporary(u64) }
            #[derive(Clone, Copy, Debug, Eq, PartialEq)]
            pub struct ProcessIdentity { pub pid: u32, pub generation: ProcessGeneration }
        }
        mod nt_exe_image {
            #[derive(Clone, Copy, Debug, Eq, PartialEq)]
            pub enum HostedProcessRole { Win32Subsystem, Other }
        }
        mod nt_delay_execution {
            use super::{nt_types, NonZeroU64};
            #[derive(Clone, Copy, Debug, Eq, PartialEq)]
            pub struct TimeSnapshot { pub monotonic_100ns: u64 }
            #[derive(Clone, Copy, Debug, Eq, PartialEq)]
            pub struct Deadline(pub u64);
            impl Deadline {
                pub fn is_due(self, now: TimeSnapshot) -> bool {
                    now.monotonic_100ns >= self.0
                }
            }
            #[derive(Clone, Copy, Debug, Eq, PartialEq)]
            pub struct WaitActivation {
                pub process: nt_types::ProcessIdentity,
                pub thread_generation: u64,
            }
            #[derive(Clone, Copy, Debug, Eq, PartialEq)]
            pub struct WaitDiagnostic {
                pub process_id: u64,
                pub process_generation: u64,
                pub thread_generation: u64,
                pub process_index: usize,
                pub parked_at_100ns: u64,
            }
            #[derive(Clone, Copy, Debug, Eq, PartialEq)]
            pub enum WaitOwner<E> { RootReply(NonZeroU64), Executor(E) }
            #[derive(Clone, Copy, Debug, Eq, PartialEq)]
            pub struct Waiter<E> {
                pub deadline: Deadline,
                pub sequence: u64,
                pub owner: WaitOwner<E>,
                pub thread_id: u64,
                pub badge: u64,
                pub activation: WaitActivation,
                pub observation: Option<WaitDiagnostic>,
            }
            #[derive(Clone, Copy)]
            pub struct DueClaim<E> { index: usize, waiter: Waiter<E> }
            impl<E: Copy> DueClaim<E> {
                pub fn waiter(self) -> Waiter<E> { self.waiter }
            }
            #[derive(Clone, Copy)]
            pub struct CancelClaim<E> { index: usize, waiter: Waiter<E> }
            pub struct Queue<E> { pub rows: Vec<Option<Waiter<E>>> }
            impl<E: Copy + Eq> Queue<E> {
                pub fn new() -> Self { Self { rows: Vec::new() } }
                pub fn insert(&mut self, mut waiter: Waiter<E>) -> Result<u64, ()> {
                    waiter.sequence = self.rows.len() as u64 + 1;
                    self.rows.push(Some(waiter));
                    Ok(waiter.sequence)
                }
                pub fn begin_root_due(&mut self, now: TimeSnapshot) -> Option<DueClaim<E>> {
                    self.rows.iter().enumerate().find_map(|(index, row)| {
                        let waiter = row.as_ref().copied()?;
                        (matches!(waiter.owner, WaitOwner::RootReply(_))
                            && waiter.deadline.is_due(now))
                            .then_some(DueClaim { index, waiter })
                    })
                }
                pub fn checked_root_reply_due(&self, claim: DueClaim<E>) -> Option<NonZeroU64> {
                    let current = self.rows.get(claim.index)?.as_ref()?;
                    if *current != claim.waiter { return None; }
                    match current.owner {
                        WaitOwner::RootReply(reply) => Some(reply),
                        WaitOwner::Executor(_) => None,
                    }
                }
                pub fn finish_due_exact(&mut self, claim: DueClaim<E>, completed: bool)
                    -> Option<Waiter<E>> {
                    if !completed || self.rows.get(claim.index)?.as_ref()? != &claim.waiter {
                        return None;
                    }
                    self.rows[claim.index].take()
                }
                pub fn has_thread_id(&self, tid: u64) -> bool {
                    self.rows.iter().flatten().any(|waiter| waiter.thread_id == tid)
                }
                pub fn has_thread_activation(&self, tid: u64, activation: WaitActivation) -> bool {
                    self.rows.iter().flatten().any(|waiter| {
                        waiter.thread_id == tid && waiter.activation == activation
                    })
                }
                pub fn oldest_root_thread_exact(&self, tid: u64, activation: WaitActivation)
                    -> Option<Waiter<E>> {
                    self.rows.iter().flatten().copied().filter(|waiter| {
                        waiter.thread_id == tid && waiter.activation == activation
                            && matches!(waiter.owner, WaitOwner::RootReply(_))
                    }).min_by_key(|waiter| waiter.sequence)
                }
                pub fn begin_cancel_exact(&mut self, waiter: Waiter<E>) -> Option<CancelClaim<E>> {
                    self.rows.iter().position(|row| *row == Some(waiter))
                        .map(|index| CancelClaim { index, waiter })
                }
                pub fn checked_root_reply_cancel(&self, claim: CancelClaim<E>) -> Option<NonZeroU64> {
                    if self.rows.get(claim.index)?.as_ref()? != &claim.waiter { return None; }
                    match claim.waiter.owner {
                        WaitOwner::RootReply(reply) => Some(reply),
                        WaitOwner::Executor(_) => None,
                    }
                }
                pub fn finish_cancel_exact(&mut self, claim: CancelClaim<E>, completed: bool)
                    -> Option<Waiter<E>> {
                    if !completed || self.rows.get(claim.index)?.as_ref()? != &claim.waiter {
                        return None;
                    }
                    self.rows[claim.index].take()
                }
            }
        }
        mod nt_time { pub use crate::nt_delay_execution::TimeSnapshot; }
        mod nt_user_host {
            pub mod thread_binding {
                #[derive(Clone, Copy, Debug, Eq, PartialEq)]
                pub struct ThreadBinding {
                    pub pi: usize, pub tid: u64, pub badge: u64, pub tcb: u64,
                }
            }
            pub mod thread_physical_placement {
                #[derive(Clone, Copy, Debug, Eq, PartialEq)]
                pub struct PlacementIdentity {
                    pub process: crate::nt_types::ProcessIdentity,
                    pub tid: u64, pub tcb: u64, pub sched_context: u64,
                }
            }
            pub mod deferred_timer_call {
                #[derive(Clone, Copy, Debug, Eq, PartialEq)]
                pub struct TimerCallId(pub u64);
            }
        }
        type LiveJobId = u64;
        type Binding = nt_user_host::thread_binding::ThreadBinding;
        type PlacementIdentity = nt_user_host::thread_physical_placement::PlacementIdentity;
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct RootReplyIdentity { cap: u64, generation: u64 }
        impl RootReplyIdentity { fn cap(self) -> u64 { self.cap } }
        struct ReplyPool;
        impl ReplyPool {
            fn find_cap(&self, cap: u64) -> Option<RootReplyIdentity> {
                (cap == 300).then_some(RootReplyIdentity { cap, generation: 5 })
            }
        }
        static REPLY_POOL: ReplyPool = ReplyPool;
        fn wait_reply_pool_ref() -> &'static ReplyPool { &REPLY_POOL }
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct HostedThreadMechanismCaps { sched_context: u64 }
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct HostedThreadRuntime {
            pi: usize, process: nt_types::ProcessIdentity, tid: u64, tcb: u64, badge: u64,
            mechanism: HostedThreadMechanismCaps,
        }
        impl HostedThreadRuntime {
            fn binding(self) -> Binding {
                Binding { pi: self.pi, tid: self.tid, badge: self.badge, tcb: self.tcb }
            }
        }
        static REPLY_MAIN_SLOT: AtomicU64 = AtomicU64::new(300);
        type TimerId = nt_user_host::deferred_timer_call::TimerCallId;
        type ServiceDelayQueue = nt_delay_execution::Queue<LiveJobId>;
        type TimerCallQueue =
            nt_delay_execution::Queue<nt_user_host::deferred_timer_call::TimerCallId>;
        static TIMER_CALL_QUEUE: Mutex<TimerCallQueue> = Mutex::new(TimerCallQueue {
            rows: Vec::new(),
        });
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum Error { Admission, Retain }
        enum TimerParkFailure { NoEffect(Error), Retained(Error) }
        enum TimerParkClass { Parked, NoEffect(Error), Retained(Error) }
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum ParkClass { Parked, NoEffect, Retained }
        trait ParkClassification { fn class(self) -> ParkClass; }
        impl ParkClassification for TimerParkClass {
            fn class(self) -> ParkClass {
                match self {
                    TimerParkClass::Parked => ParkClass::Parked,
                    TimerParkClass::NoEffect(_) => ParkClass::NoEffect,
                    TimerParkClass::Retained(_) => ParkClass::Retained,
                }
            }
        }
        impl ParkClassification for bool {
            fn class(self) -> ParkClass {
                if self { ParkClass::Parked } else { ParkClass::NoEffect }
            }
        }
        impl ParkClassification for Result<(), TimerParkFailure> {
            fn class(self) -> ParkClass {
                self.map(|_| nt_user_host::deferred_timer_call::TimerCallId(0)).class()
            }
        }
        impl ParkClassification for Result<nt_user_host::deferred_timer_call::TimerCallId,
            TimerParkFailure> {
            fn class(self) -> ParkClass {
                match self {
                    Ok(_) => ParkClass::Parked,
                    Err(TimerParkFailure::NoEffect(_)) => ParkClass::NoEffect,
                    Err(TimerParkFailure::Retained(_)) => ParkClass::Retained,
                }
            }
        }
        static PARK_BOUNDARY_MODE: AtomicU64 = AtomicU64::new(0);
        static PARK_BOUNDARY_CALLS: AtomicU64 = AtomicU64::new(0);
        static PARK_ARGS: Mutex<Option<(Binding, PlacementIdentity, RootReplyIdentity)>> =
            Mutex::new(None);
        fn park_timer_call(
            caller: nt_user_host::thread_binding::ThreadBinding,
            placement: nt_user_host::thread_physical_placement::PlacementIdentity,
            reply: RootReplyIdentity,
            activation: nt_delay_execution::WaitActivation,
            deadline: nt_delay_execution::Deadline,
            diagnostic: Option<nt_delay_execution::WaitDiagnostic>,
        ) -> Result<nt_user_host::deferred_timer_call::TimerCallId, TimerParkFailure> {
            PARK_BOUNDARY_CALLS.fetch_add(1, Ordering::Relaxed);
            *PARK_ARGS.lock().unwrap() = Some((caller, placement, reply));
            match PARK_BOUNDARY_MODE.load(Ordering::Relaxed) {
                1 => return Err(TimerParkFailure::NoEffect(Error::Admission)),
                2 => return Err(TimerParkFailure::Retained(Error::Retain)),
                3 => {
                    REPLY_MAIN_SLOT.store(0, Ordering::Relaxed);
                    return Err(TimerParkFailure::Retained(Error::Retain));
                }
                _ => {}
            }
            REPLY_MAIN_SLOT.store(0, Ordering::Relaxed);
            let id = nt_user_host::deferred_timer_call::TimerCallId(reply.cap());
            TIMER_CALL_QUEUE.lock().unwrap().insert(nt_delay_execution::Waiter {
                deadline, sequence: 0, owner: nt_delay_execution::WaitOwner::Executor(id),
                thread_id: caller.tid, badge: caller.badge, activation,
                observation: diagnostic,
            }).unwrap();
            Ok(id)
        }
        mod spawn_hosts {
            pub mod shared_ingress {
                pub mod owner {
                    pub mod runtime {
                        pub(crate) use crate::{park_timer_call, Error, TimerParkFailure};
                    }
                }
            }
        }

        struct ExecNtHandler { badge: u64, tid: u64 }
        impl ExecNtHandler {
            fn hosted_thread_pi_for_badge(&self, badge: u64) -> Option<usize> {
                (badge == self.badge).then_some(1)
            }
            fn hosted_thread_tid_for_badge(&self, badge: u64) -> Option<u64> {
                (badge == self.badge).then_some(self.tid)
            }
            fn hosted_thread_pi_for_tid(&self, tid: u64) -> Option<usize> {
                (tid == self.tid).then_some(1)
            }
            fn hosted_process_observation_role(&self, _: usize)
                -> Option<nt_exe_image::HostedProcessRole> {
                Some(nt_exe_image::HostedProcessRole::Other)
            }
        }
        mod root_reply_park {
            pub struct RootReplyPark;
            impl RootReplyPark {
                pub fn prepare() -> Option<Self> { Some(Self) }
                pub fn commit(self) {}
            }
        }
        static DELAY_PARKED_COUNT: AtomicU64 = AtomicU64::new(0);
        static DELAY_WAKE_LAST_BADGE: AtomicU64 = AtomicU64::new(0);
        static DELAY_WAKE_REPLY_TICKS: AtomicU64 = AtomicU64::new(0);
        static DELAY_WAKE_OTHER_TICKS: AtomicU64 = AtomicU64::new(0);
        static DELAY_WOKEN_COUNT: AtomicU64 = AtomicU64::new(0);
        static HOSTED_REPLY_SENDS: AtomicU64 = AtomicU64::new(0);
        static ROOT_CANCEL_SENDS: AtomicU64 = AtomicU64::new(0);
        fn delay_timer_init() -> bool { true }
        fn delay_wait_activation(_: &ExecNtHandler, _: usize, _: u64)
            -> Option<nt_delay_execution::WaitActivation> {
            Some(nt_delay_execution::WaitActivation {
                process: nt_types::ProcessIdentity {
                    pid: 4,
                    generation: nt_types::ProcessGeneration::Hosted(9),
                },
                thread_generation: 11,
            })
        }
        fn monotonic_time_100ns() -> u64 { 100 }
        fn nt_time_snapshot() -> nt_time::TimeSnapshot {
            nt_time::TimeSnapshot { monotonic_100ns: 100 }
        }
        static MARKED_WAITING: AtomicU64 = AtomicU64::new(0);
        fn thread_wait_state_mark_badge_waiting(_: &ExecNtHandler, _: u64) {
            MARKED_WAITING.fetch_add(1, Ordering::Relaxed);
        }
        static PARKED_TRACES: AtomicU64 = AtomicU64::new(0);
        mod delay_route_census {
            pub fn observe_parked(_: u64, _: u64) {
                crate::PARKED_TRACES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        fn delay_wake_due(_: &mut ExecNtHandler, _: &mut ServiceDelayQueue, _: nt_time::TimeSnapshot) -> u64 { 0 }
        fn thread_wait_state_clear_badge_ready(_: &ExecNtHandler, _: u64) {}
        fn delay_timer_rearm_and_drain_overdue(
            _: &mut ServiceDelayQueue, _: &mut ExecNtHandler,
        ) -> u64 { 0 }
        fn disk_census_ticks() -> u64 { 1 }
        fn reply_parked_syscall(_: u64, _: u64) -> bool {
            HOSTED_REPLY_SENDS.fetch_add(1, Ordering::Relaxed);
            true
        }
        fn release_reply_pool_cap(_: u64) {}
        fn cancel_parked_reply_transport(_: u64) -> bool {
            ROOT_CANCEL_SENDS.fetch_add(1, Ordering::Relaxed);
            true
        }
        fn delay_timer_rearm(_: &ServiceDelayQueue, _: &ExecNtHandler) {}
        fn print_str(_: &[u8]) {}
        fn print_u64(_: u64) {}
        fn print_hex_u64(_: u64) {}
        fn trace_subsystem_delay_observation(
            _: nt_delay_execution::Waiter<LiveJobId>,
            _: u64, _: u64, _: bool,
        ) {}
        fn reset() {
            TIMER_CALL_QUEUE.lock().unwrap().rows.clear();
            PARK_BOUNDARY_MODE.store(0, Ordering::Relaxed);
            PARK_BOUNDARY_CALLS.store(0, Ordering::Relaxed);
            HOSTED_REPLY_SENDS.store(0, Ordering::Relaxed);
            ROOT_CANCEL_SENDS.store(0, Ordering::Relaxed);
            MARKED_WAITING.store(0, Ordering::Relaxed);
            PARKED_TRACES.store(0, Ordering::Relaxed);
            REPLY_MAIN_SLOT.store(300, Ordering::Relaxed);
            *PARK_ARGS.lock().unwrap() = None;
        }
        fn runtime() -> HostedThreadRuntime {
            HostedThreadRuntime {
                pi: 1,
                process: nt_types::ProcessIdentity {
                    pid: 4, generation: nt_types::ProcessGeneration::Hosted(9),
                },
                tid: 7, tcb: 0x70, badge: 200,
                mechanism: HostedThreadMechanismCaps { sched_context: 0x71 },
            }
        }
    "#,
    );
    let park = function(NATIVE, "unsafe fn delay_park(");
    // The pre-switch body still takes the root queue. Adapt it so the RED is an executed
    // assertion about ownership rather than a compile error.
    let legacy = park.contains("queue: &mut crate::ServiceDelayQueue");
    source.push_str(&park);
    source.push_str(if legacy {
        r#"
        unsafe fn call_park(handler: &mut ExecNtHandler, caller: HostedThreadRuntime,
            deadline: nt_delay_execution::Deadline, reply: u64, root: &mut ServiceDelayQueue)
            -> ParkClass {
            delay_park(handler, root, deadline, reply, caller.tid, caller.badge).class()
        }
        "#
    } else {
        r#"
        unsafe fn call_park(handler: &mut ExecNtHandler, caller: HostedThreadRuntime,
            deadline: nt_delay_execution::Deadline, reply: u64, _: &mut ServiceDelayQueue)
            -> ParkClass {
            delay_park(handler, caller, deadline, reply).class()
        }
        "#
    });
    if NATIVE.contains("fn delay_park_tail(") {
        source.push_str("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n");
        source.push_str(&function(NATIVE, "enum DelayParkTail"));
        source.push_str(&function(NATIVE, "fn delay_park_tail("));
    } else {
        source.push_str(r#"
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum DelayParkTail { Receive, Fail(u64), Reject, Exit }
        fn delay_park_tail(_: &Result<(), TimerParkFailure>, _: u64, _: u64) -> DelayParkTail {
            panic!("the delay tail has no NoEffect/Retained decision")
        }
        "#);
    }
    source.push_str(
        r#"
        fn park(mode: u64, reply: u64) -> (ParkClass, ServiceDelayQueue) {
            reset();
            PARK_BOUNDARY_MODE.store(mode, Ordering::Relaxed);
            REPLY_MAIN_SLOT.store(reply, Ordering::Relaxed);
            let mut handler = ExecNtHandler { badge: 200, tid: 7 };
            let mut root_queue = ServiceDelayQueue::new();
            let class = unsafe { call_park(
                &mut handler, runtime(), nt_delay_execution::Deadline(200), reply,
                &mut root_queue,
            ) };
            (class, root_queue)
        }

        #[test]
        fn timed_native_delay_uses_calls_queue_and_leaves_root_queue_empty() {
            let (class, root_queue) = park(0, 300);
            assert_eq!(PARK_BOUNDARY_CALLS.load(Ordering::Relaxed), 1,
                "live ingress must enter the exact CALLS timer park boundary");
            assert_eq!(class, ParkClass::Parked);
            assert!(root_queue.rows.is_empty(),
                "root-only delay queue must not own NtDelayExecution");
            let calls = TIMER_CALL_QUEUE.lock().unwrap();
            let waiter = calls.rows[0].expect("one CALLS timer wait");
            assert_eq!(waiter.sequence, 1, "queue issues the timer ticket");
            assert_eq!(waiter.activation.thread_generation, 11);
            assert!(matches!(waiter.owner, nt_delay_execution::WaitOwner::Executor(_)),
                "CALLS must retain the timer owner, not a root Reply");
            assert_eq!(HOSTED_REPLY_SENDS.load(Ordering::Relaxed), 0);
            assert_eq!(MARKED_WAITING.load(Ordering::Relaxed), 1);
            assert_eq!(PARKED_TRACES.load(Ordering::Relaxed), 1);
            let (binding, placement, reply) = PARK_ARGS.lock().unwrap().expect("park args");
            assert_eq!(binding, runtime().binding());
            assert_eq!(placement, PlacementIdentity {
                process: runtime().process, tid: 7, tcb: 0x70, sched_context: 0x71,
            }, "placement carries the caller's process identity and scheduling context");
            assert_eq!(reply, RootReplyIdentity { cap: 300, generation: 5 });
            assert_eq!(delay_park_tail(&Ok(()), REPLY_MAIN_SLOT.load(Ordering::Relaxed), 300),
                DelayParkTail::Receive);
        }

        #[test]
        fn no_effect_keeps_reply_selected_and_fails_the_call() {
            let (class, root_queue) = park(1, 300);
            assert_eq!(PARK_BOUNDARY_CALLS.load(Ordering::Relaxed), 1);
            assert_eq!(class, ParkClass::NoEffect);
            assert!(root_queue.rows.is_empty());
            assert_eq!(HOSTED_REPLY_SENDS.load(Ordering::Relaxed), 0);
            assert_eq!(MARKED_WAITING.load(Ordering::Relaxed), 0);
            assert_eq!(REPLY_MAIN_SLOT.load(Ordering::Relaxed), 300);
            assert_eq!(delay_park_tail(
                &Err(TimerParkFailure::NoEffect(Error::Admission)), 300, 300),
                DelayParkTail::Fail(0xC000_009A));
        }

        #[test]
        fn unknown_reply_or_caller_is_no_effect_before_the_boundary() {
            let (class, root_queue) = park(0, 301);
            assert_eq!(class, ParkClass::NoEffect);
            assert!(root_queue.rows.is_empty());
            assert_eq!(PARK_BOUNDARY_CALLS.load(Ordering::Relaxed), 0);
            reset();
            let mut handler = ExecNtHandler { badge: 201, tid: 7 };
            let class = unsafe { call_park(&mut handler, runtime(),
                nt_delay_execution::Deadline(200), 300, &mut ServiceDelayQueue::new()) };
            assert_eq!(class, ParkClass::NoEffect);
            assert_eq!(PARK_BOUNDARY_CALLS.load(Ordering::Relaxed), 0);
        }

        #[test]
        fn retained_with_selected_reply_rejects_ingress_without_send() {
            let (class, root_queue) = park(2, 300);
            assert_eq!(class, ParkClass::Retained);
            assert!(root_queue.rows.is_empty(), "no root insert");
            assert_eq!(HOSTED_REPLY_SENDS.load(Ordering::Relaxed), 0, "no send");
            assert_eq!(delay_park_tail(
                &Err(TimerParkFailure::Retained(Error::Retain)),
                REPLY_MAIN_SLOT.load(Ordering::Relaxed), 300),
                DelayParkTail::Reject);
        }

        #[test]
        fn retained_with_detached_selector_receives_with_zero() {
            let (class, root_queue) = park(3, 300);
            assert_eq!(class, ParkClass::Retained);
            assert!(root_queue.rows.is_empty());
            assert_eq!(HOSTED_REPLY_SENDS.load(Ordering::Relaxed), 0);
            assert_eq!(delay_park_tail(
                &Err(TimerParkFailure::Retained(Error::Retain)),
                REPLY_MAIN_SLOT.load(Ordering::Relaxed), 300),
                DelayParkTail::Receive);
        }

        #[test]
        fn inconsistent_selector_exits_instead_of_touching_another_reply() {
            assert_eq!(delay_park_tail(&Ok(()), 302, 300), DelayParkTail::Exit);
            assert_eq!(delay_park_tail(
                &Err(TimerParkFailure::NoEffect(Error::Admission)), 302, 300),
                DelayParkTail::Exit);
            assert_eq!(delay_park_tail(
                &Err(TimerParkFailure::Retained(Error::Retain)), 302, 300),
                DelayParkTail::Exit);
        }
    "#,
    );

    let directory = std::env::temp_dir().join(format!(
        "nt-native-delay-executor-red-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("native_delay.rs");
    let binary = directory.join("native_delay_tests");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native delay fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "native delay fixture:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn delay_park_no_longer_takes_the_root_queue() {
    let park = function(NATIVE, "unsafe fn delay_park(");
    let signature = &park[..park.find('{').unwrap()];
    assert!(!signature.contains("ServiceDelayQueue"),
        "NtDelayExecution must not reach the root-only delay queue");
}
