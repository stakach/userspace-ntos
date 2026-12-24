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
            use super::nt_types;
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
            pub struct Waiter<E> {
                pub deadline: Deadline,
                pub sequence: u64,
                pub owner: E,
                pub thread_id: u64,
                pub badge: u64,
                pub activation: WaitActivation,
                pub observation: Option<WaitDiagnostic>,
            }
            pub struct Queue<E> { pub rows: Vec<Option<Waiter<E>>> }
            impl<E: Copy + Eq> Queue<E> {
                pub fn new() -> Self { Self { rows: Vec::new() } }
                pub fn insert(&mut self, mut waiter: Waiter<E>) -> Result<u64, ()> {
                    waiter.sequence = self.rows.len() as u64 + 1;
                    self.rows.push(Some(waiter));
                    Ok(waiter.sequence)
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
                deadline, sequence: 0, owner: id,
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
        static DELAY_PARKED_COUNT: AtomicU64 = AtomicU64::new(0);
        static HOSTED_REPLY_SENDS: AtomicU64 = AtomicU64::new(0);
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
        mod nt_thread_start {
            pub mod amd64_context { #[derive(Clone, Copy)] pub struct UserApcContinuation; }
        }
        static RECORDED_DELAYS: AtomicU64 = AtomicU64::new(0);
        static RESERVE_OK: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(true);
        mod delay_apc {
            pub fn reserve() -> bool { crate::RESERVE_OK.load(crate::Ordering::Relaxed) }
            pub fn parked(_: &mut crate::ExecNtHandler, _: crate::Binding,
                _: Option<crate::nt_thread_start::amd64_context::UserApcContinuation>) {
                crate::RECORDED_DELAYS.fetch_add(1, crate::Ordering::Relaxed);
            }
        }
        fn reply_parked_syscall(_: u64, _: u64) -> bool {
            HOSTED_REPLY_SENDS.fetch_add(1, Ordering::Relaxed);
            true
        }
        fn reset() {
            TIMER_CALL_QUEUE.lock().unwrap().rows.clear();
            PARK_BOUNDARY_MODE.store(0, Ordering::Relaxed);
            PARK_BOUNDARY_CALLS.store(0, Ordering::Relaxed);
            HOSTED_REPLY_SENDS.store(0, Ordering::Relaxed);
            MARKED_WAITING.store(0, Ordering::Relaxed);
            PARKED_TRACES.store(0, Ordering::Relaxed);
            RECORDED_DELAYS.store(0, Ordering::Relaxed);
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
    source.push_str(&function(NATIVE, "unsafe fn delay_park("));
    source.push_str("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n");
    source.push_str(&function(NATIVE, "enum DelayParkTail"));
    source.push_str(&function(NATIVE, "fn delay_park_tail("));
    source.push_str(
        r#"
        fn park(mode: u64, reply: u64) -> ParkClass {
            reset();
            PARK_BOUNDARY_MODE.store(mode, Ordering::Relaxed);
            REPLY_MAIN_SLOT.store(reply, Ordering::Relaxed);
            let mut handler = ExecNtHandler { badge: 200, tid: 7 };
            unsafe { delay_park(&mut handler, runtime(), nt_delay_execution::Deadline(200), reply, None) }
                .class()
        }

        #[test]
        fn a_delay_is_recorded_unless_its_park_had_no_effect() {
            for (mode, recorded) in [(0, 1), (1, 0), (2, 1), (3, 1)] {
                park(mode, 300);
                assert_eq!(RECORDED_DELAYS.load(Ordering::Relaxed), recorded, "mode {mode}");
            }
            reset();
            RESERVE_OK.store(false, Ordering::Relaxed);
            let mut handler = ExecNtHandler { badge: 200, tid: 7 };
            let class = unsafe { delay_park(&mut handler, runtime(),
                nt_delay_execution::Deadline(200), 300,
                Some(nt_thread_start::amd64_context::UserApcContinuation)) }.class();
            RESERVE_OK.store(true, Ordering::Relaxed);
            assert_eq!(class, ParkClass::NoEffect);
            assert_eq!(PARK_BOUNDARY_CALLS.load(Ordering::Relaxed), 0);
        }

        #[test]
        fn timed_native_delay_parks_in_the_calls_queue() {
            let class = park(0, 300);
            assert_eq!(PARK_BOUNDARY_CALLS.load(Ordering::Relaxed), 1,
                "live ingress must enter the exact CALLS timer park boundary");
            assert_eq!(class, ParkClass::Parked);
            let calls = TIMER_CALL_QUEUE.lock().unwrap();
            let waiter = calls.rows[0].expect("one CALLS timer wait");
            assert_eq!(waiter.sequence, 1, "queue issues the timer ticket");
            assert_eq!(waiter.activation.thread_generation, 11);
            assert_eq!(waiter.owner, nt_user_host::deferred_timer_call::TimerCallId(300),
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
            let class = park(1, 300);
            assert_eq!(PARK_BOUNDARY_CALLS.load(Ordering::Relaxed), 1);
            assert_eq!(class, ParkClass::NoEffect);
            assert_eq!(HOSTED_REPLY_SENDS.load(Ordering::Relaxed), 0);
            assert_eq!(MARKED_WAITING.load(Ordering::Relaxed), 0);
            assert_eq!(REPLY_MAIN_SLOT.load(Ordering::Relaxed), 300);
            assert_eq!(delay_park_tail(
                &Err(TimerParkFailure::NoEffect(Error::Admission)), 300, 300),
                DelayParkTail::Fail(0xC000_009A));
        }

        #[test]
        fn unknown_reply_or_caller_is_no_effect_before_the_boundary() {
            let class = park(0, 301);
            assert_eq!(class, ParkClass::NoEffect);
            assert_eq!(PARK_BOUNDARY_CALLS.load(Ordering::Relaxed), 0);
            reset();
            let mut handler = ExecNtHandler { badge: 201, tid: 7 };
            let class = unsafe { delay_park(&mut handler, runtime(),
                nt_delay_execution::Deadline(200), 300, None) }.class();
            assert_eq!(class, ParkClass::NoEffect);
            assert_eq!(PARK_BOUNDARY_CALLS.load(Ordering::Relaxed), 0);
        }

        #[test]
        fn retained_with_selected_reply_rejects_ingress_without_send() {
            let class = park(2, 300);
            assert_eq!(class, ParkClass::Retained);
            assert_eq!(HOSTED_REPLY_SENDS.load(Ordering::Relaxed), 0, "no send");
            assert_eq!(delay_park_tail(
                &Err(TimerParkFailure::Retained(Error::Retain)),
                REPLY_MAIN_SLOT.load(Ordering::Relaxed), 300),
                DelayParkTail::Reject);
        }

        #[test]
        fn retained_with_detached_selector_receives_with_zero() {
            let class = park(3, 300);
            assert_eq!(class, ParkClass::Retained);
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
