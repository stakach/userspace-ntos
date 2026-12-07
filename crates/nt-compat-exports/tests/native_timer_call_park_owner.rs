//! Execute the native CALLS timer park transaction against controlled physical Reply effects.

use std::process::Command;

const NATIVE: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");

fn function(source: &str, declaration: &str) -> String {
    let start = source.find(declaration).expect("native timer function");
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
    panic!("unterminated native timer function");
}

#[test]
fn native_timer_park_retains_exact_calls_owner_across_effects() {
    let mut source = String::from(
        r#"
        use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
        use std::sync::Mutex;
        static TEST_LOCK: Mutex<()> = Mutex::new(());

        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct Binding { tcb: u64, badge: u64 }
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct PlacementIdentity;
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct RootReplyIdentity(u64);
        impl RootReplyIdentity { fn cap(self) -> u64 { self.0 } }
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum ReplyBindingObservation { BoundToTarget, BoundElsewhere }
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum RootReplySlotState { Used }
        struct RootReplySlotTable;
        impl RootReplySlotTable {
            fn state(&self, _: RootReplyIdentity) -> Result<RootReplySlotState, ()> {
                Ok(RootReplySlotState::Used)
            }
        }
        static REPLIES: RootReplySlotTable = RootReplySlotTable;
        unsafe fn wait_reply_pool_ref() -> &'static RootReplySlotTable { &REPLIES }
        static REPLY_MAIN_SLOT: AtomicU64 = AtomicU64::new(19);
        static PARK_OK: AtomicBool = AtomicBool::new(false);
        static POST_BINDING_OK: AtomicBool = AtomicBool::new(true);
        static BINDING_QUERIES: AtomicUsize = AtomicUsize::new(0);

        mod nt_delay_execution {
            #[derive(Clone, Copy)] pub struct WaitActivation;
            #[derive(Clone, Copy)] pub struct Deadline;
            #[derive(Clone, Copy)] pub struct WaitDiagnostic;
            pub struct Queue { pub reserved: usize, pub waiting: usize }
            impl Queue {
                pub const fn new() -> Self { Self { reserved: 0, waiting: 0 } }
            }
        }
        type TimerQueue = nt_delay_execution::Queue;
        static mut TIMER_CALL_QUEUE: TimerQueue = TimerQueue::new();
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct TimerId { caller: Binding, reply: RootReplyIdentity, sequence: u64 }
        impl TimerId {
            fn caller(self) -> Binding { self.caller }
            fn reply(self) -> RootReplyIdentity { self.reply }
            fn admission_sequence(self) -> u64 { self.sequence }
        }
        struct PreparedTimerCall { id: TimerId }
        struct ParkedTimerCall { id: TimerId }
        struct TimerReplyParkReceipt { id: TimerId }
        impl TimerReplyParkReceipt {
            unsafe fn after_checked_native_commit(
                id: TimerId, replies: &RootReplySlotTable, selected: u64,
                binding: ReplyBindingObservation,
            ) -> Option<Self> {
                (selected == 0 && binding == ReplyBindingObservation::BoundToTarget
                    && replies.state(id.reply()) == Ok(RootReplySlotState::Used))
                    .then_some(Self { id })
            }
        }
        impl PreparedTimerCall {
            fn prepare(
                caller: Binding, published: Binding, _: PlacementIdentity,
                replies: &RootReplySlotTable, reply: RootReplyIdentity, sequence: u64,
                selected: u64, _: nt_delay_execution::WaitActivation, queue: &mut TimerQueue,
                _: nt_delay_execution::Deadline, _: Option<nt_delay_execution::WaitDiagnostic>,
            ) -> Result<Self, ()> {
                if caller != published || selected != reply.cap()
                    || replies.state(reply) != Ok(RootReplySlotState::Used) { return Err(()); }
                queue.reserved += 1;
                Ok(Self { id: TimerId { caller, reply, sequence } })
            }
            fn id(&self) -> TimerId { self.id }
            unsafe fn abort_no_effect(
                self, queue: &mut TimerQueue, _: &RootReplySlotTable, selected: u64,
                binding: ReplyBindingObservation,
            ) -> Result<(), ((), Self)> {
                if selected != self.id.reply().cap()
                    || binding != ReplyBindingObservation::BoundToTarget {
                    return Err(((), self));
                }
                queue.reserved -= 1;
                Ok(())
            }
            fn after_checked_reply_park(
                self, receipt: TimerReplyParkReceipt, queue: &mut TimerQueue,
                _: &RootReplySlotTable, selected: u64,
            ) -> Result<ParkedTimerCall, ((), Self)> {
                if receipt.id != self.id || selected != 0 { return Err(((), self)); }
                queue.reserved -= 1;
                queue.waiting += 1;
                Ok(ParkedTimerCall { id: self.id })
            }
        }
        enum DeferredTimerPhase {
            Prepared { owner: PreparedTimerCall, park_committed: bool },
            Parked(ParkedTimerCall),
        }
        impl DeferredTimerPhase {
            fn id(&self) -> TimerId {
                match self {
                    Self::Prepared { owner, .. } => owner.id(),
                    Self::Parked(owner) => owner.id,
                }
            }
        }
        enum DeferredProcessorPhase { Parked, Cancelling, CheckedOut, EntryIntent, Active }
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum Completion { Acknowledged }
        struct Message { badge: u64 }
        impl Message { fn badge(&self) -> u64 { self.badge } }
        struct Call { reply: u64, sequence: u64, executor: u64, message: Message }
        impl Call {
            fn reply(&self) -> u64 { self.reply }
            fn admission_sequence(&self) -> u64 { self.sequence }
            fn executor(&self) -> u64 { self.executor }
            fn message(&self) -> &Message { &self.message }
            fn can_park(&self) -> bool { true }
        }
        struct HostedCall {
            binding: Binding, call: Option<Call>, delivered: bool, released: bool,
            completion: Option<Completion>, deferred_timer: Option<DeferredTimerPhase>,
            deferred_processor: Option<DeferredProcessorPhase>, root_ingress: Option<()>,
            receive_settlement: Option<()>, handoff_quarantine: Option<()>,
        }
        static mut CALLS: Vec<Option<HostedCall>> = Vec::new();
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum Error { Admission, Reply, Retain }
        #[derive(Debug, Eq, PartialEq)]
        enum TimerParkFailure { NoEffect(Error), Retained(Error) }
        mod service_sec_image {
            use super::Binding;
            pub fn hosted_ingress_binding(badge: u64) -> Option<Binding> {
                (badge == 7).then_some(Binding { tcb: 8, badge })
            }
        }
        mod spawn_hosts {
            use super::*;
            pub fn query_component_reply_binding(_: u64, _: u64)
                -> Result<ReplyBindingObservation, ()> {
                let query = BINDING_QUERIES.fetch_add(1, Ordering::Relaxed);
                Ok(if query == 0 || POST_BINDING_OK.load(Ordering::Relaxed) {
                    ReplyBindingObservation::BoundToTarget
                } else { ReplyBindingObservation::BoundElsewhere })
            }
        }
        mod ipc_message {
            pub struct SavedMessageBuffer;
            impl SavedMessageBuffer { pub fn capture() -> Self { Self } }
        }
        mod root_reply_park {
            use super::*;
            pub struct RootReplyPark;
            impl RootReplyPark {
                pub unsafe fn prepare_exact_hosted(reply: u64) -> Option<Self> {
                    (REPLY_MAIN_SLOT.load(Ordering::Relaxed) == reply
                        && can_park_hosted_reply(reply)).then_some(Self)
                }
                pub unsafe fn try_commit(self) -> Result<(), Self> {
                    if !PARK_OK.load(Ordering::Relaxed)
                        || !can_park_hosted_reply(REPLY_MAIN_SLOT.load(Ordering::Relaxed)) {
                        return Err(self);
                    }
                    REPLY_MAIN_SLOT.store(0, Ordering::Relaxed);
                    Ok(())
                }
            }
        }
    "#,
    );
    source.push_str(&function(
        NATIVE,
        "pub(crate) unsafe fn can_park_hosted_reply(",
    ));
    source.push_str(&function(NATIVE, "fn timer_id_matches_call("));
    source.push_str(&function(NATIVE, "unsafe fn park_timer_call("));
    source.push_str(&function(NATIVE, "unsafe fn activate_committed_timer_park("));
    source.push_str(&function(NATIVE, "pub(crate) unsafe fn reconcile_committed_timer_park("));
    source.push_str(
        r#"
        fn reset() {
            REPLY_MAIN_SLOT.store(19, Ordering::Relaxed);
            PARK_OK.store(false, Ordering::Relaxed);
            POST_BINDING_OK.store(true, Ordering::Relaxed);
            BINDING_QUERIES.store(0, Ordering::Relaxed);
            unsafe {
                TIMER_CALL_QUEUE = TimerQueue::new();
                CALLS = vec![Some(HostedCall {
                    binding: Binding { tcb: 8, badge: 7 },
                    call: Some(Call { reply: 19, sequence: 23, executor: 8,
                        message: Message { badge: 7 } }),
                    delivered: true, released: false, completion: None,
                    deferred_timer: None, deferred_processor: None,
                    root_ingress: None, receive_settlement: None, handoff_quarantine: None,
                })];
            }
        }
        fn park() -> Result<TimerId, TimerParkFailure> {
            unsafe { park_timer_call(
                Binding { tcb: 8, badge: 7 }, PlacementIdentity,
                RootReplyIdentity(19), nt_delay_execution::WaitActivation,
                nt_delay_execution::Deadline, None,
            ) }
        }
        #[test]
        fn refused_native_park_spends_only_the_reserved_row() {
            let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            reset();
            assert_eq!(park(), Err(TimerParkFailure::NoEffect(Error::Retain)));
            unsafe {
                assert!(CALLS[0].as_ref().unwrap().deferred_timer.is_none());
                assert_eq!((TIMER_CALL_QUEUE.reserved, TIMER_CALL_QUEUE.waiting), (0, 0));
            }
            assert_eq!(REPLY_MAIN_SLOT.load(Ordering::Relaxed), 19);
        }
        #[test]
        fn refused_park_with_unreadable_binding_retains_prepared_owner() {
            let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            reset();
            POST_BINDING_OK.store(false, Ordering::Relaxed);
            assert_eq!(park(), Err(TimerParkFailure::Retained(Error::Retain)));
            unsafe {
                assert!(matches!(CALLS[0].as_ref().unwrap().deferred_timer,
                    Some(DeferredTimerPhase::Prepared { park_committed: false, .. })));
                assert_eq!((TIMER_CALL_QUEUE.reserved, TIMER_CALL_QUEUE.waiting), (1, 0));
            }
            assert_eq!(REPLY_MAIN_SLOT.load(Ordering::Relaxed), 19);
        }
        #[test]
        fn uncertain_post_commit_binding_retains_calls_and_reserved_queue() {
            let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            reset();
            PARK_OK.store(true, Ordering::Relaxed);
            POST_BINDING_OK.store(false, Ordering::Relaxed);
            assert_eq!(park(), Err(TimerParkFailure::Retained(Error::Retain)));
            unsafe {
                assert!(matches!(CALLS[0].as_ref().unwrap().deferred_timer,
                    Some(DeferredTimerPhase::Prepared { park_committed: true, .. })));
                assert!(CALLS[0].as_ref().unwrap().call.is_some());
                assert_eq!((TIMER_CALL_QUEUE.reserved, TIMER_CALL_QUEUE.waiting), (1, 0));
                assert!(!can_park_hosted_reply(19));
            }
            assert_eq!(REPLY_MAIN_SLOT.load(Ordering::Relaxed), 0);
        }
        #[test]
        fn positive_park_activates_exact_timer_row_and_blocks_second_park() {
            let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            reset();
            PARK_OK.store(true, Ordering::Relaxed);
            let id = park().unwrap();
            assert_eq!(id.admission_sequence(), 23);
            unsafe {
                assert!(matches!(CALLS[0].as_ref().unwrap().deferred_timer,
                    Some(DeferredTimerPhase::Parked(_))));
                assert_eq!((TIMER_CALL_QUEUE.reserved, TIMER_CALL_QUEUE.waiting), (0, 1));
                assert!(!can_park_hosted_reply(19));
            }
            assert_eq!(REPLY_MAIN_SLOT.load(Ordering::Relaxed), 0);
            assert_eq!(park(), Err(TimerParkFailure::Retained(Error::Admission)));
        }
        #[test]
        fn missing_or_ambiguous_calls_row_is_no_effect() {
            let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            reset();
            unsafe { CALLS.clear(); }
            assert_eq!(park(), Err(TimerParkFailure::NoEffect(Error::Admission)),
                "no CALLS row means nothing was parked");
            reset();
            unsafe {
                let twin = HostedCall {
                    binding: Binding { tcb: 8, badge: 7 },
                    call: Some(Call { reply: 19, sequence: 24, executor: 8,
                        message: Message { badge: 7 } }),
                    delivered: true, released: false, completion: None,
                    deferred_timer: None, deferred_processor: None,
                    root_ingress: None, receive_settlement: None, handoff_quarantine: None,
                };
                CALLS.push(Some(twin));
            }
            assert_eq!(park(), Err(TimerParkFailure::NoEffect(Error::Admission)),
                "an ambiguous Reply owner is refused before any effect");
            unsafe {
                assert!(CALLS.iter().flatten().all(|row| row.deferred_timer.is_none()));
                assert_eq!((TIMER_CALL_QUEUE.reserved, TIMER_CALL_QUEUE.waiting), (0, 0));
            }
            assert_eq!(REPLY_MAIN_SLOT.load(Ordering::Relaxed), 19);
            assert_eq!(BINDING_QUERIES.load(Ordering::Relaxed), 0);
        }
        #[test]
        fn maintenance_activates_only_a_committed_park_on_a_detached_selector() {
            let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            reset();
            PARK_OK.store(true, Ordering::Relaxed);
            POST_BINDING_OK.store(false, Ordering::Relaxed);
            let _ = park();
            // A newer selected Reply is not this park's detached selector.
            REPLY_MAIN_SLOT.store(31, Ordering::Relaxed);
            let queries = BINDING_QUERIES.load(Ordering::Relaxed);
            assert_eq!(unsafe { reconcile_committed_timer_park() }, Ok(None));
            assert_eq!(BINDING_QUERIES.load(Ordering::Relaxed), queries);
            REPLY_MAIN_SLOT.store(0, Ordering::Relaxed);
            assert_eq!(unsafe { reconcile_committed_timer_park() }, Err(Error::Retain),
                "an unproven binding keeps the committed owner");
            unsafe {
                assert!(matches!(CALLS[0].as_ref().unwrap().deferred_timer,
                    Some(DeferredTimerPhase::Prepared { park_committed: true, .. })));
            }
            POST_BINDING_OK.store(true, Ordering::Relaxed);
            let id = unsafe { reconcile_committed_timer_park() }.unwrap().unwrap();
            assert_eq!(id.admission_sequence(), 23);
            unsafe {
                assert!(matches!(CALLS[0].as_ref().unwrap().deferred_timer,
                    Some(DeferredTimerPhase::Parked(_))));
                assert_eq!((TIMER_CALL_QUEUE.reserved, TIMER_CALL_QUEUE.waiting), (0, 1));
            }
            assert_eq!(unsafe { reconcile_committed_timer_park() }, Ok(None));
        }
        #[test]
        fn maintenance_never_activates_an_uncommitted_park() {
            let _lock = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            reset();
            POST_BINDING_OK.store(false, Ordering::Relaxed);
            let _ = park();
            REPLY_MAIN_SLOT.store(0, Ordering::Relaxed);
            assert_eq!(unsafe { reconcile_committed_timer_park() }, Ok(None));
            unsafe {
                assert!(matches!(CALLS[0].as_ref().unwrap().deferred_timer,
                    Some(DeferredTimerPhase::Prepared { park_committed: false, .. })));
                assert_eq!((TIMER_CALL_QUEUE.reserved, TIMER_CALL_QUEUE.waiting), (1, 0));
            }
        }
    "#,
    );
    let directory =
        std::env::temp_dir().join(format!("nt-native-timer-owner-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("timer_owner.rs");
    let binary = directory.join("timer_owner_tests");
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
        "native timer fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "native timer fixture:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}
