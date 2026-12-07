//! Where root delay waiters wake (#573): inside a nested pump's timer delivery, or at the
//! root's top-level turn. A nested wake replies to a parked delay while another provider or
//! IRP pump is in flight above the root frame. CALLS timer parks and their settlement
//! latency (deadline to settled hosted Reply) are counted here too.
//!
//! Observation only. Every hook runs after its owner has already decided and finished the
//! effect; none gates anything or sends anything.

use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use crate::{print_str, print_u64};

const NESTED_EVENT_LIMIT: u64 = 32;
const PARK_EVENT_LIMIT: u64 = 64;

/// The frame that drained a timer delivery from inside a nested pump.
#[derive(Clone, Copy)]
#[repr(u8)]
pub(crate) enum NestedDelivery {
    ProviderActivation = 1,
    PumpScheduler = 2,
    RootPass = 3,
}

impl NestedDelivery {
    fn name(raw: u8) -> &'static [u8] {
        match raw {
            1 => b"provider-activation",
            2 => b"pump-scheduler",
            3 => b"root-pass",
            _ => b"unknown",
        }
    }
}

static NESTED_CONTEXT: AtomicU8 = AtomicU8::new(0);
static NESTED_WAKES: AtomicU64 = AtomicU64::new(0);
static TOP_LEVEL_WAKES: AtomicU64 = AtomicU64::new(0);
static TIMER_PARKS: AtomicU64 = AtomicU64::new(0);
static TIMER_SETTLEMENTS: AtomicU64 = AtomicU64::new(0);
static SETTLE_LATENCY_MAX_100NS: AtomicU64 = AtomicU64::new(0);

/// Marks the nested delivery for the scope of one drain and restores the outer marker.
pub(crate) struct NestedScope(u8);

impl NestedScope {
    pub(crate) fn enter(context: NestedDelivery) -> Self {
        Self(NESTED_CONTEXT.swap(context as u8, Ordering::Relaxed))
    }
}

impl Drop for NestedScope {
    fn drop(&mut self) {
        NESTED_CONTEXT.store(self.0, Ordering::Relaxed);
    }
}

/// Count one finished root delay wake. Call only after the wake has completed.
pub(crate) fn observe_woken(pid: u64, tid: u64, badge: u64) {
    let context = NESTED_CONTEXT.load(Ordering::Relaxed);
    if context == 0 {
        TOP_LEVEL_WAKES.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let n = NESTED_WAKES.fetch_add(1, Ordering::Relaxed) + 1;
    if n > NESTED_EVENT_LIMIT {
        return;
    }
    print_str(b"[delay-route] due-deferred-nested pid=");
    print_u64(pid);
    print_str(b" tid=");
    print_u64(tid);
    print_str(b" badge=");
    print_u64(badge);
    print_str(b" ctx=");
    print_str(NestedDelivery::name(context));
    print_str(b" n=");
    print_u64(n);
    print_str(b"\n");
}

/// Count one CALLS timer park. Call only after the park committed.
pub(crate) fn observe_parked(pi: u64, tid: u64) {
    let n = TIMER_PARKS.fetch_add(1, Ordering::Relaxed) + 1;
    if n > PARK_EVENT_LIMIT {
        return;
    }
    print_str(b"[delay-route] parked pi=");
    print_u64(pi);
    print_str(b" tid=");
    print_u64(tid);
    print_str(b" n=");
    print_u64(n);
    print_str(b"\n");
}

/// Record one settled CALLS timer: the time from its deadline to the settled hosted Reply.
/// Returns the latency for the caller's own bounded receipt.
pub(crate) fn observe_settled(deadline_100ns: u64, now_100ns: u64) -> u64 {
    let latency = now_100ns.saturating_sub(deadline_100ns);
    TIMER_SETTLEMENTS.fetch_add(1, Ordering::Relaxed);
    SETTLE_LATENCY_MAX_100NS.fetch_max(latency, Ordering::Relaxed);
    latency
}

pub(crate) fn print_summary() {
    print_str(b"[delay-route] due-top-level n=");
    print_u64(TOP_LEVEL_WAKES.load(Ordering::Relaxed));
    print_str(b" due-deferred-nested n=");
    print_u64(NESTED_WAKES.load(Ordering::Relaxed));
    print_str(b" parked n=");
    print_u64(TIMER_PARKS.load(Ordering::Relaxed));
    print_str(b" settled n=");
    print_u64(TIMER_SETTLEMENTS.load(Ordering::Relaxed));
    print_str(b" latency-max-100ns=");
    print_u64(SETTLE_LATENCY_MAX_100NS.load(Ordering::Relaxed));
    print_str(b"\n");
}
