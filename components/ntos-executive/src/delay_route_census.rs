//! CALLS timer delay census (#573): parks, settlements and the latency from each parked
//! delay's deadline to its settled hosted Reply.
//!
//! Observation only. Every hook runs after its owner has already decided and finished the
//! effect; none gates anything or sends anything.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::{print_str, print_u64};

const PARK_EVENT_LIMIT: u64 = 64;

static TIMER_PARKS: AtomicU64 = AtomicU64::new(0);
static TIMER_SETTLEMENTS: AtomicU64 = AtomicU64::new(0);
static SETTLE_LATENCY_MAX_100NS: AtomicU64 = AtomicU64::new(0);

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
    print_str(b"[delay-route] parked n=");
    print_u64(TIMER_PARKS.load(Ordering::Relaxed));
    print_str(b" settled n=");
    print_u64(TIMER_SETTLEMENTS.load(Ordering::Relaxed));
    print_str(b" latency-max-100ns=");
    print_u64(SETTLE_LATENCY_MAX_100NS.load(Ordering::Relaxed));
    print_str(b"\n");
}
