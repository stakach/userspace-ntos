//! Post-seal, bounded cursor diagnostics shared by the root and USER provider image frames.

use core::sync::atomic::{AtomicU64, Ordering};
use nt_user_callback::{CursorProbeEvent, CursorProbeKey, CursorProbeLedger, CursorProbeStage};

const ROWS: usize = 64;
const CENSUS_INTERVAL_100NS: u64 = 50_000_000;
// A noisy stream of unpinned MSG/callback values cannot evict an exact pinned queue sample.
static EXACT_LEDGER: CursorProbeLedger<ROWS> = CursorProbeLedger::new();
static PARTIAL_LEDGER: CursorProbeLedger<ROWS> = CursorProbeLedger::new();
static LAST_CENSUS: AtomicU64 = AtomicU64::new(0);
static PUMP_TRACES: AtomicU64 = AtomicU64::new(0);

/// A stage receipt is observational only. Its result and output length are not provider
/// authority; the caller decides whether client output actually settled.
pub(crate) fn trace_message_pump(
    stage: CursorProbeStage,
    key: CursorProbeKey,
    badge: Option<u64>,
    dispatch: u64,
    ssn: u64,
    result: u64,
    output_len: u32,
    message: Option<u32>,
    copied: bool,
) {
    if !crate::boot_progress_sealed() {
        return;
    }
    record(CursorProbeEvent {
        key,
        stage,
        dispatch,
        callback: 0,
        cursor: 0,
        value: ssn,
        auxiliary: result,
        pump: Some(nt_user_callback::PumpMessageReceipt {
            output_len,
            message,
            copied,
        }),
    });
    let n = PUMP_TRACES.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 512 && !n.is_power_of_two() {
        return;
    }
    crate::print_str(b"[cursor-owner-pump] stage=");
    crate::print_str(match stage {
        CursorProbeStage::PumpIngress => b"ingress".as_slice(),
        CursorProbeStage::PumpHandler => b"handler".as_slice(),
        CursorProbeStage::PumpDirect => b"direct-output-settled".as_slice(),
        CursorProbeStage::PumpRetained => b"retained-output-settled".as_slice(),
        _ => b"other".as_slice(),
    });
    crate::print_str(b" n/pi/pid/gen/tid/badge-known/badge/dispatch/ssn/result/len/message-known/message/copied=");
    for value in [
        n, key.pi, key.pid, key.generation, key.tid,
        u64::from(badge.is_some()), badge.unwrap_or(0), dispatch, ssn, result,
        u64::from(output_len), u64::from(message.is_some()), u64::from(message.unwrap_or(0)),
        u64::from(copied),
    ] {
        crate::print_str(b"/");
        crate::print_hex_u64(value);
    }
    crate::print_str(b"\n");
}

pub(crate) fn record(event: CursorProbeEvent) {
    if crate::boot_progress_sealed() {
        let ledger = if event.key.exact {
            &EXACT_LEDGER
        } else {
            &PARTIAL_LEDGER
        };
        let _ = ledger.try_record(event);
    }
}

/// A recent copied Get/Peek receipt can corroborate a separately staged DispatchMessage input.
/// Absence is unknown: rows may be overwritten, evicted, or unavailable during nested callbacks.
pub(crate) fn recent_copied_move_matches(
    owner: nt_user_callback::MouseMoveOwner,
    ssn: u64,
    input: &[u8],
) -> bool {
    let Some(snapshot) = PARTIAL_LEDGER.snapshot() else { return false };
    snapshot.rows.iter().flatten().any(|row| {
        let event = row.event;
        if !matches!(event.stage,
            CursorProbeStage::CopiedGetMove | CursorProbeStage::CopiedPeekMove)
        {
            return false;
        }
        let copied = nt_user_callback::MouseMoveFingerprint {
            owner: nt_user_callback::MouseMoveOwner {
                pi: event.key.pi,
                pid: event.key.pid,
                generation: event.key.generation,
                tid: event.key.tid,
            },
            hwnd: event.key.hwnd,
            time: event.value as u32,
            x: event.auxiliary as u32 as i32,
            y: (event.auxiliary >> 32) as u32 as i32,
        };
        nt_user_callback::dispatched_copied_mouse_move(copied, owner, ssn, input).is_some()
    })
}

/// Repeated snapshots are deliberate: a stationary cursor after input must remain visible even
/// when no later USER call occurs. A contended snapshot says unknown, never "no cursor event".
pub(crate) fn periodic_census(now_100ns: u64) {
    if !crate::boot_progress_sealed() {
        return;
    }
    let previous = LAST_CENSUS.load(Ordering::Relaxed);
    if previous != 0 && now_100ns.saturating_sub(previous) < CENSUS_INTERVAL_100NS {
        return;
    }
    if LAST_CENSUS
        .compare_exchange(previous, now_100ns, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let (Some(exact), Some(partial)) = (EXACT_LEDGER.snapshot(), PARTIAL_LEDGER.snapshot()) else {
        crate::print_str(b"[cursor-owner-census] unknown=contended\n");
        return;
    };
    print_snapshot(b"exact", exact);
    print_snapshot(b"partial", partial);
}

fn print_snapshot(kind: &[u8], snapshot: nt_user_callback::CursorProbeSnapshot<ROWS>) {
    crate::print_str(b"[cursor-owner-census] kind=");
    crate::print_str(kind);
    crate::print_str(b" total/collisions/evictions/invalid/partial/lost=");
    for value in [
        snapshot.total,
        snapshot.collisions,
        snapshot.evictions,
        snapshot.invalid,
        snapshot.partial,
        u64::from(snapshot.coverage_lost()),
    ] {
        crate::print_str(b"/");
        crate::print_u64(value);
    }
    crate::print_str(b"\n");
    for (slot, row) in snapshot.rows.iter().enumerate() {
        let Some(row) = row else {
            continue;
        };
        let key = row.event.key;
        let pump = row.event.pump;
        crate::print_str(b"[cursor-owner-census] kind=");
        crate::print_str(kind);
        crate::print_str(
            b" row/seq/count/stage/exact/pi/pid/gen/tid/hwnd/queue/cursor/dispatch/callback/value/aux/pump-known/output-len/message-known/message/copied=",
        );
        for value in [
            slot as u64,
            row.sequence,
            row.observations,
            row.event.stage as u8 as u64,
            u64::from(key.exact),
            key.pi,
            key.pid,
            key.generation,
            key.tid,
            key.hwnd,
            key.queue,
            row.event.cursor,
            row.event.dispatch,
            row.event.callback,
            row.event.value,
            row.event.auxiliary,
            u64::from(pump.is_some()),
            pump.map_or(0, |receipt| u64::from(receipt.output_len)),
            u64::from(pump.and_then(|receipt| receipt.message).is_some()),
            pump.and_then(|receipt| receipt.message).map_or(0, u64::from),
            u64::from(pump.is_some_and(|receipt| receipt.copied)),
        ] {
            crate::print_str(b"/");
            crate::print_hex_u64(value);
        }
        crate::print_str(b"\n");
    }
}
