//! Post-seal, bounded cursor diagnostics shared by the root and USER provider image frames.

use core::sync::atomic::{AtomicU64, Ordering};
use nt_user_callback::{CursorProbeEvent, CursorProbeLedger};

const ROWS: usize = 64;
const CENSUS_INTERVAL_100NS: u64 = 50_000_000;
// A noisy stream of unpinned MSG/callback values cannot evict an exact pinned queue sample.
static EXACT_LEDGER: CursorProbeLedger<ROWS> = CursorProbeLedger::new();
static PARTIAL_LEDGER: CursorProbeLedger<ROWS> = CursorProbeLedger::new();
static LAST_CENSUS: AtomicU64 = AtomicU64::new(0);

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
        crate::print_str(b"[cursor-owner-census] kind=");
        crate::print_str(kind);
        crate::print_str(
            b" row/seq/count/stage/exact/pi/pid/gen/tid/hwnd/queue/cursor/dispatch/callback/value/aux=",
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
        ] {
            crate::print_str(b"/");
            crate::print_hex_u64(value);
        }
        crate::print_str(b"\n");
    }
}
