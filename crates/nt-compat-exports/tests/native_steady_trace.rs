//! Exercise the actual steady diagnostic-stream budget: a success line prints once per shape,
//! repeats are counted, and each stream keeps its own fingerprints.
use std::sync::Mutex;

static OUTPUT: Mutex<String> = Mutex::new(String::new());

fn diagnostic_time_100ns() -> Option<u64> { None }
fn print_str(bytes: &[u8]) { OUTPUT.lock().unwrap().push_str(std::str::from_utf8(bytes).unwrap()); }
mod serial_records { pub fn is_root_executor() -> bool { true } }

#[path = "../../../components/ntos-executive/src/steady_trace.rs"]
mod steady_trace;
#[path = "../../../components/ntos-executive/src/diagnostic_receipt_budget.rs"]
mod diagnostic_receipt_budget;
#[path = "../../../components/ntos-executive/src/diagnostic_repeat_filter.rs"]
mod diagnostic_repeat_filter;

use steady_trace::{admit, Stream};

/// The only test using the global receipts, so the census counts are exact.
#[test]
fn each_shape_prints_once_and_repeats_are_counted() {
    // A user-callback round trip repeated 1,000 times prints each of its lines once.
    let mut printed = 0;
    for _ in 0..1000 {
        for line in [&b"parked"[..], b"completed", b"yielded"] {
            printed += usize::from(admit(Stream::UserCallback, &[line]));
        }
    }
    assert_eq!(printed, 3);

    // A distinct shape (another window message) is a first sighting of its own.
    assert!(admit(Stream::UserCallback, &[b"selected", &0u32.to_le_bytes(), &0x10u32.to_le_bytes()]));
    assert!(admit(Stream::UserCallback, &[b"selected", &0u32.to_le_bytes(), &0x81u32.to_le_bytes()]));
    assert!(!admit(Stream::UserCallback, &[b"selected", &0u32.to_le_bytes(), &0x10u32.to_le_bytes()]));

    // The same fields in another stream are not the same observation.
    assert!(admit(Stream::Win32kInitPhase, &[b"parked"]));
    assert!(admit(Stream::CallbackPumpStage, &[b"enter"]));
    assert!(!admit(Stream::CallbackPumpStage, &[b"enter"]));

    assert!(admit(Stream::SourceIoctlHandoff, &[b"completed"]));
    assert!(!admit(Stream::SourceIoctlHandoff, &[b"completed"]));
    assert!(admit(Stream::SourceIoctlDirectDone, &[b"completed"]));
    assert!(!admit(Stream::SourceIoctlDirectDone, &[b"completed"]));
    steady_trace::note_mounted_receive_suppressed();

    steady_trace::print_census();
    let output = std::mem::take(&mut *OUTPUT.lock().unwrap());
    assert_eq!(output, "[census] steady-trace first/repeats/untracked/untracked-suppressed: \
        user-callback=5/2998/0/0 win32k-init-phase=1/0/0/0 callback-pump-stage=1/1/0/0 \
        source-ioctl-handoff=1/1/0/0 source-ioctl-direct-done=1/1/0/0 \
        mounted-receive-suppressed=1\n");
}

#[test]
fn mounted_receive_repeat_policy_requires_both_future_deadlines_to_cover_retry() {
    use steady_trace::MountedReceiveObservation;
    let healthy = MountedReceiveObservation {
        physical_irp: 0, claimable: Some(true), now: 100_001, retry: Some(120_003),
        rearm_requested: false, pit_armed: true, pit_wake: 120_003,
        pit_source: 6, pit_deadline: 120_003, tick_pending: 0,
    };
    for sample in [2, 3, 4] {
        assert!(healthy.suppress_repeat(sample, false));
        assert!(!healthy.suppress_repeat(sample, true));
    }
    for sample in [0, 1, 5, 8, 16, 32, u64::MAX] {
        assert!(!healthy.suppress_repeat(sample, false));
    }
    for observation in [
        MountedReceiveObservation { physical_irp: 1, ..healthy },
        MountedReceiveObservation { claimable: None, ..healthy },
        MountedReceiveObservation { claimable: Some(false), ..healthy },
        MountedReceiveObservation { retry: None, ..healthy },
        MountedReceiveObservation { retry: Some(healthy.now), ..healthy },
        MountedReceiveObservation { retry: Some(u64::MAX), ..healthy },
        MountedReceiveObservation { rearm_requested: true, ..healthy },
        MountedReceiveObservation { pit_armed: false, ..healthy },
        MountedReceiveObservation { pit_wake: healthy.now, ..healthy },
        MountedReceiveObservation { pit_wake: 120_004, ..healthy },
        MountedReceiveObservation { pit_source: 0, ..healthy },
        MountedReceiveObservation { pit_deadline: healthy.now, ..healthy },
        MountedReceiveObservation { pit_deadline: 120_004, ..healthy },
        MountedReceiveObservation { pit_deadline: u64::MAX, ..healthy },
        MountedReceiveObservation { tick_pending: 1, ..healthy },
    ] {
        assert!(!observation.suppress_repeat(2, false));
    }
}
