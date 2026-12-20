//! A parked mounted CREATE keeps its exact Executive File owner through terminal delivery.

#[path = "../../../components/ntos-executive/src/mounted_create_owner_snapshot.rs"]
mod mounted_create_owner_snapshot;

use mounted_create_owner_snapshot::{OwnerKey, OwnerSnapshot, Phase};

const HANDOFF: &str = include_str!("../../../components/ntos-executive/src/file_dispatch_handoff.rs");
const DELIVERY: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const EXEC: &str = include_str!("../../../components/ntos-executive/src/main.rs");

fn key(irp: u64, slot: u64, generation: u64, device: u64, physical: u64) -> OwnerKey {
    OwnerKey { table: 7, slot, generation, irp, file: irp + 100, device,
        physical, logical: 9 }
}

#[test]
fn stale_owner_cannot_inherit_terminal_reply_or_ack_from_another_create() {
    let snapshot = OwnerSnapshot::new();
    let a = key(130, 2, 4, 19, 5);
    let b = key(131, 2, 5, 19, 5);
    assert!(snapshot.park(a, 0, 24, 0xabc, 0x1234, 8, 2, 100));
    assert!(snapshot.park(b, 1, 25, 0xdef, 0x5678, 12, 3, 200));
    assert!(!snapshot.advance(a, Phase::Terminal, 0, 0, 300));
    assert!(!snapshot.advance(OwnerKey { device: 20, ..b }, Phase::Terminal, 0, 0, 301));
    assert!(!snapshot.advance(OwnerKey { physical: 6, ..b }, Phase::Terminal, 0, 0, 302));
    assert!(!snapshot.advance(OwnerKey { logical: 10, ..b }, Phase::Terminal, 0, 0, 303));
    let before = snapshot.read().unwrap();
    assert_eq!(before.key, b);
    assert_eq!(before.phase, Phase::Parked);
    assert_eq!(before.delivery, 0);
    assert_eq!(before.parked_100ns, 200);
    assert_eq!(before.terminal_100ns, None);
    assert_eq!(before.reply_100ns, None);
    assert_eq!(before.ack_100ns, None);
    assert!(snapshot.advance(b, Phase::Terminal, 0, 0, 400));
    assert_eq!(snapshot.read().unwrap().delivery, 0,
        "a provider terminal is not Reply publication or backend ACK");
    assert!(snapshot.advance(b, Phase::Terminal, 0, 0, 450));
    assert_eq!(snapshot.read().unwrap().terminal_100ns, Some(400),
        "a repeated terminal cannot reset its first observed timestamp");
    assert!(snapshot.advance(b, Phase::ReplyPublished, 0, 1 << 7, 500));
    assert_eq!(snapshot.read().unwrap().delivery & (1 << 8), 0);
    assert!(snapshot.advance(b, Phase::BackendAcked, 0, (1 << 7) | (1 << 8), 600));
    let acked = snapshot.read().unwrap();
    assert_eq!(acked.delivery, (1 << 7) | (1 << 8));
    assert_eq!((acked.parked_100ns, acked.terminal_100ns,
        acked.reply_100ns, acked.ack_100ns),
        (200, Some(400), Some(500), Some(600)));
    assert!(snapshot.advance(b, Phase::BackendAcked, 0, (1 << 7) | (1 << 8), 650));
    assert_eq!(snapshot.read().unwrap().ack_100ns, Some(600),
        "a repeated ACK cannot reset its first observed timestamp");
    assert!(!snapshot.advance(a, Phase::BackendAcked, 0, 0, 700));
    assert_eq!(snapshot.read().unwrap(), acked,
        "a stale owner must not change the observed timing or delivery");
}

#[test]
fn native_wiring_observes_exact_park_and_delivery_without_census_borrow() {
    assert!(HANDOFF.contains("mounted_create_owner_trace::park_exact"));
    assert!(DELIVERY.contains("mounted_create_owner_trace::terminal_exact"));
    assert!(DELIVERY.contains("mounted_create_owner_trace::reply_exact"));
    assert!(DELIVERY.contains("mounted_create_owner_trace::ack_exact"));
    assert!(EXEC.contains("service_sec_image::mounted_create_owner_trace::print_snapshot()"));
    let census = EXEC.split("pub(crate) fn census_tick_static(").nth(1).unwrap()
        .split("fn print_add_device_rollback_census").next().unwrap();
    assert!(!census.contains("PENDING_FILE_IO"));
    assert!(!census.contains("MOUNT_CREATE_QUEUE"));
}

#[test]
fn mounted_receive_trace_preserves_unhealthy_and_prolonged_samples() {
    use std::process::Command;
    let source = include_str!("../../../components/ntos-executive/src/mounted_create_owner_trace.rs");
    let start = source.find("pub(crate) fn receive_boundary_snapshot() {").unwrap();
    let end = start + source[start..].find("\n/// Join one exact lookup").unwrap();
    let steady = include_str!("../../../components/ntos-executive/src/steady_trace.rs");
    // The old native sampler has no early-repeat policy. Its actual function still compiles
    // against this fixture, so the regression fails on the observed output, not a new API.
    let policy = steady.find("/// Facts captured for a sampled mounted receive record.")
        .map(|start| &steady[start..start + steady[start..]
            .find("pub(crate) fn note_mounted_receive_suppressed()").unwrap()])
        .unwrap_or("");
    let timer = include_str!("../../nt-kernel-exec/src/timer.rs");
    let pit_start = timer.find("pub const fn pit_oneshot_covers_deadline(").unwrap();
    let pit_end = pit_start + timer[pit_start..].find("\n/// Authority to reuse").unwrap();
    let support = include_str!("native_mounted_receive_trace_fixture.rs.txt");
    let cases = include_str!("native_mounted_receive_trace_cases.rs.txt");
    let fixture = format!(r#"{support}
        mod nt_kernel_exec {{ {} }}
        mod steady_trace {{
            use super::*;
            {policy}
            pub fn note_mounted_receive_suppressed() {{ SUPPRESSED.fetch_add(1, Ordering::Relaxed); }}
        }}
        mod native_trace {{
            use super::*;
            static LAST: Snapshot = Snapshot;
            static RECEIVE_OWNER_IRP: AtomicU64 = AtomicU64::new(0);
            static RECEIVE_OWNER_SAMPLES: AtomicU64 = AtomicU64::new(0);
            pub fn reset_ordinals() {{
                RECEIVE_OWNER_IRP.store(0, Ordering::Relaxed);
                RECEIVE_OWNER_SAMPLES.store(0, Ordering::Relaxed);
            }}
            {}
        }}
        {cases}
        "#, &timer[pit_start..pit_end], &source[start..end]);
    let directory = std::env::temp_dir().join(format!("nt-mounted-receive-{}-{}",
        std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    std::fs::write(&input, fixture).unwrap();
    let mut failures = String::new();
    for debug in [false, true] {
        let binary = directory.join(if debug { "debug-tests" } else { "normal-tests" });
        let mut rustc = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
        rustc.args(["--edition=2021", "--test", "-Awarnings"]);
        if debug { rustc.args(["--cfg", "mounted_receive_debug"]); }
        let compiled = rustc.arg(&input).arg("-o").arg(&binary).output().unwrap();
        if !compiled.status.success() {
            failures.push_str(&format!("debug={debug}: fixture must compile:\n{}\n", String::from_utf8_lossy(&compiled.stderr)));
            continue;
        }
        let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
        if !result.status.success() {
            failures.push_str(&format!("debug={debug}: native trace contract failed:\n{}{}\n",
                String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr)));
        }
    }
    let _ = std::fs::remove_dir_all(&directory);
    assert!(failures.is_empty(), "{failures}");
}
