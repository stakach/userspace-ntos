//! A driver-turn member's supervisor names a fault it refuses (#382 T3, KVM 48267466955).
//!
//! The member's VM fault was reported only by its message label (`fault-shape status=6004`).
//! The refused fault's IP and address are its first two message words; they must be logged
//! before the uncertain terminal.

const SUPERVISOR: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_supervisor.rs");

#[test]
fn a_refused_member_fault_reports_its_ip_and_address() {
    let entry = SUPERVISOR
        .split("extern \"C\" fn supervisor_entry")
        .nth(1)
        .expect("supervisor entry");
    // The fault message's first two words (IP, then the faulting address for a VM fault)
    // arrive in r10 and r8 and must be kept, not discarded.
    assert!(entry.contains("lateout(\"r10\") fault_ip"), "fault IP word kept");
    assert!(entry.contains("lateout(\"r8\") fault_addr"), "fault address word kept");
    let shape = entry
        .split("if info != FAULT_INFO")
        .nth(1)
        .expect("fault-shape check")
        .split("reply_binding::query(args.worker_tcb")
        .next()
        .unwrap();
    assert!(
        shape.contains("log_fault_words(fault_ip, fault_addr)"),
        "a refused fault shape names its IP and address before the uncertain terminal",
    );
    let words = SUPERVISOR
        .split("fn log_fault_words(")
        .nth(1)
        .expect("fault word receipt")
        .split("\n}\n")
        .next()
        .unwrap();
    for field in [" fault-ip=0x", " fault-addr=0x"] {
        assert!(words.contains(field), "receipt names {field}");
    }
}
