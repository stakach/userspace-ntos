//! Exercise the actual source-IOCTL handoff/done serial producers with the repeated
//! healthy page shapes observed in #878. The fixture supplies diagnostic observations;
//! it does not model successful physical dispatch or authorize shared-page effects.
use std::process::Command;

const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const IOCTL: &str = include_str!("../../../components/ntos-executive/src/hosted_kernel_win32k_source_ioctl.rs");
const STEADY: &str = include_str!("../../../components/ntos-executive/src/steady_trace.rs");
const FILTER: &str = include_str!("../../../components/ntos-executive/src/diagnostic_repeat_filter.rs");
const BUDGET: &str = include_str!("../../../components/ntos-executive/src/diagnostic_receipt_budget.rs");
const PACKET: &str = include_str!("../../../components/ntos-executive/src/hosted_source_terminal_packet.rs");
const TERMINAL: &str = include_str!("../../nt-io-manager/src/source_terminal.rs");

fn item<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect(signature);
    let end = source[start..].find("\n}").expect(signature) + start + 2;
    &source[start..end]
}

fn packet_method(signature: &str) -> &str {
    let start = PACKET.find(signature).expect(signature);
    let end = PACKET[start..].find("\n    }").expect(signature) + start + 6;
    &PACKET[start..end]
}

#[test]
fn actual_source_ioctl_producers_bound_healthy_repeats_and_keep_rare_receipts() {
    let mut fixture = format!(
        "mod diagnostic_receipt_budget {{ {BUDGET} }}\n\
         mod diagnostic_repeat_filter {{ {FILTER} }}\nmod steady_trace {{ {} }}\n{SUPPORT}",
        STEADY.split("\n/// Facts captured for a sampled mounted receive record.")
            .next().unwrap(),
    );
    fixture.push_str("\n#[derive(Clone, Copy)]\n");
    fixture.push_str(item(GLUE, "pub(crate) struct SourceIoctlPageObservation"));
    for (source, signature) in [
        (GLUE, "impl SourceIoctlPageObservation"),
        (GLUE, "fn source_ioctl_handoff_sample("),
        (GLUE, "unsafe fn trace_source_ioctl_handoff("),
        (IOCTL, "unsafe fn trace_direct_terminal_done("),
    ] {
        fixture.push('\n');
        fixture.push_str(item(source, signature));
    }
    // Use the actual prepare/commit states and read-only packet methods. Only the
    // physical allocation retirement is modeled; the committed state is advanced
    // by the real OriginCommitPhase transition contract in the fixture below.
    for signature in [
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub enum OriginCommitPhase",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub enum OriginCommitObservation",
        "impl OriginCommitPhase",
        "pub enum TerminalPreparePhase<Owner>",
        "impl<Owner> TerminalPreparePhase<Owner>",
    ] {
        fixture.push('\n');
        fixture.push_str(item(TERMINAL, signature));
    }
    fixture.push_str("\nimpl Packet {\n");
    for signature in ["pub(super) fn indeterminate(", "pub(super) fn packet_address(", "pub(super) fn progress("] {
        // The real packet lives in a module, so lower pub(super) visibility for
        // our root-level extraction without changing the observation body.
        fixture.push_str(&packet_method(signature).replace("pub(super)", "pub(crate)"));
        fixture.push('\n');
    }
    fixture.push_str(&packet_method("pub(super) fn committed_and_retired(")
        .replace("pub(super)", "pub(crate)"));
    fixture.push('\n');
    fixture.push_str("}\n");
    fixture.push_str(CASES);

    let dir = std::env::temp_dir().join(format!(
        "ntos-source-ioctl-trace-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
    ));
    std::fs::create_dir(&dir).unwrap();
    let source = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&source, fixture).unwrap();
    let compile = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&source).arg("-o").arg(&binary).output().unwrap();
    assert!(compile.status.success(), "actual trace fixture compile:\n{}",
        String::from_utf8_lossy(&compile.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(dir);
    assert!(result.status.success(), "actual trace fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use std::sync::{Mutex, atomic::{AtomicBool, AtomicU64, Ordering}};
static OUTPUT: Mutex<String> = Mutex::new(String::new());
static PAGE: Mutex<Option<SourceIoctlPageObservation>> = Mutex::new(None);
static ROOT: AtomicBool = AtomicBool::new(true);
static SOURCE_IOCTL_HANDOFF_TRACES: AtomicU64 = AtomicU64::new(0);
static DIRECT_TERMINAL_DONE_TRACES: AtomicU64 = AtomicU64::new(0);

fn diagnostic_time_100ns() -> Option<u64> { None }
mod serial_records {
    pub fn is_root_executor() -> bool { super::ROOT.load(super::Ordering::Relaxed) }
}
mod win32k_subsystem {
    pub const WIN32K_REQUEST_SOURCE_IOCTL_TERMINAL: u64 = 4;
    pub const WIN32K_REQUEST_USER_ORIGIN: u64 = 1 << 63;
}
mod nt_video_miniport {
    pub mod dirty_rect { pub const IOCTL_PRESENT_DIRTY_RECT: u32 = 0x0023_2480; }
}
mod win32k_glue {
    pub unsafe fn source_ioctl_page_observation() -> super::SourceIoctlPageObservation {
        super::PAGE.lock().unwrap().expect("sampled page")
    }
}
fn print_str(bytes: &[u8]) {
    OUTPUT.lock().unwrap().push_str(std::str::from_utf8(bytes).unwrap());
}
fn print_hex_u64(value: u64) {
    print_str(format!("0x{value:016x}").as_bytes());
}
fn lines() -> Vec<String> {
    std::mem::take(&mut *OUTPUT.lock().unwrap()).lines().map(str::to_owned).collect()
}
fn reset(counter: &AtomicU64) {
    counter.store(0, Ordering::Relaxed);
    assert!(lines().is_empty());
    ROOT.store(true, Ordering::Relaxed);
}
fn has_sample(lines: &[String], sample: u64) -> bool {
    // The sample is the first hexadecimal field in both native record schemas.
    lines.iter().any(|line| line.split('/').find(|field| field.starts_with("0x"))
        == Some(format!("0x{sample:016x}").as_str()))
}

#[derive(Clone, Copy)]
struct Route { domain: u64, domain_generation: u64, executor: u64 }
impl Route { fn identity(self) -> Self { self } }
#[derive(Clone, Copy)]
struct Lane { index: usize, generation: u64 }
#[derive(Clone, Copy)]
struct Dispatch { lane: Lane, epoch: u64 }
impl Dispatch {
    fn lane(self) -> Lane { self.lane }
    fn epoch(self) -> u64 { self.epoch }
}
type Phase = OriginCommitPhase;
#[derive(Clone, Copy)]
struct Allocation(u64);
impl Allocation {
    fn packet_lease(self) -> Self { self }
    fn address(self) -> u64 { self.0 }
}
struct Packet {
    allocation: Option<Allocation>,
    prepare: TerminalPreparePhase<()>,
    commit: Phase,
}
impl Packet {
    fn origin_acked(address: u64) -> Self {
        use OriginCommitObservation as Event;
        let mut packet = Self { allocation: Some(Allocation(address)),
            prepare: TerminalPreparePhase::Published, commit: Phase::CaptureBefore };
        for event in [Event::CapturedBefore, Event::CommandPublished, Event::ReturnedSuccess, Event::AckValidated] {
            packet.commit = packet.commit.observe(event).unwrap();
        }
        assert_eq!(packet.commit, Phase::RetirePacket);
        packet
    }

    fn finished(address: u64) -> Self {
        let mut packet = Self::origin_acked(address);
        // The actual RetainedTerminalPacket::finish clears only its inner allocation
        // on successful physical retirement, and consumes the PacketRetired event.
        packet.allocation = None;
        packet.commit = packet.commit.observe(OriginCommitObservation::PacketRetired).unwrap();
        assert_eq!(packet.commit, Phase::Complete);
        assert_eq!(packet.packet_address(), None);
        assert!(!packet.indeterminate());
        assert!(packet.committed_and_retired());
        packet
    }
}

struct Work {
    route: Route, dispatch: Dispatch, reply: u64, nonce: u64, token: u64,
    source_address: u64, source_ticket: u64, source_generation: u64, code: u32,
    terminal_packet: Option<Packet>, terminal_acknowledged: bool,
    terminal_ack_receipt: Option<()>, reply_acked: bool, resources_committed: bool, origin_committed: bool,
    indeterminate: bool, pending: bool, discarding: bool, cancel_requested: bool,
    cancellation_terminal: bool, awaiting_page_handoff: bool, terminal: Option<(u32, u64)>,
    kernel_job_owner: Option<()>,
}

fn active_page(shape: u64, id: u64) -> SourceIoctlPageObservation {
    SourceIoctlPageObservation {
        header_dispatch: id, request_kind: win32k_subsystem::WIN32K_REQUEST_USER_ORIGIN,
        request_ssn: 4098, client_pi: shape, client_tid: shape + 10,
        client_badge: shape + 20, holder_kind: 2, holder_dispatch: id,
        holder_lane_generation: 1, holder_client_generation: 21,
    }
}

fn work(shape: u64, id: u64) -> Work {
    Work {
        route: Route { domain: shape, domain_generation: 17, executor: 2 },
        dispatch: Dispatch { lane: Lane { index: 11, generation: 1 }, epoch: id },
        reply: id + 17, nonce: id + 18, token: id + 19, source_address: 0x1000 + id * 8,
        source_ticket: id + 20, source_generation: id + 21,
        code: nt_video_miniport::dirty_rect::IOCTL_PRESENT_DIRTY_RECT,
        terminal_packet: Some(Packet::finished(0x2000 + id * 8)), terminal_acknowledged: true, terminal_ack_receipt: None,
        reply_acked: true, resources_committed: true, origin_committed: true, indeterminate: false,
        pending: false, discarding: false, cancel_requested: false,
        cancellation_terminal: false, awaiting_page_handoff: false,
        terminal: Some((0, 0)), kernel_job_owner: None,
    }
}

unsafe fn handoff(shape: u64, id: u64, length: u64, prior: u64,
    parent_selected: bool, parent_restored: bool, completed: bool, header_matches: bool)
{
    // Same stable page shape as the common #878 return line, with changing
    // dispatch and packet identities. A retained holder is not implied.
    let before = SourceIoctlPageObservation {
        holder_kind: 0, holder_dispatch: 0, holder_lane_generation: 0,
        holder_client_generation: 0, ..active_page(shape, id - 1)
    };
    let after = SourceIoctlPageObservation {
        header_dispatch: id + u64::from(!header_matches),
        request_kind: win32k_subsystem::WIN32K_REQUEST_SOURCE_IOCTL_TERMINAL,
        request_ssn: 0, client_tid: 0, client_badge: 0, ..before
    };
    trace_source_ioctl_handoff(b"return", id, 0x1000 + id * 8, length, prior,
        parent_selected, parent_restored, completed, before, after);
}

unsafe fn done(work: &Work, page: SourceIoctlPageObservation, nested: bool) {
    *PAGE.lock().unwrap() = Some(page);
    trace_direct_terminal_done(work, nested);
}
"#;

const CASES: &str = r#"
#[test]
fn completed_handoff_repeats_keep_exact_first_and_power_of_two_samples() {
    reset(&SOURCE_IOCTL_HANDOFF_TRACES);
    for id in 2..=2049 {
        unsafe { handoff(7, id, 128, 0, false, false, true, true); }
    }
    let records = lines();
    assert!(has_sample(&records, 1));
    assert!(has_sample(&records, 1024));
    assert!(has_sample(&records, 2048));
    assert!(records[0].contains("return/0x0000000000000001/0x0000000000000002/0x0000000000001010/0x0000000000000080/"));
    assert!(records.len() <= 16, "one healthy shape printed {} times", records.len());
}

#[test]
fn changed_handoff_shape_and_rare_lifecycle_keep_previously_admitted_receipts() {
    reset(&SOURCE_IOCTL_HANDOFF_TRACES);
    SOURCE_IOCTL_HANDOFF_TRACES.store(2000, Ordering::Relaxed);
    unsafe {
        handoff(8, 2, 128, 0, false, false, true, true);
        handoff(8, 3, 136, 0, false, false, true, true);
        handoff(8, 4, 128, 2, true, true, true, true);
        handoff(8, 5, 128, 2, true, false, false, true);
        handoff(8, 6, 128, 0, false, false, true, false);
    }
    let records = lines();
    for sample in 2001..=2005 {
        assert!(has_sample(&records, sample), "missing changed or unusual handoff {sample}");
    }
}

#[test]
fn successful_nested_present_repeats_keep_exact_first_and_power_of_two_samples() {
    reset(&DIRECT_TERMINAL_DONE_TRACES);
    for id in 1..=2048 {
        unsafe { done(&work(9, id), active_page(9, id + 100), true); }
    }
    let records = lines();
    assert!(has_sample(&records, 1));
    assert!(has_sample(&records, 1024));
    assert!(has_sample(&records, 2048));
    assert!(records[0].contains("/0x0000000000232480/0x0000000000000000/0x0000000000000001/"));
    assert!(records.len() <= 16, "one healthy nested-present shape printed {} times", records.len());
}

#[test]
fn changed_present_and_explicit_ack_and_unusual_terminal_keep_previously_admitted_receipts() {
    reset(&DIRECT_TERMINAL_DONE_TRACES);
    DIRECT_TERMINAL_DONE_TRACES.store(2000, Ordering::Relaxed);
    let mut present = work(10, 1);
    unsafe {
        done(&present, active_page(10, 101), true);
        present.route.domain_generation += 1;
        done(&present, active_page(10, 102), true);
        present.terminal_ack_receipt = Some(());
        done(&present, active_page(10, 103), true);
        present.terminal_ack_receipt = None;
        present.indeterminate = true;
        done(&present, active_page(10, 104), true);
        present.indeterminate = false;
        present.code = 0x230800;
        done(&present, active_page(10, 105), true);
        present.code = nt_video_miniport::dirty_rect::IOCTL_PRESENT_DIRTY_RECT;
        done(&present, active_page(10, 106), false);
        let mut mismatch = active_page(10, 107);
        mismatch.holder_dispatch += 1;
        done(&present, mismatch, true);
        present.terminal = Some((0xc0000001, 0));
        done(&present, active_page(10, 108), true);
        present.terminal = Some((0, 1));
        done(&present, active_page(10, 109), true);
        present.terminal = Some((0, 0));
        present.origin_committed = false;
        done(&present, active_page(10, 110), true);
    }
    let records = lines();
    for sample in 2001..=2010 {
        assert!(has_sample(&records, sample), "missing changed or unusual terminal {sample}");
    }
}

#[test]
fn absent_unretired_and_uncertain_packet_wrappers_remain_exceptional() {
    reset(&DIRECT_TERMINAL_DONE_TRACES);
    DIRECT_TERMINAL_DONE_TRACES.store(2000, Ordering::Relaxed);
    let mut present = work(14, 1);
    unsafe {
        // Only the real finished wrapper, not an absent outer option, is ordinary.
        done(&present, active_page(14, 101), true);
        present.terminal_packet = None;
        done(&present, active_page(14, 102), true);
        done(&present, active_page(14, 103), true);
        present.terminal_packet = Some(Packet::origin_acked(0x3010));
        done(&present, active_page(14, 104), true);
        present.terminal_packet = Some(Packet { allocation: None,
            prepare: TerminalPreparePhase::Publish, commit: Phase::CaptureBefore });
        done(&present, active_page(14, 105), true);
        present.terminal_packet = Some(Packet { allocation: None,
            prepare: TerminalPreparePhase::Indeterminate, commit: Phase::Indeterminate });
        done(&present, active_page(14, 106), true);
        present.terminal_packet = Some(Packet { allocation: Some(Allocation(0x3020)),
            prepare: TerminalPreparePhase::Published, commit: Phase::Complete });
        done(&present, active_page(14, 107), true);
    }
    let records = lines();
    for sample in 2001..=2007 {
        assert!(has_sample(&records, sample), "missing exceptional or changed packet state {sample}");
    }
}

#[test]
fn existing_root_cutoff_keeps_bounded_page_observations_and_power_of_two_receipts() {
    reset(&SOURCE_IOCTL_HANDOFF_TRACES);
    reset(&DIRECT_TERMINAL_DONE_TRACES);
    SOURCE_IOCTL_HANDOFF_TRACES.store(2047, Ordering::Relaxed);
    DIRECT_TERMINAL_DONE_TRACES.store(2047, Ordering::Relaxed);
    unsafe {
        handoff(12, 2, 128, 0, false, false, true, true);
        done(&work(12, 2), active_page(12, 102), true);
        handoff(12, 3, 136, 2, true, false, false, false);
        let mut unusual = work(13, 3);
        unusual.terminal_ack_receipt = Some(());
        // A post-cutoff nonrepresentative sample does not read the page.
        *PAGE.lock().unwrap() = None;
        trace_direct_terminal_done(&unusual, true);
        SOURCE_IOCTL_HANDOFF_TRACES.store(4095, Ordering::Relaxed);
        DIRECT_TERMINAL_DONE_TRACES.store(4095, Ordering::Relaxed);
        handoff(12, 4, 128, 0, false, false, true, true);
        done(&work(12, 4), active_page(12, 104), true);
    }
    let records = lines();
    assert_eq!(records.len(), 4);
    assert_eq!(records.iter().filter(|r| has_sample(std::slice::from_ref(r), 2048)).count(), 2);
    assert_eq!(records.iter().filter(|r| has_sample(std::slice::from_ref(r), 4096)).count(), 2);
}

#[test]
fn existing_off_root_sampling_keeps_first_and_power_of_two_receipts() {
    reset(&SOURCE_IOCTL_HANDOFF_TRACES);
    reset(&DIRECT_TERMINAL_DONE_TRACES);
    ROOT.store(false, Ordering::Relaxed);
    SOURCE_IOCTL_HANDOFF_TRACES.store(2047, Ordering::Relaxed);
    DIRECT_TERMINAL_DONE_TRACES.store(2047, Ordering::Relaxed);
    for id in 2..=4 {
        unsafe {
            handoff(11, id, 128, 0, false, false, true, true);
            done(&work(11, id), active_page(11, id + 100), true);
        }
    }
    let records = lines();
    assert_eq!(records.len(), 2);
    assert!(records.iter().all(|record| has_sample(std::slice::from_ref(record), 2048)));
    ROOT.store(true, Ordering::Relaxed);
}
"#;
