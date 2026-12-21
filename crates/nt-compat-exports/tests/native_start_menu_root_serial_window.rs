//! #620: account Root's inclusive diagnostic record cost within the exact Start
//! request-to-position observation. Source guards authenticate the native endpoints;
//! executable extraction covers the actual bounded sample, delta and receipt helpers.
use std::process::Command;

const TRACE: &str = include_str!("../../../components/ntos-executive/src/start_menu_latency_trace.rs");
const PHASE: &str = include_str!("../../nt-hosted-runtime/src/start_menu_phase.rs");

fn block<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let open = start + source[start..].find('{').expect("item body");
    let mut depth = 0;
    for (offset, byte) in source[open..].bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unclosed {marker}");
}

#[test]
fn native_serial_window_samples_the_exact_request_and_position_before_cutoff_diagnostics() {
    let request = block(TRACE, "fn copied_back_request(");
    let request_clock = request.find("let now = monotonic_time_100ns()").unwrap();
    let capture = request.find("capture_root_serial(now)").expect("root serial baseline at request");
    let arm = request.find("PHASES)).arm(request)").unwrap();
    let deposit = request.find("Some(RuntimeRow {").unwrap();
    assert!(request_clock < capture && capture < arm && arm < deposit);
    assert!(request[deposit..].contains("serial_start"));

    let position = block(TRACE, "fn positioned_window(");
    let position_clock = position.find("let at_100ns = monotonic_time_100ns()").unwrap();
    let capture = position.find("capture_root_serial(at_100ns)").expect("root serial cutoff at position");
    let geometry = position.find("geometry_position_result(").unwrap();
    let accepted = position.find("observe_position(StartMenuPositionEvent {").unwrap();
    let delta = position.find("root_serial_delta(").expect("exact RuntimeRow delta");
    let complete = position.find("row.completion = Some(observation)").unwrap();
    let receipt = position.find("print_root_serial_window(").expect("one accepted-window receipt");
    assert!(position_clock < capture && capture < geometry && geometry < accepted);
    assert!(accepted < delta && delta < complete && complete < receipt);
    assert!(position[delta..complete].contains("badge, observation, at_100ns, end"));
    assert!(position[receipt..].contains("badge, observation, at_100ns, serial_delta"));
    assert_eq!(TRACE.matches("capture_root_serial(").count(), 3,
        "two endpoint samples and one definition; no per-call sampling");
    assert_eq!(TRACE.matches("print_root_serial_window(").count(), 2,
        "one accepted-position receipt and one definition; no per-call log");
}

/// The pure timing snapshot's finish is the actual settlement cutoff. Both summaries must
/// explicitly name that endpoint; the position timestamp in a retained phase is its candidate.
#[test]
fn both_aggregate_and_serial_receipts_name_request_and_settlement_cutoff() {
    let aggregate = block(TRACE, "fn print_confirmed_call_summary(");
    for field in ["request-100ns={}", "cutoff-100ns={}", "snapshot.request_at_100ns", "snapshot.finish_at_100ns"] {
        assert!(aggregate.contains(field), "aggregate must expose exact cutoff: {field}");
    }
    let serial = block(TRACE, "fn print_root_serial_window(");
    for field in ["request-100ns={}", "position-100ns={}", "cutoff-100ns={}"] {
        assert!(serial.contains(field), "serial receipt must expose candidate and cutoff: {field}");
    }
}

#[test]
fn actual_serial_window_classifies_only_exact_monotonic_root_counter_samples() {
    let mut fixture = SUPPORT.to_string();
    fixture.push_str(&format!("\nmod phase {{\n{PHASE}\n}}\nuse phase::*;\n"));
    for name in ["struct RootSerialStamp {", "struct RootSerialDelta {"] {
        fixture.push_str("\n#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n");
        fixture.push_str(block(TRACE, name));
    }
    fixture.push('\n');
    fixture.push_str(block(TRACE, "fn capture_root_serial("));
    fixture.push_str("\nimpl RuntimeRow {\n");
    fixture.push_str(block(TRACE, "fn root_serial_delta("));
    fixture.push_str("\n}\n");
    fixture.push_str(block(TRACE, "fn print_root_serial_window("));
    fixture.push_str(CASES);
    let dir = std::env::temp_dir().join(format!("ntos-start-root-serial-{}-{}",std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compile = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    let result = if compile.status.success() {
        Some(Command::new(&binary).arg("--test-threads=1").output().unwrap())
    } else { None };
    let _ = std::fs::remove_dir_all(&dir);
    assert!(compile.status.success(), "actual Root serial window fixture:\n{}", String::from_utf8_lossy(&compile.stderr));
    let result = result.unwrap();
    assert!(result.status.success(), "actual Root serial window fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use std::sync::{Mutex,atomic::{AtomicBool, AtomicU64, Ordering}};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SpanOwner { process_index: usize, process_generation: u64, thread_id: u64, thread_generation: u64 }
#[derive(Clone, Copy)]
struct RuntimeRow {
    owner: SpanOwner, badge: u64, request_dispatch_id: u64,
    completion: Option<StartMenuPositionObservation>, serial_start: Option<RootSerialStamp>,
}
static ROOT: AtomicBool = AtomicBool::new(true);
static TSC: AtomicU64 = AtomicU64::new(0);
static SUPPLIED: AtomicU64 = AtomicU64::new(0);
static RECORD_BYTES: AtomicU64 = AtomicU64::new(0);
static RECORD_TICKS: AtomicU64 = AtomicU64::new(0);
static RECEIPTS: Mutex<Vec<String>> = Mutex::new(Vec::new());
fn disk_census_ticks() -> u64 { TSC.load(Ordering::Relaxed) }
mod serial_records {
    use super::*;
    pub fn is_root_executor() -> bool { ROOT.load(Ordering::Relaxed) }
    pub fn root_serial_bytes() -> u64 { SUPPLIED.load(Ordering::Relaxed) }
    pub fn root_record_cost() -> (u64,u64) {
        (RECORD_BYTES.load(Ordering::Relaxed),RECORD_TICKS.load(Ordering::Relaxed))
    }
    pub fn print_exact_line(args: std::fmt::Arguments<'_>) {
        let record = args.to_string();
        assert!(record.len()+2 <= 512, "bounded standalone receipt");
        RECEIPTS.lock().unwrap().push(record);
    }
}
"#;

const CASES: &str = r#"
const OWNER: SpanOwner = SpanOwner { process_index: 24, process_generation: 21, thread_id: 616, thread_generation: 1 };
const OBS: StartMenuPositionObservation = StartMenuPositionObservation { owner: OWNER,
    source_hwnd: 12, positioned_hwnd: 19, request_dispatch_id: 73, position_dispatch_id: 81,
    request_at_100ns: 100, position_at_100ns: 200, elapsed_100ns: 100 };
const START: RootSerialStamp = RootSerialStamp { at_100ns: 100, at_tsc: 1000, supplied_bytes: 110,
    record_bytes: 100, record_ticks: 10 };
const END: RootSerialStamp = RootSerialStamp { at_100ns: 200, at_tsc: 3000, supplied_bytes: 210,
    record_bytes: 230, record_ticks: 710 };
const EXPECTED: RootSerialDelta = RootSerialDelta { elapsed_tsc: 2000, supplied_bytes: 100,
    record_bytes: 130, record_ticks: 700 };
fn row() -> RuntimeRow { RuntimeRow { owner: OWNER, badge: 46, request_dispatch_id: 73,
    completion: None, serial_start: Some(START) } }

#[test]
fn capture_uses_only_root_counters_and_keeps_supplied_and_emitted_bytes_distinct() {
    ROOT.store(true,Ordering::Relaxed);
    TSC.store(START.at_tsc,Ordering::Relaxed);
    SUPPLIED.store(START.supplied_bytes,Ordering::Relaxed);
    RECORD_BYTES.store(START.record_bytes,Ordering::Relaxed);
    RECORD_TICKS.store(START.record_ticks,Ordering::Relaxed);
    assert_eq!(capture_root_serial(START.at_100ns),Some(START));
    ROOT.store(false,Ordering::Relaxed);
    assert_eq!(capture_root_serial(START.at_100ns),None);
    ROOT.store(true,Ordering::Relaxed);
    // Framing may carry bytes across the sample boundary. Emitted and supplied deltas
    // need not match and neither may be relabelled as another domain's serial output.
    assert_eq!(row().root_serial_delta(46,OBS,OBS.position_at_100ns,END),Some(EXPECTED));
}

/// Same shape as a real retained native position: phase keeps the provisional timestamp;
/// its exact later settlement is the endpoint used by the aggregate and Root counters.
#[test]
fn actual_retained_position_measures_through_the_later_settlement() {
    let mut phase = StartMenuPhase::<1>::new();
    let request = StartMenuRequest::from_copied_back_message(OWNER, OBS.source_hwnd,
        OPEN_START_MENU_MESSAGE, OBS.request_dispatch_id, OBS.request_at_100ns, true).unwrap();
    assert!(phase.arm(request));
    let provisional = StartMenuPositionEvent { owner: OWNER, positioned_hwnd: OBS.positioned_hwnd,
        position_dispatch_id: OBS.position_dispatch_id, at_100ns: OBS.position_at_100ns,
        completion: StartMenuPositionCompletion::Provisional { value: 1 } };
    assert!(phase.observe_position(provisional).is_none());
    let cutoff = 275;
    let settlement = StartMenuPositionEvent { at_100ns: cutoff,
        completion: StartMenuPositionCompletion::SettledRetained { value: 1 }, ..provisional };
    let observation = phase.observe_position(settlement).expect("exact retained settlement");
    assert_eq!(observation, OBS, "phase preserves the provisional candidate time");
    let end = RootSerialStamp { at_100ns: cutoff, ..END };
    assert_eq!(row().root_serial_delta(46,observation,cutoff,end), Some(EXPECTED),
        "Root counters must cover through actual settlement, not the earlier positioning candidate");
}

#[test]
fn missing_stale_done_or_regressed_windows_do_not_report_measured_cost() {
    for case in 0..16 {
        let mut row = row(); let mut observation = OBS; let mut end = END; let mut badge = 46;
        let mut cutoff = OBS.position_at_100ns;
        match case {
            0 => observation.owner.process_generation += 1,
            1 => observation.owner.thread_generation += 1,
            2 => observation.request_dispatch_id += 1,
            3 => badge += 1,
            4 => row.completion = Some(OBS),
            5 => row.serial_start = None,
            6 => observation.request_at_100ns += 1,
            7 => observation.position_at_100ns += 1,
            8 => end.at_tsc = START.at_tsc - 1,
            9 => end.supplied_bytes = START.supplied_bytes - 1,
            10 => end.record_bytes = START.record_bytes - 1,
            11 => end.record_ticks = START.record_ticks - 1,
            12 => end.record_ticks = START.record_ticks + (END.at_tsc-START.at_tsc) + 1,
            13 => observation.position_at_100ns = START.at_100ns-1,
            14 => end.at_100ns = cutoff+1,
            15 => { cutoff = OBS.position_at_100ns-1; end.at_100ns = cutoff; },
            _ => unreachable!(),
        }
        assert_eq!(row.root_serial_delta(badge,observation,cutoff,end),None,"invalid sample {case}");
    }
}

#[test]
fn actual_phase_refuses_foreign_or_earlier_retained_settlement() {
    let mut phase = StartMenuPhase::<1>::new();
    assert!(phase.arm(StartMenuRequest::from_copied_back_message(OWNER, OBS.source_hwnd,
        OPEN_START_MENU_MESSAGE, OBS.request_dispatch_id, OBS.request_at_100ns, true).unwrap()));
    let provisional = StartMenuPositionEvent { owner: OWNER, positioned_hwnd: OBS.positioned_hwnd,
        position_dispatch_id: OBS.position_dispatch_id, at_100ns: OBS.position_at_100ns,
        completion: StartMenuPositionCompletion::Provisional { value: 1 } };
    assert!(phase.observe_position(provisional).is_none());
    let settled = StartMenuPositionEvent { at_100ns: 275,
        completion: StartMenuPositionCompletion::SettledRetained { value: 1 }, ..provisional };
    for foreign in [
        StartMenuPositionEvent { position_dispatch_id: OBS.position_dispatch_id+1, ..settled },
        StartMenuPositionEvent { positioned_hwnd: OBS.positioned_hwnd+1, ..settled },
        StartMenuPositionEvent { at_100ns: OBS.position_at_100ns-1, ..settled },
    ] { assert!(phase.observe_position(foreign).is_none()); }
    assert_eq!(phase.observe_position(settled), Some(OBS));
}

#[test]
fn one_bounded_root_wide_receipt_preserves_exact_span_and_unavailability() {
    RECEIPTS.lock().unwrap().clear();
    // A later cutoff still reports the original phase candidate's timestamp.
    print_root_serial_window(46,OBS,275,Some(EXPECTED));
    print_root_serial_window(46,OBS,275,None);
    let receipts=RECEIPTS.lock().unwrap();
    assert_eq!(receipts.len(),2);
    for receipt in receipts.iter() {
        for fact in ["[start-menu-root-serial-window]", "pi=24", "pgen=21", "tid=616", "tgen=1", "badge=46",
            "request=73", "position=81", "request-100ns=100", "position-100ns=200", "cutoff-100ns=275", "scope=root-wide-inclusive"] {
            assert!(receipt.contains(fact),"missing {fact}: {receipt}");
        }
    }
    for fact in ["elapsed-tsc=2000", "supplied-bytes=100", "record-bytes=130", "record-ticks=700", "classification=measured"] {
        assert!(receipts[0].contains(fact),"missing measured {fact}");
    }
    assert!(receipts[1].contains("classification=unavailable"));
    for fictitious in ["elapsed-tsc=", "supplied-bytes=", "record-bytes=", "record-ticks="] {
        assert!(!receipts[1].contains(fictitious),"unavailable is not measured zero");
    }
}

#[test]
fn maximal_counter_values_fit_a_single_bounded_receipt() {
    RECEIPTS.lock().unwrap().clear();
    let largest = StartMenuPositionObservation {
        owner: SpanOwner { process_index: usize::MAX, process_generation: u64::MAX,
            thread_id: u64::MAX, thread_generation: u64::MAX },
        request_dispatch_id: u64::MAX, position_dispatch_id: u64::MAX,
        request_at_100ns: u64::MAX, position_at_100ns: u64::MAX, ..OBS
    };
    let largest_delta = RootSerialDelta { elapsed_tsc: u64::MAX, supplied_bytes: u64::MAX,
        record_bytes: u64::MAX, record_ticks: u64::MAX };
    print_root_serial_window(u64::MAX,largest,u64::MAX,Some(largest_delta));
    assert_eq!(RECEIPTS.lock().unwrap().len(),1);
}

"#;
