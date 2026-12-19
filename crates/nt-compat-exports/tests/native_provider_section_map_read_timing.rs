//! Section MAP's existing bounded read samples must observe the exact I/O
//! Manager publication/strict ACK and the root turn that consumes that read.
//! The I/O Manager watch's runtime semantics are separately exercised in its
//! paging_read_timing tests. These guards cover the native caller's wiring.

const SOURCE: &str = include_str!(
    "../../../components/ntos-executive/src/provider_section_map_work.rs"
);

const MANAGER_TIMING: &str = include_str!("../../nt-io-manager/src/paging_read_timing.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    source
        .split_once(start)
        .unwrap_or_else(|| panic!("missing {start}"))
        .1
        .split_once(end)
        .unwrap_or_else(|| panic!("missing {end}"))
        .0
}

fn ordered(source: &str, markers: &[&str]) {
    let source = compact(source);
    let mut rest = source.as_str();
    for marker in markers {
        let marker = compact(marker);
        rest = rest
            .split_once(marker.as_str())
            .unwrap_or_else(|| panic!("missing {marker} at this observation boundary"))
            .1;
    }
}

fn compact(source: &str) -> String {
    source.chars().filter(|c| !c.is_whitespace()).collect()
}

// Arguments at these native dispatch/ACK call sites contain paths, nested
// calls and references. Keep separators inside nested calls intact.
fn call_arguments(source: &str, method: &str) -> Vec<String> {
    let start = format!(".{method}(");
    let args = source.split_once(start.as_str()).unwrap_or_else(|| panic!("missing {method}")).1;
    let mut arguments = Vec::new();
    let mut depth = 0;
    let mut start = 0;
    for (offset, ch) in args.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' if depth == 0 => {
                let last = compact(&args[start..offset]);
                if !last.is_empty() {
                    arguments.push(last);
                }
                return arguments;
            }
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                arguments.push(compact(&args[start..offset]));
                start = offset + 1;
            }
            _ => {}
        }
    }
    panic!("unterminated call to {method}")
}

#[test]
fn only_existing_bounded_read_samples_arm_exact_manager_publication_watch() {
    let admission = between(SOURCE, "fn next_read_trace()", "\nfn ");
    assert!(admission.contains("READ_TRACE_COUNT") && admission.contains("fetch_add"));
    assert!(compact(admission).contains("ordinal<=64||ordinal.is_power_of_two()"));

    let dispatch = between(SOURCE, "work.read_trace = next_read_trace();", "match result {");
    let dispatch = compact(dispatch);
    let sampled = dispatch.split_once("ifwork.read_trace.is_some()")
        .expect("arm the bounded manager watch only for this Work's sampled read").1;
    let (timed, ordinary) = sampled.split_once("}else{")
        .expect("the unsampled MAP read keeps the ordinary paging path");
    let timed = call_arguments(timed, "build_and_dispatch_timed_paging_read");
    let ordinary = call_arguments(ordinary, "build_and_dispatch_paging_to_device");
    assert_eq!(timed.len(), 7);
    assert_eq!(ordinary.len(), 7);
    assert_eq!(&timed[..4], &ordinary[..4], "same client, Device, File and requestor");
    assert_eq!(timed[3], "0");
    assert_eq!(ordinary[4], "nt_io_manager::irp_request_flags::PagingTransfer::Read");
    assert_eq!(&timed[4..6], &ordinary[5..7], "same paging offset and output buffer");
    assert_eq!(timed[6], "section_map_read_clock", "publication uses our receipt clock");

    let clock = between(SOURCE, "fn section_map_read_clock()", "\nfn ");
    assert!(compact(clock).contains("Some(driver_launch::read_ordered_tsc())"),
        "use the existing ordered guest TSC for all receipt stamps");
    assert!(!clock.contains("monotonic_time_100ns") && !clock.contains("diagnostic_time_100ns"));
}

#[test]
fn canonical_publication_peek_is_public_and_observation_only() {
    let parsed = syn::parse_file(MANAGER_TIMING).expect("parse manager timing watch");
    let (implementation, getter) = parsed.items.iter().find_map(|item| {
        let syn::Item::Impl(implementation) = item else { return None; };
        let getter = implementation.items.iter().find_map(|item| match item {
            syn::ImplItem::Fn(method) if method.sig.ident == "paging_read_published_at" => Some(method),
            _ => None,
        })?;
        Some((implementation, getter))
    }).expect("reuse the existing exact watch publication getter");
    assert!(matches!(getter.vis, syn::Visibility::Public(_)));
    assert!(implementation.attrs.iter().chain(&getter.attrs).all(|attribute| {
        !attribute.path().is_ident("cfg") || !attribute.parse_args::<syn::Path>()
            .is_ok_and(|condition| condition.is_ident("test"))
    }), "the publication peek must also exist in the native build");
    assert!(getter.sig.receiver().is_some_and(|receiver| {
        receiver.reference.is_some() && receiver.mutability.is_none()
    }), "peeking the exact publication timestamp needs only a shared manager reference");
    let getter = between(MANAGER_TIMING, "pub fn paging_read_published_at(", "\n    }");
    assert!(compact(getter).contains("self.paging_read_watches.timing(irp,false)?.published_at"),
        "the peek uses the existing watch without clocking, pumping or mutating it");
}

#[test]
fn exact_pending_read_selection_and_terminal_consumption_use_the_same_clock() {
    let ready = between(SOURCE, "unsafe fn exact_pending_read_ready(", "pub(crate) unsafe fn redrive(");
    ordered(ready, &["Phase::ReadPending(irp)", "bound_key_if(", "read, prepared.section, lease, work.page as u64", "Some(irp.raw())"]);
    let redrive = SOURCE.split_once("pub(crate) unsafe fn redrive(").unwrap().1;
    let eligibility = redrive.split_once("for _ in 0..8").unwrap().0;
    assert!(!eligibility.contains("paging_read_published_at")
        && !eligibility.contains("first_post_publication_selection_tsc"),
        "observations must not alter eligibility or retry scheduling");
    ordered(redrive, &[
        "let exact_ready = exact_pending_read_ready(&work, true)",
        "if completion_retry::row_deadline(work.retry_at) > now && exact_ready.is_none()",
        "continue;",
        "for _ in 0..8",
        "Phase::ReadPending(irp)",
        "observe_read_selection(",
        "advance(handler, &mut work)",
    ]);
    // The observer is only reached on an admitted pending-read turn, including
    // a read created by an earlier advance in the *same* turn. It must first
    // qualify the local generation-bearing read/Section/lease/page binding.
    let observer = between(SOURCE, "fn observe_read_selection(", "pub(crate) unsafe fn redrive(");
    let observe = compact(observer);
    assert!(observe.contains("work.read_trace") && observe.contains("work.read")
        && observe.contains("work.prepared") && observe.contains("work.lease"));
    assert_eq!(call_arguments(observer, "bound_key_if"),
        ["read", "prepared.section", "lease", "work.pageasu64"]);
    ordered(&observe, &["bound_key_if(", "!=Some(irp.raw())", "return",
        ".paging_read_published_at(irp)", "section_map_read_clock()", "last_selected_tsc="]);
    // A pre-publication attempt stays distinguishable; retain the *first*
    // subsequent selection alongside the most recent attempt. No later
    // selection may replace it or invent one when the watch is unavailable.
    let first_assignment = observe.split_once("first_post_publication_selection_tsc=")
        .expect("record the first selection after a real manager publication").0;
    let after_last_attempt = first_assignment.rsplit_once("last_selected_tsc=").unwrap().1;
    assert_eq!(observe.matches("first_post_publication_selection_tsc=").count(), 1,
        "the sampled read has only one guarded first-selection assignment");
    assert!(after_last_attempt.contains("first_post_publication_selection_tsc.is_none()")
        && after_last_attempt.contains(".is_some()"),
        "only a present publication and an unset first-selection field qualify");
    assert!(!observer.contains("completed_irp_exact") && !observer.contains("pump_io_manager")
        && !observer.contains("read_volatile") && !observer.contains("read_unaligned"),
        "selection timing cannot pump, publish, or read guest pointers");

    // Timestamp the accepted owner only after its existing canonical completion
    // and local read checks. Failed probes/mismatches are not consumption.
    let pending = between(SOURCE, "Phase::ReadPending(irp) => {", "Phase::ReadCopying(irp, offset) => {");
    ordered(pending, &[
        "completed_irp_exact(irp.raw())",
        "done.client_id != driver_launch::IO_MANAGER_COMPONENT_ID",
        "done.driver_id != work.origin_driver",
        "done.file_id != capture.file_id()",
        "done.device_id != capture.device_id()",
        "done.requestor_tid != 0",
        "done.major != nt_io_abi::major::IRP_MJ_READ",
        ".terminal(",
        "work.read.unwrap(),",
        "irp.raw(),",
        "trace_read(work, b\"terminal-mismatch\"",
        "return;",
        "work.read_trace",
        "consumed_tsc",
        "section_map_read_clock()",
        "trace_read(work, b\"terminal\"",
    ]);
}

#[test]
fn strict_ack_receipt_is_sealed_after_exact_local_read_retirement() {
    let ack = between(SOURCE, "Phase::ReadAck(irp) => {", "Phase::PublishFrame => {");
    let compact_ack = compact(ack);
    let ack_paths = compact_ack.split_once("ifwork.read_trace.is_some()")
        .expect("only the sampled read requests the manager timing receipt").1;
    let (timed, ordinary) = ack_paths.split_once("}else{").expect("strict ordinary ACK path");
    assert_eq!(call_arguments(timed, "acknowledge_timed_paging_read_strict"), ["irp"]);
    assert_eq!(call_arguments(ordinary, "acknowledge_completed_irp_strict"), ["irp"]);
    let timing = compact(timed);
    let mapped = timing.split_once(".map(|(_,")
        .expect("carry only the optional manager timing with strict ACK success").1;
    let (binding, result) = mapped.split_once(")|").expect("destructure strict ACK result");
    assert!(!binding.is_empty() && result.starts_with(binding),
        "forward the manager's actual optional timing, without inventing stamps");
    assert!(compact(ordinary).contains(".map(|_|None)"),
        "an unsampled strict ACK carries no manager watch receipt");
    ordered(ack, &[
        "completion_retry::step_status(", "CompletionStep::Done(",
        "CompletionStep::Retry", "work.phase = Phase::ReadAck(irp)", "return;",
        "CompletionStep::Failed", "return;",
        ".acknowledge_backend(work.read.unwrap(), irp.raw())",
        "let exact = valid(handler, work)", ".take_acknowledged_if(",
        "work.read.unwrap(),", "irp.raw(),",
        "exact && section == prepared.section && lease == expected && index == page",
        "trace_read(work, b\"ack-owner-mismatch\"", "return;",
        "trace_read(work, b\"acknowledged\"", "work.read_trace = None",
    ]);
    let receipt = SOURCE.split_once("fn trace_read(").expect("bounded exact read receipt").1
        .split_once("pub(crate) unsafe fn submit(").unwrap().0;
    for identity in ["work.token", "work.route", "work.dispatch", "work.reply", "work.read", "prepared.section", "work.lease", "work.page", "capture.device_id()", "capture.file_id()", "irp"] {
        assert!(receipt.contains(identity), "read receipt needs exact owner identity {identity}");
    }
    for stamp in ["last_selected_tsc", "first_post_publication_selection_tsc", "consumed_tsc", "published_at", "backend_acknowledged_at"] {
        assert!(receipt.contains(stamp), "read receipt needs actual observation {stamp}");
    }
    assert!(!receipt.contains("read_volatile") && !receipt.contains("read_unaligned")
        && !receipt.contains("from_raw_parts"), "timing adds no guest-pointer inspection");
}
