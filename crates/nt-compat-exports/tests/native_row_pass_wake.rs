//! #620: a row of the root's row pass that keeps a retry clock must also go on when the shared
//! wake says that something it may wait for has happened. Otherwise a finished disk read waits
//! for the rest of its 100 ms.

const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");

/// The modules whose `redrive` the row pass calls, by file name.
fn pass_modules() -> Vec<String> {
    let start = MAINTENANCE.find("completion_retry::begin_pass();").expect("the pass begins");
    let end = MAINTENANCE.find("completion_retry::end_pass();").expect("the pass ends");
    let mut modules: Vec<String> = MAINTENANCE[start..end]
        .lines()
        .filter_map(|line| line.trim().split("::redrive(").next().filter(|call| *call != line.trim()))
        .map(|call| call.rsplit("::").next().unwrap().to_owned())
        .collect();
    modules.dedup();
    modules
}

#[test]
fn every_clock_gated_row_of_the_pass_follows_the_shared_wake() {
    let sources = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src");
    let mut gated = 0;
    for module in pass_modules() {
        let Ok(source) = std::fs::read_to_string(sources.join(format!("{module}.rs"))) else {
            continue;
        };
        // These load a module-wide retry time as their deadline and compare it with the clock.
        // The registry writers are told of the exact journal completion and answer they await.
        if !source.contains("NEXT.load(Ordering::Acquire)")
            || ["registry_mutation_work", "mutable_hive_mutation_work"].contains(&module.as_str())
        {
            continue;
        }
        gated += 1;
        assert!(source.contains("completion_retry::row_deadline(NEXT.load(Ordering::Acquire))"),
            "{module} waits for its retry time only");
    }
    assert!(gated >= 6, "the scan found only {gated} clock-gated modules");
}

fn body<'a>(source: &'a str, start: &str) -> &'a str {
    let at = source.find(start).unwrap_or_else(|| panic!("{start} is missing"));
    &source[at..at + source[at..].find("\n}\n").expect("the function ends")]
}

/// An empty port can only fill through a request on the root's own ring, so the pass must not
/// ask the port server again before one was sent (`nt_alpc_native_later::port_probe`).
#[test]
fn the_command_port_is_asked_again_only_after_another_request() {
    let source = include_str!("../../../components/ntos-executive/src/native_srm_command_work.rs");
    let pass = body(source, "pub(crate) unsafe fn redrive(");
    let quiet = pass.find("still_empty(").expect("the pass knows an empty port");
    let ask = pass.find("LPC_OP_REPLY_WAIT_RECEIVE").expect("the pass asks the port");
    let stale = pass.find("if stale &&").expect("a dead client closes its port");
    assert!(quiet < ask && stale < ask);
    let question = pass.find("owner.probe.ask(&channel.traffic);").expect("the question is noted");
    assert!(quiet < question && question < ask);
    assert!(body(source, "fn settle_receive(").contains("owner.probe.found_empty(traffic);"));
}

/// Section owners are looked through only while one of them has cleanup left.
#[test]
fn section_owners_are_searched_only_while_one_is_retiring() {
    let source = include_str!("../../../components/ntos-executive/src/provider_mm_section_objects.rs");
    let pass = body(source, "pub(crate) unsafe fn redrive(");
    assert!(pass.find("!CLEANUP.load(").unwrap() < pass.find("OBJECTS").unwrap());
    // An object that waits for its last user is no reason to search on every pass, and a refused
    // retirement is one.
    assert!(pass.contains(".any(|row| row.has_cleanup())"));
    assert!(body(source, "unsafe fn retire_object(").contains("BusyNoEffect) => {\n                note_cleanup();"));
    // Every place that makes a section object or a view retire must leave the note.
    for owner in ["(*row).retiring = true;", "(*mapping).retiring = true;"] {
        let mut rest = source;
        let mut places = 0;
        while let Some(at) = rest.find(owner) {
            rest = &rest[at + owner.len()..];
            assert!(rest.trim_start().starts_with("note_cleanup();"), "{owner} without a note");
            places += 1;
        }
        assert!(places >= 2, "{owner} is set in {places} places");
    }
}

/// The same for a parked `NtAlpcSendWaitReceivePort`, whose timeout must still end it.
#[test]
fn a_parked_receive_is_asked_again_only_after_another_request() {
    let source = include_str!("../../../components/ntos-executive/src/native_alpc_send_receive_work.rs");
    let select = body(source, "fn selected_owner(");
    assert!(select.contains("owner.probe.still_empty(traffic)"));
    assert!(select.contains("&& !owner.deadline.is_due("));
    let pass = body(source, "pub(crate) unsafe fn redrive(");
    let question = pass.find("if owner.submitted_once { owner.probe.ask(&channel.traffic); }")
        .expect("only a repeated request is without effect");
    assert!(question < pass.find("owner.submitted_once = true;").unwrap());
    assert!(question < pass.find("channel.raw_owned(opcode,").unwrap());
    assert!(pass.contains("owner.probe.found_empty(&mut channel.traffic);"));
}

/// Every event of every thread passes the admission. A question to the port service there would
/// cost each system call a round trip, and give each waiting receive a reason to ask again.
#[test]
fn admitting_an_event_asks_no_service() {
    let source = include_str!("../../../components/ntos-executive/src/executor/admission.rs");
    for question in ["lpc_client(", "query_handle(", ".raw_owned("] {
        assert!(!source.contains(question), "{question}");
    }
}
