//! #671: every Win32k path that runs a provider pump classifies the returned pump once,
//! through `PumpResult::pause`, and names the pauses it owns. A pause a resume path does
//! not own is traced before it becomes that path's catch-all result.

const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/win32k_receive.rs");
const SPAWN: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");

const ALL: [&str; 17] = [
    "Completed",
    "CaptureRefused",
    "Receive",
    "ServiceWait",
    "RootMaintenance",
    "NestedRestore",
    "NestedChildReady",
    "NestedChildQuarantined",
    "NestedRestoreQuarantined",
    "Scheduler",
    "Callback",
    "ProviderWait",
    "ServiceDeferred",
    "LpcWait",
    "GuiCopyoutReply",
    "GuiCopyoutPending",
    "Wall",
];

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("{signature}"));
    let end = source[start..]
        .find("\n}\n")
        .unwrap_or_else(|| panic!("{signature} end"));
    &source[start..start + end]
}

/// The pauses a function names in its match arms.
fn named(body: &str) -> Vec<&'static str> {
    ALL.iter()
        .copied()
        .filter(|pause| {
            let needle = format!("PumpPause::{pause}");
            body.match_indices(&needle).any(|(at, _)| {
                !body[at + needle.len()..].starts_with(|c: char| c.is_alphanumeric())
            })
        })
        .collect()
}

/// Flag tests a path used to classify with in its own order.
const FLAG_TESTS: [&str; 8] = [
    "if let Some(yielded) = pump.receive_yield()",
    "if let Some(yielded) = pump.service_wait_yield",
    "if let Some(yielded) = pump.maintenance_yield",
    "if let Some(request) = pump.provider_wait_request()",
    "if let Some(yielded) = pr.receive_yield()",
    "if let Some(yielded) = pr.service_wait_yield",
    "if let Some(request) = pr.provider_wait_request()",
    "} else if !pump.completed",
];

struct Path {
    source: &'static str,
    signature: &'static str,
    owned: &'static [&'static str],
    /// The trace path name, for a resume path with a catch-all.
    unowned_trace: Option<&'static str>,
}

const PATHS: [Path; 7] = [
    Path {
        source: GLUE,
        signature: "unsafe fn win32k_dispatch_wide_observed_inner(",
        owned: &ALL,
        unowned_trace: None,
    },
    Path {
        source: GLUE,
        signature: "pub(crate) unsafe fn resume_suspended_provider_wait_component(",
        owned: &[
            "Completed",
            "CaptureRefused",
            "Receive",
            "ServiceWait",
            "NestedRestore",
            "NestedChildReady",
            "NestedChildQuarantined",
            "NestedRestoreQuarantined",
            "Callback",
            "ProviderWait",
            "ServiceDeferred",
            "LpcWait",
            "GuiCopyoutPending",
            "Wall",
        ],
        unowned_trace: Some("provider-wait"),
    },
    Path {
        source: GLUE,
        signature: "pub(crate) unsafe fn resume_suspended_lpc_wait_component(",
        owned: &[
            "Completed",
            "CaptureRefused",
            "Receive",
            "ServiceWait",
            "NestedRestore",
            "NestedChildReady",
            "NestedChildQuarantined",
            "NestedRestoreQuarantined",
            "Callback",
            "ProviderWait",
            "ServiceDeferred",
            "LpcWait",
            "GuiCopyoutPending",
            "Wall",
        ],
        unowned_trace: Some("lpc-wait"),
    },
    Path {
        source: RECEIVE,
        // #703: the returned ServiceWait pump is classified in its own frame.
        signature: "unsafe fn classify_resumed_service_wait(",
        owned: &[
            "Completed",
            "CaptureRefused",
            "Receive",
            "ServiceWait",
            "NestedRestore",
            "NestedChildReady",
            "NestedChildQuarantined",
            "NestedRestoreQuarantined",
            "Callback",
            "ProviderWait",
            "ServiceDeferred",
            "LpcWait",
            "GuiCopyoutPending",
            "Wall",
        ],
        unowned_trace: Some("service-wait"),
    },
    Path {
        source: RECEIVE,
        signature: "unsafe fn classify_resumed_receive(",
        owned: &[
            "Completed",
            "CaptureRefused",
            "Receive",
            "ServiceWait",
            "NestedRestore",
            "NestedChildReady",
            "NestedChildQuarantined",
            "NestedRestoreQuarantined",
            "Callback",
            "ProviderWait",
            "ServiceDeferred",
            "LpcWait",
            "GuiCopyoutPending",
            "Wall",
        ],
        unowned_trace: Some("receive"),
    },
    Path {
        source: RECEIVE,
        signature: "pub(crate) unsafe fn classify_root_maintenance_returned_pump(",
        owned: &ALL,
        unowned_trace: None,
    },
    Path {
        source: RECEIVE,
        signature: "unsafe fn classify_returned_win32k_pump(",
        owned: &[
            "Completed",
            "CaptureRefused",
            "Callback",
            "ProviderWait",
            "LpcWait",
        ],
        unowned_trace: None,
    },
];

#[test]
fn every_pump_path_classifies_once_through_the_shared_pause() {
    for path in PATHS {
        let body = body(path.source, path.signature);
        assert_eq!(body.matches(".pause()").count(), 1, "{}", path.signature);
        for flag_test in FLAG_TESTS {
            assert!(
                !body.contains(flag_test),
                "{} still classifies with `{flag_test}`",
                path.signature
            );
        }
        assert_eq!(named(body), path.owned.to_vec(), "{}", path.signature);
    }
}

/// #671 B2.3: every resume path matches every possible resumed pause by name, so a new
/// `PumpPause` kind fails to compile until a path owns it. Root maintenance's own returned
/// classifier still traces the pauses it retains verbatim.
#[test]
fn resume_paths_have_no_catch_all() {
    for path in PATHS.iter().filter(|path| path.unowned_trace.is_some()) {
        let body = body(path.source, path.signature);
        assert!(
            !body.contains("unowned =>"),
            "{} has a catch-all",
            path.signature
        );
        assert!(
            !body.contains("trace_unowned_pump_pause("),
            "{} still traces an unowned pause",
            path.signature
        );
        assert!(
            !body.contains("Failed(pump.status)"),
            "{} reduces a pause to its pending status",
            path.signature
        );
    }
    for (source, signature) in GUI_RESULT_PATHS {
        let body = body(source, signature);
        assert!(!body.contains("_ =>"), "{signature} has a catch-all");
        assert!(
            !body.contains("trace_unowned_pump_pause("),
            "{signature} still traces an unowned pause"
        );
        assert!(
            !body.contains("Failed(pump.status)"),
            "{signature} reduces a pause to its pending status"
        );
    }
    let maintenance = body(
        RECEIVE,
        "pub(crate) unsafe fn classify_root_maintenance_returned_pump(",
    );
    let retained = maintenance
        .find("trace_unowned_pump_pause(b\"root-maintenance\"")
        .expect("root-maintenance trace");
    assert!(maintenance[retained..]
        .contains("return unclassified_root_maintenance_return(pending, pump, channel);"));
}

/// Why a resumed pump never yields root maintenance: the resumed frame stays on its lane's
/// stack while Resuming, and the maintenance checkpoint requires an empty stack.
#[test]
fn a_resumed_pump_cannot_yield_root_maintenance() {
    let prepare = body(
        RECEIVE,
        "pub(crate) unsafe fn prepare_root_maintenance_yield(",
    );
    assert!(prepare.contains("|| lanes.suspension_count(running.lane) != Ok(0)"));
    let suspension = include_str!("../../../crates/nt-component-suspension/src/lib.rs");
    assert!(suspension.contains(
        "pub fn suspension_count(&self, handle: LaneHandle) -> Result<usize, LaneError> {\n        Ok(self.lane(handle)?.suspensions.len())"
    ));
    assert!(suspension.contains("        frame.phase = SuspensionPhase::Resuming {"));
    let shared = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");
    assert!(shared.contains(
        "Err(_) => trace_ps_create_receive(ch, b\"root-maintenance-refused\", Some(route)),"
    ));
}

#[test]
fn the_receive_resume_classifies_only_after_the_exact_restored_parent_returns() {
    let runner = body(RECEIVE, "pub(crate) unsafe fn resume_suspended_receive_component(");
    let restore = runner.find("restore_claimed_receive_page(pending, boundary)").unwrap();
    let deferred = runner.find("return ReceivePumpCompletion::Deferred(boundary)").unwrap();
    let fenced = runner.find("return ReceivePumpCompletion::Fenced").unwrap();
    let receive = runner.find("component_pump_continue_receive(&channel, &pending.snapshot.pump)").unwrap();
    let restored_dispatch = runner.rfind("core::ptr::write(").unwrap();
    let failure = runner.find("ProviderWaitPumpCompletion::Failed(").unwrap();
    let classify = runner.find("classify_resumed_receive(pending, pump, channel, callback_transfer)").unwrap();
    assert!(restore < deferred && deferred < receive && restore < fenced && fenced < receive);
    assert!(receive < restored_dispatch && restored_dispatch < failure && failure < classify);
    assert_eq!(runner.matches("component_pump_continue_receive(").count(), 1);
    assert_eq!(runner.matches("classify_resumed_receive(").count(), 1);
    assert!(!runner.contains("settle_pump_page("));
    let classifier = body(RECEIVE, "unsafe fn classify_resumed_receive(");
    assert!(!classifier.contains("restore_claimed_receive_page("));
    assert!(!classifier.contains("component_pump_continue_receive("));
}

/// A deferred service has no labelled request to repark: a service-wait or receive resume
/// keeps its raw pump and Reply for good. #703 classifies the returned ServiceWait pump in
/// its own frame, so the service-wait resume must hand every pump to that classifier.
#[test]
fn a_resumed_deferred_service_is_retained() {
    let resume = body(RECEIVE, "pub(crate) unsafe fn resume_suspended_service_wait_component(");
    assert!(
        resume.contains("classify_resumed_service_wait(&pending, pump, channel, nested)"),
        "the service-wait resume classifies its returned pump in the deferred owner's frame"
    );
    for signature in [
        "unsafe fn classify_resumed_service_wait(",
        "unsafe fn classify_resumed_receive(",
    ] {
        let body = body(RECEIVE, signature);
        let arm = body
            .split_once("deferred @ ResumePumpPause::ServiceDeferred =>")
            .unwrap_or_else(|| panic!("{signature} owns a deferred service"))
            .1;
        let arm = &arm[..arm.find("\n        }").unwrap()];
        assert!(
            arm.contains("PauseRetained(deferred, pump, channel"),
            "{signature}"
        );
    }
    assert!(TERMINAL.contains("ResumePumpPause::ServiceDeferred => b\"pump-service-deferred\""));
}

#[test]
fn the_pump_result_maps_every_stop_into_the_shared_pause() {
    let pause = body(
        SPAWN,
        "    pub(crate) fn pause(&self) -> nt_user_host::pump_pause::PumpPause {",
    );
    for stop in [
        "completed: self.completed",
        "capture_refused: self.provider_wait_capture_refusal.is_some()",
        "receive: self.receive_yield().is_some()",
        "service_wait: self.service_wait_yield.is_some()",
        "root_maintenance: self.maintenance_yield.is_some()",
        "nested_restore: self.nested_restore_yield.is_some()",
        "Some(NestedChildWorkState::Ready(_))",
        "Some(NestedChildWorkState::Quarantined(_))",
        "nested_restore_quarantined: self.nested_restore_quarantined.is_some()",
        "scheduler: self.scheduler_yielded",
        "callback: self.callback_suspended",
        "provider_wait_request: self.provider_wait_request().is_some()",
        "service_deferred: self.service_deferred && self.provider_wait_request().is_none()",
        "lpc_wait: self.lpc_wait_suspended",
        "gui_copyout_reply: self.gui_copyout_reply.is_some()",
        "gui_copyout_pending: self.gui_copyout_pending.is_some()",
    ] {
        assert!(pause.contains(stop), "{stop}");
    }
}

const RESUME_EXECUTE: &str =
    include_str!("../../../components/ntos-executive/src/component_resume_execute.rs");
const TERMINAL: &str = include_str!("../../../components/ntos-executive/src/component_terminal.rs");

/// Pauses whose owner is not implemented yet: the nested kinds (#628). A resume path
/// keeps their raw pump and Reply in quarantine, never a status.
const RETAINED: [&str; 4] = [
    "NestedRestore",
    "NestedChildReady",
    "NestedChildQuarantined",
    "NestedRestoreQuarantined",
];

#[test]
fn retention_pauses_keep_their_raw_pump_on_every_resume_path() {
    for path in PATHS.iter().filter(|path| path.unowned_trace.is_some()) {
        let body = body(path.source, path.signature);
        let at = body
            .find("retained @ (ResumePumpPause::NestedRestore")
            .unwrap_or_else(|| panic!("{} retains nested restore", path.signature));
        let (pattern, arm) = body[at..].split_once("=>").unwrap();
        for pause in RETAINED {
            assert!(
                pattern.contains(&format!("PumpPause::{pause}")),
                "{} retains {pause}",
                path.signature
            );
        }
        let arm = &arm[..arm.find("\n        }").unwrap_or(arm.len())];
        assert!(
            arm.contains("PauseRetained(retained, pump, channel"),
            "{} keeps the raw pump and channel for {}",
            path.signature,
            path.unowned_trace.unwrap()
        );
        assert!(
            !arm.contains("Failed("),
            "{} must not reduce a retained pause to a status",
            path.signature
        );
    }
    // #703: each kind's pump runs in its own frame, where `previous` is the claimed
    // continuation's pending dispatch; dereferences of borrowed completions are elided.
    let execute: String = RESUME_EXECUTE
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace('*', "");
    assert!(execute.contains("let (resume, previous) = (claimed.resume, &claimed.continuation.pending);")
        && execute.contains("let (completion, previous) = (&claimed.resume.completion, claimed.continuation.pending);")
        && execute.contains("let previous = &claimed.continuation.pending;"),
        "every pump helper's previous owner is the claimed continuation");
    for completion in [
        "win32k_glue::ProviderWaitResume::PauseRetained(pause, pump, channel)",
        "win32k_glue::LpcWaitPumpCompletion::PauseRetained(pause, pump, channel)",
        "win32k_glue::ServiceWaitPumpCompletion::PauseRetained(pause, pump, channel)",
        "win32k_glue::ReceivePumpCompletion::PauseRetained(pause, pump, channel, transfer)",
    ] {
        let at = execute
            .find(completion)
            .unwrap_or_else(|| panic!("{completion}"));
        assert!(
            ["continuation.pending", "previous"].iter().any(|owner| {
                execute[at..at + 600].contains(&format!(
                    "ComponentPumpCompletion::PauseRetained( {owner}, pump, channel, pause"
                )) || execute[at..at + 600].contains(&format!(
                    "ComponentPumpCompletion::PauseRetained({owner}, pump, channel, pause"
                ))
            }),
            "{completion} keeps the prior owner"
        );
    }
    let finish = body(RESUME_EXECUTE, "unsafe fn finish_hosted_resume(");
    let arm = finish
        .split_once("ComponentPumpCompletion::PauseRetained(previous, pump, channel, pause) =>")
        .expect("finish retains a paused pump")
        .1;
    // #1243: a nested restore goes to its owner; every other pause stays in the quarantine.
    let nested = arm.find("retain_nested_restore(").expect("a nested restore has an owner");
    let arm = &arm[nested..];
    assert!(arm[..arm.find("ComponentSuspensionRuntimeOutcome::Terminal").unwrap()]
        .contains("retain_paused(row, previous, pump, channel, *pause, evidence)"));
    assert!(body(RESUME_EXECUTE, "unsafe fn retain_paused(")
        .contains("component_terminal::retain_paused_pump("));
    let retain = body(TERMINAL, "pub(super) unsafe fn retain_paused_pump(");
    for retained in [
        "pause: nt_user_host::pump_pause::ResumePumpPause",
        "retain_pump(",
        "RetainedPump { previous, pump, channel, pause: pause.pause() }",
        "pump-pause-retained",
        "ResumePumpPause::Wall => b\"pump-wall\"",
    ] {
        assert!(
            retain.contains(retained),
            "terminal quarantine keeps {retained}"
        );
    }
    let quarantine = body(TERMINAL, "\nunsafe fn retain_pump(");
    for retained in [
        "payload.evidence = Some(evidence.retain(RetainedEvidence::Pump(retained)))",
        "TerminalStage::Output",
        "TerminalStageOutcome::Indeterminate(status)",
    ] {
        assert!(
            quarantine.contains(retained),
            "terminal quarantine keeps {retained}"
        );
    }
}

/// #671 B2: a resumed Win32k pump cannot yield to the scheduler or retain a GUI copyout
/// Reply. Each resume path narrows its pause to `ResumePumpPause`, so the compiler proves
/// neither needs an owner, and a Wall keeps its raw pump permanently.
#[test]
fn resume_paths_narrow_their_pause_and_retain_a_wall() {
    for path in PATHS.iter().filter(|path| path.unowned_trace.is_some()) {
        let body = body(path.source, path.signature);
        assert!(
            body.contains("let pause = pump.pause().resumed();"),
            "{} narrows its pause",
            path.signature
        );
        assert!(
            !body.contains("use nt_user_host::pump_pause::PumpPause;"),
            "{}",
            path.signature
        );
        let arm = body
            .split_once("wall @ ResumePumpPause::Wall =>")
            .unwrap_or_else(|| panic!("{} owns a wall", path.signature))
            .1;
        let arm = &arm[..arm.find("\n        }").unwrap_or(arm.len())];
        assert!(
            arm.contains("PauseRetained(wall, pump, channel"),
            "{}",
            path.signature
        );
        assert!(
            !arm.contains("Failed("),
            "{} keeps a wall's raw pump",
            path.signature
        );
    }
    // Why the narrowing holds: Win32k channels are Syscall channels without IRQ yield,
    // and every scheduler-yield producer needs an IRP channel or IRQ yield.
    assert_eq!(
        GLUE.matches("kind: crate::spawn_hosts::ReqKind::Syscall,")
            .count(),
        2
    );
    for source in [GLUE, RECEIVE] {
        assert!(!source.contains("kernel_irq_yield = true"));
        assert!(!source.contains("kernel_irq_yield: true"));
    }
    assert!(SPAWN
        .contains("if ch.caps.kind != ReqKind::Irp && !ch.caps.kernel_irq_yield { return 0; }"));
    let shared = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");
    assert_eq!(
        shared
            .matches("return PumpMessage::scheduler_yield();")
            .count(),
        4
    );
    // The fourth is a driver-turn member's idle receive, which only a child-work channel (a
    // queued callback's hosted driver step, never a Win32k Syscall channel) produces.
    assert!(shared.contains("&& !off_member && ch.child_work_capable"));
    assert_eq!(
        SPAWN
            .matches("return PumpMessage::scheduler_yield();")
            .count(),
        1
    );
    assert_eq!(
        shared
            .matches("&& (ch.caps.kind == ReqKind::Irp || ch.caps.kernel_irq_yield)")
            .count(),
        1
    );
    assert!(SPAWN.contains(
        "let timer_checkpoint = (ch.caps.kind == ReqKind::Irp || ch.caps.kernel_irq_yield)"
    ));
    // ...and the four resume entries never retain a GUI copyout Reply for a nested parent.
    assert!(SPAWN.contains(
        "component_pump_loop(ch, first, &mut reply_cap, accounting, &mut seh.pump, false)"
    ));
    for entry in [
        "pub(crate) unsafe fn component_pump_continue_receive(",
        "pub(crate) unsafe fn component_pump_continue_service_wait(",
    ] {
        assert!(body(SPAWN, entry)
            .contains("component_pump_continue_receive_half(ch, previous, false, false)"));
    }
    assert!(
        body(SPAWN, "unsafe fn component_pump_continue_receive_half(")
            .contains("false, None, false, None, false,")
    );
}

const SEC_IMAGE: &str =
    include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

/// #671: the returned pump of an ordinary GUI copyout, classified once, and its Root-origin
/// admission. Neither may have a catch-all.
const GUI_RESULT_PATHS: [(&str, &str); 2] = [
    (
        GLUE,
        "pub(crate) unsafe fn classify_ordinary_gui_copyout_result(",
    ),
    (SEC_IMAGE, "unsafe fn admit_gui_classified("),
];

/// Pauses a GUI copyout's returned pump has no wait owner for. Both origins keep the raw
/// pump in the GUI row: a Root row is quarantined, a Resumed frame retains its pump.
const GUI_RETAINED: [&str; 11] = [
    "CaptureRefused",
    "RootMaintenance",
    "NestedRestore",
    "NestedChildReady",
    "NestedChildQuarantined",
    "NestedRestoreQuarantined",
    "Scheduler",
    "ServiceDeferred",
    "GuiCopyoutReply",
    "GuiCopyoutPending",
    "Wall",
];

/// #671: the last pause classifier with the pre-#678 flag chain. A resumed frame's GUI copyout
/// whose provider then paused was reported as `pump-failed status=0x103`.
#[test]
fn a_gui_copyout_result_names_every_pause() {
    let classifier = body(GLUE, GUI_RESULT_PATHS[0].1);
    assert_eq!(classifier.matches(".pause()").count(), 1, "classified once");
    for flag_test in FLAG_TESTS.iter().chain(&[
        "if pump.provider_wait_suspended()",
        "if pump.lpc_wait_suspended",
        "if pump.callback_suspended",
        "if !pump.completed",
    ]) {
        assert!(!classifier.contains(flag_test), "still classifies with `{flag_test}`");
    }
    assert_eq!(named(classifier), ALL.to_vec());
    let retained = classifier
        .split_once("retained @ (PumpPause::")
        .expect("the classifier retains the pauses it has no owner for")
        .1;
    let (pattern, arm) = retained.split_once("=>").unwrap();
    assert_eq!(named(&format!("PumpPause::{pattern}")), GUI_RETAINED.to_vec());
    assert!(arm[..arm.find("\n        }").unwrap()]
        .contains("GuiCopyoutResult::PauseRetained(retained)"));
    assert!(classifier.contains("trace_gui_copyout_result_pause(retained, dispatch"));
    assert!(GLUE.contains("print_str(b\"[gui-copyout-result-pause] kind=\");"));

    // Root origin: every pause is named; each retained one is quarantined in its exact row.
    let root = body(SEC_IMAGE, GUI_RESULT_PATHS[1].1);
    assert_eq!(named(root), ALL.to_vec());
    let (pattern, arm) = root
        .split_once("GuiCopyoutResult::PauseRetained(")
        .expect("the Root admission names a retained pause")
        .1
        .split_once("=>")
        .unwrap();
    assert_eq!(named(pattern), GUI_RETAINED.to_vec());
    assert!(arm[..arm.find("return false;").unwrap()]
        .contains("ordinary_gui_copyout_owner::quarantine(gui.ticket);"));

    // Resumed origin: the narrowed pause keeps the raw pump with the frame's prior owner.
    let finish = body(RESUME_EXECUTE, "unsafe fn finish_gui_copyout(");
    let arm = finish
        .split_once("GuiCopyoutResult::PauseRetained(pause) =>")
        .expect("a resumed GUI copyout retains its pause")
        .1;
    assert!(arm.contains("pause.resumed()"));
    assert!(arm.contains(
        "ComponentPumpCompletion::PauseRetained(continuation.pending, pump.pump, pump.channel,"
    ));
    assert!(!finish.contains("Failed("));
}
