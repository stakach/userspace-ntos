//! KVM 46704467001 stopped at a noncompletion Call adoption refusal while E1000
//! Connect held an entered provider dispatch. The caller erased the typed
//! preflight/transition failure, so the serial could not identify the owner to
//! repair. Diagnostic receipts must preserve the exact Calls and expose the
//! failed condition before any semantic retry policy is changed.

use std::process::Command;

const RUNTIME: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_runtime.rs");

#[test]
fn interim_adoption_refusal_keeps_its_typed_cause_and_physical_replies() {
    let runtime = RUNTIME;
    let pump = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");
    assert!(
        runtime.contains("let refusal = AdoptionRefusal::from_receive(error);"),
        "native runtime must not flatten interim adoption errors into Admission"
    );
    assert!(
        runtime.contains("trace_interim_adoption_refusal(route, incoming, old_reply, refusal)"),
        "runtime must log the exact rejected Call after its adoption borrow ends"
    );
    assert!(
        pump.contains("runtime::adopt(route, reply).is_err()"),
        "shared pump must retain its established refusal path"
    );
    assert!(
        runtime.contains("query_component_reply_binding"),
        "failure receipt needs read-only observations of both physical Replies"
    );
    assert!(runtime.contains("InterimAdoptionError::NotAcknowledged"));
    assert!(runtime.contains("InterimAdoptionError::IncomingNotBound"));
    assert!(
        runtime.contains("ReceiveError::Retain(_) => Self::RecycleReply"),
        "post-effect replacement-pool refusal needs its own diagnostic reason"
    );
}

/// Execute the native refusal classifier, including the post-effect replacement
/// pool path. A source-string assertion alone missed a Retain/Reply mix-up.
#[test]
fn native_classifier_distinguishes_preflight_and_post_adoption_refusals() {
    let at = RUNTIME.find("pub(crate) enum AdoptionRefusal").unwrap();
    let start = RUNTIME[..at]
        .rfind("#[derive(Clone, Copy, Debug)]")
        .unwrap();
    let end = RUNTIME[start..].find("\nstruct NativePeer").unwrap() + start;
    let native = &RUNTIME[start..end];
    let fixture = format!("{SUPPORT}\nmod shared {{\n    use super::*;\n    pub enum ReceiveError {{ PendingReplyRecovery, Probe(ReceiveProbeError<()>), Interim(InterimAdoptionError<()>), Retain(()), Reply(()), Other }}\n    pub mod owner {{\n        pub mod runtime {{\n            use super::super::super::*;\n            {native}\n            {RUNNER}\n        }}\n    }}\n}}\n");
    let directory = std::env::temp_dir().join(format!(
        "nt-interim-adoption-refusal-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native classifier fixture:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(directory);
    assert!(
        run.status.success(),
        "native classifier behavior:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

const SUPPORT: &str = r#"
mod nt_component_suspension {
    pub enum InterimAdoptionError<E> {
        PendingReply, WrongOwner, TerminalActive, NotAcknowledged, NotHeld,
        ReplyInUse, OldReplyNotFree, IncomingNotBound, Query(E), Store(()), Finish(()),
    }
    pub enum ReceiveProbeError<E> { Query(E), ReplyNotFree, UnknownCaller, BindingMismatch }
}
use nt_component_suspension::{InterimAdoptionError, ReceiveProbeError};
"#;

const RUNNER: &str = r#"
#[test]
fn refusal_kinds() {
    use super::super::ReceiveError;
    assert!(matches!(AdoptionRefusal::from_receive(ReceiveError::Interim(
        InterimAdoptionError::NotAcknowledged)), AdoptionRefusal::NotAcknowledged));
    assert!(matches!(AdoptionRefusal::from_receive(ReceiveError::Interim(
        InterimAdoptionError::IncomingNotBound)), AdoptionRefusal::IncomingNotBound));
    assert!(matches!(AdoptionRefusal::from_receive(ReceiveError::Retain(())),
        AdoptionRefusal::RecycleReply));
    assert!(matches!(AdoptionRefusal::from_receive(ReceiveError::Reply(())),
        AdoptionRefusal::UnexpectedReply));
}
"#;

/// #1222 (KVM 52005323238): a received Call could not be kept, the root stopped, and no line
/// said why. Every refusal after the classification names itself.
#[test]
fn each_refusal_to_keep_a_received_call_names_its_error() {
    let hosted = include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");
    let body = |source: &'static str, from: &str| {
        let start = source.find(from).unwrap_or_else(|| panic!("missing {from}"));
        &source[start..start + source[start..].find("\n}\n").unwrap()]
    };
    let receive = body(RUNTIME, "pub(crate) unsafe fn receive(");
    let receive = &receive[receive.find("classify_retry_allowed = false;\n    let receiver").unwrap()..];
    let retain = body(hosted, "pub(super) unsafe fn retain(");
    for (source, error) in [
        (receive, "Error::UnknownPeer"), (receive, "Error::Retain"),
        (retain, "Error::PhysicalIdentity"), (retain, "Error::Retain"),
    ] {
        // The value a closure ends with, not a pattern such as `ReceiveError::Retain(..)`.
        let exit = format!(" {error}\n");
        assert_eq!(source.matches(&exit).count(), 1, "{error} has one exit");
        let closure = &source[..source.find(&exit).unwrap()];
        let closure = &closure[["map_err(", "ok_or_else("].iter()
            .filter_map(|start| closure.rfind(start)).max().unwrap()..];
        assert!(closure.contains("log_retain_refusal(badge, reply, format_args!("), "{error}");
    }
    assert!(!retain.contains("map_err(|_| Error::Retain)"));
    assert!(!receive.contains("map_err(|_| Error::Retain)"));
}
