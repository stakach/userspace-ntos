//! Execute the native protocol-start error classifier: pre-resume refusal remains distinct
//! from an entered resume whose physical result is uncertain.

use std::process::Command;

const RUNTIME: &str = include_str!(
    "../../../components/ntos-executive/src/component_ingress_runtime.rs"
);

fn braced_item<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect("native startup item");
    let open = start + source[start..].find('{').expect("native startup body");
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("complete native startup item");
}

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn native_protocol_start_classifies_effect_boundary_and_preserves_legacy_status() {
    let start = braced_item(RUNTIME, "pub(crate) unsafe fn start_protocol(");
    assert!(start.contains(".map_err(classify_protocol_start_failure)"),
        "native start must consume the tested stage classifier");
    assert!(start.contains("ProtocolStartFailure::NoEffect(Error::PhysicalIdentity)"),
        "preflight identity failure must remain no-effect");

    let stage = braced_item(RUNTIME, "pub(crate) enum ProtocolStartFailure {");
    let legacy = braced_item(RUNTIME, "impl ProtocolStartFailure {");
    let classify = braced_item(RUNTIME, "fn classify_protocol_start_failure<Q>(");
    let fixture = format!(
        "{MOCKS}\n#[derive(Debug)]\n{stage}\n{legacy}\n{classify}\n{CASES}"
    );
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-protocol-start-stage-{}-{:?}", std::process::id(), std::thread::current().id(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native startup-stage fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let output = Command::new(&binary).output().unwrap();
    assert!(output.status.success(), "native startup-stage behavior:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr));
}

const MOCKS: &str = r#"
#[derive(Debug, Eq, PartialEq)]
enum Error { PhysicalIdentity, UnknownPeer, Startup }
mod nt_component_suspension {
    pub enum PeerStartupError<Q, R> {
        InvalidPhase, BindingMismatch, Route(Q), Startup(Q), Resume(R),
    }
}
"#;

const CASES: &str = r#"
#[test]
fn pre_resume_peer_refusals_keep_no_effect_stage() {
    use nt_component_suspension::PeerStartupError;
    for error in [
        PeerStartupError::<u8, u64>::InvalidPhase,
        PeerStartupError::BindingMismatch,
        PeerStartupError::Route(7),
        PeerStartupError::Startup(8),
    ] {
        let stage = classify_protocol_start_failure(error);
        assert!(matches!(&stage, ProtocolStartFailure::NoEffect(Error::Startup)));
        assert_eq!(stage.into_legacy_error(), Error::Startup);
    }
}

#[test]
fn entered_resume_refusal_retains_native_status_and_legacy_mapping() {
    let stage = classify_protocol_start_failure(
        nt_component_suspension::PeerStartupError::<u8, u64>::Resume(0x1234),
    );
    assert!(matches!(&stage, ProtocolStartFailure::ResumeUncertain(0x1234)));
    assert_eq!(stage.into_legacy_error(), Error::Startup);
}

#[test]
fn native_preflight_status_remains_distinct_from_resume() {
    let stage = ProtocolStartFailure::NoEffect(Error::PhysicalIdentity);
    assert_eq!(stage.into_legacy_error(), Error::PhysicalIdentity);
    let stage = ProtocolStartFailure::CommitRefused(0xc0000008);
    assert_eq!(stage.into_legacy_error(), Error::Startup);
    let stage = ProtocolStartFailure::NoEffect(Error::UnknownPeer);
    assert_eq!(stage.into_legacy_error(), Error::UnknownPeer);
}
"#;
