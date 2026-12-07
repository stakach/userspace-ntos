//! #382 step 2a: a pool member's executor-local state is seeded through one constructor it
//! cannot skip, so a member with zero state is unrepresentable rather than checked at runtime.
//!
//! A worker block built with every field defaulted had `ipc_buffer = 0` (which breaks
//! `SavedMessageBuffer`, `admit` and `reply`), `client_pi = 0` (a valid process index, so not
//! even detectable), and its own empty parked-turn signals (so `parked_turn_snapshot()` on that
//! executor reported false fences).

use std::num::NonZeroU64;
use std::process::Command;
use std::sync::atomic::Ordering;

const SMSS_SCRATCH_BASE: u64 = 0x1000;

#[allow(dead_code, unexpected_cfgs)]
#[path = "../../../components/ntos-executive/src/executor/local.rs"]
mod native_local;

use native_local::{ClientContext, ExecutorLocal, MemberSeed, TransientLane};

const LOCAL: &str = include_str!("../../../components/ntos-executive/src/executor/local.rs");

#[test]
fn a_member_block_carries_its_seeded_ipc_buffer_client_and_roots_parked_turn_signals() {
    let client = ClientContext {
        pi: 3,
        scratch_base: 0x7000_0000,
    };
    let member = Box::new(ExecutorLocal::member(MemberSeed {
        ipc_buffer: NonZeroU64::new(0x4000_1000).unwrap(),
        transient: TransientLane::private(0x8000, 0x1000),
        client,
    }));
    assert_eq!(member.ipc_buffer.load(Ordering::Relaxed), 0x4000_1000);
    assert_eq!(member.client_pi.load(Ordering::Relaxed), 3);
    assert_eq!(member.scratch_base.load(Ordering::Relaxed), 0x7000_0000);
    assert_eq!(member.transient.bounds(0x10_0000, 0x1000), (0x7000, 0x8000));
    // One set of parked-turn signals: every block reads root's, so a member's fences are true.
    // Without the FS selection feature, `local()` is root's block.
    let root = native_local::local();
    assert!(core::ptr::eq(member.parked_turns, root.parked_turns));
    native_local::parked_turn_publisher().set_add_device_exclusive(true);
    assert!(member.parked_turns.add_device_exclusive());
    native_local::parked_turn_publisher().set_add_device_exclusive(false);
    assert!(!member.parked_turns.add_device_exclusive());
}

/// What code outside `local.rs` must not be able to write: a zero-state block or a fence write.
const FORBIDDEN: &[(&str, &str)] = &[
    (
        "defaulted constructor",
        "let _ = native_local::ExecutorLocal::new();",
    ),
    (
        "root constructor",
        "let _ = native_local::ExecutorLocal::root();",
    ),
    (
        "struct literal over a member",
        "let seed = native_local::MemberSeed {
            ipc_buffer: core::num::NonZeroU64::new(1).unwrap(),
            transient: native_local::TransientLane::root(),
            client: native_local::ClientContext::BOOT,
        };
        let member = native_local::ExecutorLocal::member(seed);
        let _ = native_local::ExecutorLocal {
            ipc_buffer: core::sync::atomic::AtomicU64::new(0),
            ..member
        };",
    ),
    (
        "a zero IPC buffer",
        "let _ = native_local::MemberSeed {
            ipc_buffer: 0,
            transient: native_local::TransientLane::root(),
            client: native_local::ClientContext::BOOT,
        };",
    ),
    (
        "a defaulted seed",
        "let _: native_local::MemberSeed = Default::default();",
    ),
    // A block holds a read-only view of root's parked-turn signals: it cannot write a fence.
    (
        "a fence written through a block",
        "native_local::local().parked_turns.add_device_exclusive.store(
            true, core::sync::atomic::Ordering::Release);",
    ),
    (
        "a publisher made from a block's view",
        "let _ = native_local::ParkedTurnPublisher(native_local::local().parked_turns);",
    ),
];

#[test]
fn a_zero_state_block_does_not_compile_outside_its_module() {
    let directory = std::env::temp_dir().join(format!(
        "nt-executor-local-seeding-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _remove = Remove(directory.clone());
    let module = directory.join("local.rs");
    std::fs::write(&module, LOCAL).unwrap();
    let compile = |name: &str, body: &str| {
        let input = directory.join(format!("{name}.rs"));
        std::fs::write(
            &input,
            format!(
                "#![allow(dead_code, unexpected_cfgs)]\nconst SMSS_SCRATCH_BASE: u64 = 0x1000;\n\
             #[path = {module:?}]\nmod native_local;\nfn main() {{\n{body}\n}}\n"
            ),
        )
        .unwrap();
        Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .args([
                "--edition=2021",
                "--crate-type=bin",
                "-Awarnings",
                "--emit=metadata",
            ])
            .arg("-o")
            .arg(directory.join(format!("{name}.rmeta")))
            .arg(&input)
            .output()
            .unwrap()
    };
    // The fixture itself compiles: only the zero-state line makes it fail.
    let control = compile("control", "let _ = native_local::ClientContext::BOOT;");
    assert!(
        control.status.success(),
        "control fixture:\n{}",
        String::from_utf8_lossy(&control.stderr)
    );
    for (index, (what, body)) in FORBIDDEN.iter().enumerate() {
        let output = compile(&format!("zero{index}"), body);
        assert!(
            !output.status.success(),
            "{what} compiled outside executor/local.rs"
        );
    }
}

#[test]
fn no_executive_code_builds_a_block_through_a_defaulted_constructor() {
    let sources = [
        include_str!("../../../components/ntos-executive/src/main.rs"),
        include_str!("../../../components/ntos-executive/src/executor/native_worker.rs"),
        include_str!("../../../components/ntos-executive/src/executor/native_supervisor.rs"),
    ];
    for source in sources {
        assert!(!source.contains("ExecutorLocal::new("));
        assert!(!source.contains("with_private_transient("));
    }
}

/// Root's service-loop owner is the only code that writes the shared parked-turn signals, and a
/// fault supervisor (its own scheduling context, possibly running while root is blocked) never
/// touches them.
#[test]
fn only_the_parked_turn_owner_names_the_publisher() {
    let executive = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src");
    let mut writers = Vec::new();
    let mut pending = vec![executive.clone()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs")
                && std::fs::read_to_string(&path)
                    .unwrap()
                    .contains("parked_turn_publisher")
            {
                writers.push(path.strip_prefix(&executive).unwrap().display().to_string());
            }
        }
    }
    writers.sort();
    assert_eq!(
        writers,
        [
            "executor/local.rs",
            "executor/mod.rs",
            "executor/parked_turns.rs"
        ]
    );
    let supervisor =
        include_str!("../../../components/ntos-executive/src/executor/native_supervisor.rs");
    let entry = supervisor
        .split_once("extern \"C\" fn supervisor_entry(")
        .unwrap()
        .1;
    assert!(!entry.contains("local()") && !entry.contains("parked_turn"));
}
