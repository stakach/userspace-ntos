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
    let root_witness = native_local::root_scheduling_witness().expect("root runs these tests");
    let publisher = native_local::ParkedTurnPublisher::for_root(&root_witness);
    publisher.set_add_device_exclusive(true);
    assert!(member.parked_turns.add_device_exclusive());
    publisher.set_add_device_exclusive(false);
    assert!(!member.parked_turns.add_device_exclusive());
}

/// #382 step 2c: only root's block yields the scheduling witness every signal writer needs, so
/// a member running a turn cannot write a fence or a batch drive's standing.
#[test]
fn only_roots_block_yields_the_scheduling_witness() {
    let member = Box::new(ExecutorLocal::member(MemberSeed {
        ipc_buffer: NonZeroU64::new(0x4000_1000).unwrap(),
        transient: TransientLane::private(0x8000, 0x1000),
        client: ClientContext::BOOT,
    }));
    assert!(native_local::scheduling_witness_for_test(
        native_local::local()
    ));
    assert!(!native_local::scheduling_witness_for_test(&member));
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
    // #382 step 2c: the publisher needs root's witness, which only `local.rs` builds.
    (
        "a publisher without root's witness",
        "let _ = native_local::ParkedTurnPublisher::for_root();",
    ),
    (
        "a forged root witness",
        "let _ = native_local::RootSchedulingWitness {
            _sealed: unimplemented!(),
            _this_thread: core::marker::PhantomData,
        };",
    ),
    (
        "a copied root witness",
        "let witness = native_local::root_scheduling_witness().unwrap();
        let _copy = witness.clone();",
    ),
    (
        "a root witness kept for another thread",
        "static KEPT: std::sync::Mutex<Option<native_local::RootSchedulingWitness>> =
            std::sync::Mutex::new(None);
        *KEPT.lock().unwrap() = native_local::root_scheduling_witness();",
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

/// Every executive file whose text contains `needle`, relative to the executive's `src`.
fn files_naming(needle: &str) -> Vec<String> {
    let executive = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src");
    let mut files = Vec::new();
    let mut pending = vec![executive.clone()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs")
                && std::fs::read_to_string(&path).unwrap().contains(needle)
            {
                files.push(path.strip_prefix(&executive).unwrap().display().to_string());
            }
        }
    }
    files.sort();
    files
}

/// Root's service-loop owner and its START admission are the only code that writes the shared
/// parked-turn signals, each under root's witness; a fault supervisor (its own scheduling
/// context, possibly running while root is blocked) never touches them.
#[test]
fn only_the_parked_turn_owner_names_the_publisher() {
    assert_eq!(
        files_naming("ParkedTurnPublisher::for_root("),
        ["executor/parked_turns.rs", "service_sec_image.rs"]
    );
    let supervisor =
        include_str!("../../../components/ntos-executive/src/executor/native_supervisor.rs");
    let entry = supervisor
        .split_once("extern \"C\" fn supervisor_entry(")
        .unwrap()
        .1;
    assert!(!entry.contains("local()") && !entry.contains("parked_turn"));
}

/// #382 step 2c: a START batch drive and its admission are root's work. Another executor that
/// reaches one stops at once with a named receipt, before any effect: never a status invented
/// for the caller, never the drive itself.
#[test]
fn root_only_work_stops_any_other_executor_before_its_effect() {
    let parked_turns =
        include_str!("../../../components/ntos-executive/src/executor/parked_turns.rs");
    let require = parked_turns
        .split_once("pub(crate) fn require_root(")
        .unwrap()
        .1
        .split("\n}\n")
        .next()
        .unwrap();
    assert!(
        require.contains("if let Some(root) = root_scheduling_witness() {\n        return root;")
    );
    assert!(require.contains("[executor-turn] root-required site="));
    assert!(require
        .trim_end()
        .ends_with("unsafe { core::arch::asm!(\"ud2\", options(noreturn)) }"));
    assert_eq!(
        files_naming("require_root("),
        [
            "executor/native_connect_turn.rs",
            "executor/parked_turns.rs",
            "hosted_pnp_start.rs",
            "service_sec_image.rs"
        ]
    );
    let start = include_str!("../../../components/ntos-executive/src/hosted_pnp_start.rs");
    let drive = start.split_once("unsafe fn drive_inner(").unwrap().1;
    let root = drive.find("require_root(b\"start-batch-drive\")").unwrap();
    let active = drive.find("ActiveHostedStartBatchDrive::enter()").unwrap();
    let standing = drive.find("StartAdmissionDrive::enter(&root,").unwrap();
    assert!(
        root < active && active < standing,
        "the witness precedes every drive effect"
    );
    let admission = start
        .split_once("fn start_waits_for_add_device_turn()")
        .unwrap()
        .1;
    assert!(
        admission
            .find("require_root(b\"start-admission\")")
            .unwrap()
            < admission.find("start_device_admission(&root)").unwrap()
    );
}
