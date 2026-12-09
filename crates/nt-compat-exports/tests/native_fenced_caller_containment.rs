//! #382 S1: a caller whose win32k or callback effect is uncertain is contained, not the OS.
//!
//! Each site below has an exact, finished provider side (the dispatch never entered, or it
//! returned) and an uncertain root-side effect for one caller. No NT status can be reported,
//! so the caller's Reply is fenced into the handoff table and its thread stays blocked for
//! good, like a hung NT thread, with the uncertain scope retained. Every other owner keeps
//! being served. Only a refused fence, which leaves the Reply in root's slot, still stops the
//! loop, under the site's own reason.

use std::process::Command;

const FLOW: &str = include_str!("../../../components/ntos-executive/src/executor/flow.rs");
const WIN32K: &str =
    include_str!("../../../components/ntos-executive/src/executor/syscall_win32k.rs");
const SYSCALL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall.rs");
const SERVICE: &str =
    include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

/// The contained sites: (source, reason).
const SITES: [(&str, &str); 7] = [
    ("win32k", "win32k-preentry-busy-retained"),
    ("win32k", "win32k-class-output-retained"),
    ("win32k", "win32k-arg-capture-retained"),
    ("syscall", "callback-context-publication-uncertain"),
    ("syscall", "callback-zero-context-uncertain"),
    ("syscall", "callback-output-uncertain"),
    ("syscall", "callback-arg-capture-uncertain"),
];

/// One item, from its doc comment and attributes to its closing brace.
fn item(source: &str, declaration: &str) -> String {
    let found = source
        .find(declaration)
        .unwrap_or_else(|| panic!("`{declaration}`"));
    let mut start = source[..found].rfind('\n').map_or(0, |at| at + 1);
    while let Some(above) = source[..start.saturating_sub(1)].rfind('\n') {
        let line = source[above + 1..start - 1].trim_start();
        if !(line.starts_with("///") || line.starts_with("#[")) {
            break;
        }
        start = above + 1;
    }
    let end = source[start..].find("\n}\n").expect("end of item") + start + 3;
    source[start..end].replace("pub(super) ", "pub(crate) ")
}

/// The statement that names `reason`, and the source text before it back to the previous
/// blank line or block opener: the site's own decision.
fn site<'a>(source: &'a str, reason: &str) -> &'a str {
    let quoted = format!("b\"{reason}\"");
    let at = source
        .find(&quoted)
        .unwrap_or_else(|| panic!("site `{reason}`"));
    assert_eq!(
        source.matches(&quoted).count(),
        1,
        "`{reason}` names one site"
    );
    let start = source[..at]
        .rfind("\n\n")
        .max(source[..at].rfind("{\n"))
        .unwrap_or(0);
    &source[start..at + quoted.len()]
}

#[test]
fn every_contained_site_decides_by_its_fence_and_never_ignores_it() {
    for (file, reason) in SITES {
        let source = if file == "win32k" { WIN32K } else { SYSCALL };
        let decision = site(source, reason);
        assert!(
            !decision.contains("let _ = fence_win32k_handoff_caller("),
            "`{reason}` ignores whether its caller was fenced"
        );
        assert!(
            decision.contains("contain_fenced_caller("),
            "`{reason}` contains its caller"
        );
        assert!(
            !decision.contains("exit.record("),
            "`{reason}` stops the loop on its own"
        );
    }
}

/// S4a: when a completed callback's Ps identity cannot be published, the provider dispatch
/// has finished and only this caller's root-side effect is uncertain, so it is contained
/// through the fence. A callback that suspended into a wait is contained too, but its Reply
/// goes with the lane's continuation into a quarantined callback-wait row instead (#729,
/// `native_callback_wait_containment.rs`); only a refused Reply park stays a stop.
#[test]
fn an_unpublished_callback_context_contains_only_a_completed_callback() {
    let publication = SYSCALL
        .find("if !sync_completed_user_callback_win32k_context(")
        .expect("the publication check");
    let contained = SYSCALL.find("b\"callback-context-publication-uncertain\"").unwrap();
    let stopped = SYSCALL.find("b\"callback-context-publication-uncertain-wait\"").unwrap();
    assert!(publication < contained && contained < stopped, "both decisions follow the check");
    let decision = &SYSCALL[publication..contained];
    assert!(
        decision.contains("if let win32k_glue::CompletedUserCallback::Completed { .. } = completion {"),
        "only a completed callback is contained:\n{decision}"
    );
    let wait = &SYSCALL[stopped..];
    let wait = &wait[..wait.find("let staged_context = match completion {").unwrap()];
    assert!(
        wait.contains("callback_wait_retention::contain_reserved_callback_wait(")
            && !wait.contains("contain_fenced_caller("),
        "a suspended callback wait keeps one owner for its Reply:\n{wait}"
    );
}

/// D3: a fenced Reply is recorded under the caller's exact identity (process generation,
/// thread and TCB), never under a numeric pi/tid a later generation may reuse.
#[test]
fn the_fence_table_keys_each_reply_by_the_exact_caller() {
    let fence = item(SERVICE, "pub(crate) unsafe fn fence_win32k_handoff_caller(");
    assert!(
        fence.contains("caller: nt_user_host::fenced_reply::FencedCaller,"),
        "the fence names its exact caller:\n{fence}"
    );
    assert!(fence.contains("fenced.reserve(caller)"), "a slot is reserved before the Reply moves");
    let reserve = fence.find("fenced.reserve(caller)").unwrap();
    let steal = fence.find("steal_main_reply()").expect("the Reply leaves root's slot");
    assert!(reserve < steal, "the reservation precedes the Reply rotation");
    assert!(
        SERVICE.contains("nt_user_host::fenced_reply::FencedReplyTable<WIN32K_HANDOFF_FENCE_CAP>"),
        "the fence table is the exact-identity table"
    );
}

#[test]
fn a_fenced_caller_is_contained_and_only_a_refused_fence_stops_the_loop() {
    let helper = item(FLOW, "pub(super) unsafe fn contain_fenced_caller(");
    let receipt = item(FLOW, "pub(super) unsafe fn receive_after_contained_caller(");
    let fixture = format!("{SUPPORT}\n{helper}\n{receipt}\n{CASES}");
    let directory = std::env::temp_dir().join(format!(
        "nt-fenced-caller-containment-{}-{}",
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
        "containment fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success(),
        "containment regression:\n{}{}",
        stdout,
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        stdout.contains("test result: ok. 2 passed"),
        "every case ran:\n{stdout}"
    );
}

const SUPPORT: &str = r##"
use std::cell::RefCell;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, PartialEq, Eq)]
pub enum Turn {
    Next,
    Exit,
}

pub struct World {
    pub fence_accepts: bool,
    pub fenced: Vec<(Vec<u8>, nt_user_host::fenced_reply::FencedCaller, u64)>,
    pub receives: Vec<u64>,
    pub out: String,
}

thread_local! {
    pub static WORLD: RefCell<World> = RefCell::new(World {
        fence_accepts: true, fenced: Vec::new(), receives: Vec::new(), out: String::new(),
    });
}

pub fn print_str(bytes: &[u8]) {
    WORLD.with(|world| world.borrow_mut().out.push_str(&String::from_utf8_lossy(bytes)));
}
pub fn print_u64(value: u64) {
    print_str(value.to_string().as_bytes());
}
pub fn print_hex_u64(value: u64) {
    print_str(format!("{value:#x}").as_bytes());
}

/// Root's Reply slot: the fence rotates the caller's Reply out and installs a fresh one.
pub static REPLY_MAIN_SLOT: AtomicU64 = AtomicU64::new(0x51);
pub struct Local {
    pub reply_main_slot: &'static AtomicU64,
}
pub fn local() -> Local {
    Local { reply_main_slot: &REPLY_MAIN_SLOT }
}

pub mod nt_user_host {
    pub mod fenced_reply {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct FencedCaller {
            pub pi: usize,
            pub generation: u64,
            pub tid: u64,
            pub tcb: u64,
        }
    }
}

pub unsafe fn fence_win32k_handoff_caller(
    reason: &[u8],
    caller: nt_user_host::fenced_reply::FencedCaller,
    ssn: u64,
) -> bool {
    WORLD.with(|world| {
        let mut world = world.borrow_mut();
        if !world.fence_accepts {
            return false;
        }
        world.fenced.push((reason.to_vec(), caller, ssn));
        REPLY_MAIN_SLOT.store(0x52, Ordering::Relaxed);
        true
    })
}

pub mod nt_status {
    pub struct NtStatus(i32);
    impl NtStatus {
        pub const DEVICE_BUSY: NtStatus = NtStatus(0x8000_0011u32 as i32);
        pub const fn raw(&self) -> i32 {
            self.0
        }
    }
}

#[derive(Default)]
pub struct ProcExec {
    pub faults: u64,
    pub first: u64,
    pub ntfaults: u64,
}

#[derive(Default)]
pub struct LoopExit {
    pub faults: u64,
    pub first: u64,
    pub ntfaults: u64,
    pub stop: u64,
    pub stop_ssn: u64,
    pub reason: Option<&'static [u8]>,
}
impl LoopExit {
    pub fn record(&mut self, reason: &'static [u8]) {
        self.reason = Some(reason);
    }
}

pub struct Ingress {
    pub fault_ep: u64,
}
pub struct ExecNtHandler;
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Message {
    pub badge: u64,
    pub mi: u64,
    pub m0: u64,
    pub m1: u64,
    pub m2: u64,
    pub m3: u64,
}
pub struct LoopState {
    pub exit: LoopExit,
    pub ingress: Ingress,
    pub handler: &'static mut ExecNtHandler,
    pub msg: Message,
}

pub type Received = (u64, u64, u64, u64, u64, u64);
pub unsafe fn receive(
    _ingress: &mut Ingress,
    _handler: &mut ExecNtHandler,
    _exit: &mut LoopExit,
    _ep: u64,
    reply: impl FnOnce() -> u64,
) -> ControlFlow<Turn, Received> {
    let reply = reply();
    WORLD.with(|world| world.borrow_mut().receives.push(reply));
    ControlFlow::Continue((0x77, 1, 2, 3, 4, 5))
}
"##;

const CASES: &str = r##"
mod cases {
    use super::*;

    const CALLER: nt_user_host::fenced_reply::FencedCaller =
        nt_user_host::fenced_reply::FencedCaller { pi: 1, generation: 3, tid: 0x2a, tcb: 0x900 };

    fn world(fence_accepts: bool) -> (LoopState, Vec<ProcExec>, Vec<[u64; 512]>) {
        WORLD.with(|world| {
            *world.borrow_mut() = World {
                fence_accepts, fenced: Vec::new(), receives: Vec::new(), out: String::new(),
            }
        });
        REPLY_MAIN_SLOT.store(0x51, Ordering::Relaxed);
        let handler = Box::leak(Box::new(ExecNtHandler));
        let lp = LoopState {
            exit: LoopExit { faults: 9, first: 8, ntfaults: 7, ..LoopExit::default() },
            ingress: Ingress { fault_ep: 3 },
            handler,
            msg: Message { badge: 0x40, m0: 0x1234, ..Message::default() },
        };
        (lp, vec![ProcExec::default(), ProcExec::default()], vec![[0; 512]; 2])
    }

    #[test]
    fn a_fenced_caller_is_contained_and_the_loop_receives_the_next_message() {
        let (mut lp, mut procs, mut pfilled) = world(true);
        let filled = [6u64; 512];
        let turn = unsafe {
            contain_fenced_caller(&mut lp.ingress, lp.handler, &mut lp.exit, &mut lp.msg, &mut procs, &mut pfilled, &filled, CALLER, 0x1234,
                b"win32k-arg-capture-retained")
        };
        assert_eq!(turn, Turn::Next);
        assert_eq!(lp.exit.reason, None, "the loop goes on");
        WORLD.with(|world| {
            let world = world.borrow();
            assert_eq!(world.fenced,
                [(b"win32k-arg-capture-retained".to_vec(), CALLER, 0x1234)]);
            assert_eq!(world.receives, [0x52], "the next receive uses root's fresh Reply");
            assert!(world.out.contains(
                "[caller-contained] reason=win32k-arg-capture-retained pi/tid/ssn=1/42/0x1234\n"),
                "{}", world.out);
        });
        assert_eq!(lp.msg, Message { badge: 0x77, mi: 1, m0: 2, m1: 3, m2: 4, m3: 5 });
        assert_eq!((procs[1].faults, procs[1].first, procs[1].ntfaults), (9, 8, 7));
        assert_eq!(pfilled[1], filled);
    }

    #[test]
    fn a_refused_fence_keeps_the_reply_in_roots_slot_and_stops_under_the_sites_reason() {
        let (mut lp, mut procs, mut pfilled) = world(false);
        let filled = [6u64; 512];
        let turn = unsafe {
            contain_fenced_caller(&mut lp.ingress, lp.handler, &mut lp.exit, &mut lp.msg, &mut procs, &mut pfilled, &filled, CALLER, 0x1234,
                b"callback-output-uncertain")
        };
        assert_eq!(turn, Turn::Exit);
        assert_eq!(lp.exit.reason, Some(&b"callback-output-uncertain"[..]));
        assert_eq!(lp.exit.stop, 0x8000_0011);
        assert_eq!(lp.exit.stop_ssn, 0x1234);
        assert_eq!(REPLY_MAIN_SLOT.load(Ordering::Relaxed), 0x51, "the Reply stays owned");
        WORLD.with(|world| {
            let world = world.borrow();
            assert!(world.receives.is_empty(), "no receive could reuse root's Reply");
            assert!(!world.out.contains("[caller-contained]"));
        });
    }
}
"##;
