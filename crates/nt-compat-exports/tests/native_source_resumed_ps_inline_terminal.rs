//! KVM 49069254150: an exact selected Ps ProviderWait owns an inline source Work,
//! yet a single direct pass both creates and ACKs its terminal before the resumed
//! pump can observe `SourceWorkYielded`. Dispatch may run, but the inline terminal
//! must remain unacknowledged until its selected owner binds.

use std::process::Command;

const SOURCE: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_win32k_source_ioctl.rs"
);

fn direct_candidate_selection() -> String {
    let start = "    let Some((index, mut work, hold_inline_terminal)) = (0..count).find_map(|step| {";
    let end = "    }) else { return false };";
    let rest = SOURCE.split_once(start).expect("direct Work candidate selection").1;
    let body = rest.split_once(end).expect("candidate selection end").0;
    // Compile the production selection, including its source-owner guard, rather than
    // restating the selection decision in this fixture.
    let mut selected = String::from(start);
    selected.push_str(body);
    selected.push_str(end);
    selected
}

fn inline_terminal_hold() -> String {
    let start = "        if hold_inline_terminal && !self.pending && self.terminal.is_some() {";
    let end = "        if self.pending && !self.reply_entered {";
    let rest = SOURCE.split_once(start).expect("inline terminal pause").1;
    let body = rest.split_once(end).expect("pending Reply boundary").0;
    format!("{start}{body}")
}

#[test]
fn selected_ps_inline_terminal_waits_for_observation_and_binding() {
    let fixture = HARNESS.replace("/* select */", &direct_candidate_selection())
        .replace("/* hold */", &inline_terminal_hold());
    let directory = std::env::temp_dir().join(format!(
        "nt-resumed-ps-preterminal-{}-{}",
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
    let compile = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings", "--test"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    let result = if compile.status.success() {
        Command::new(&binary).arg("--test-threads=1").output().unwrap()
    } else {
        compile
    };
    let _ = std::fs::remove_dir_all(directory);
    assert!(
        result.status.success(),
        "selected Ps source Work must wait for its exact retained owner:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr),
    );
}

const HARNESS: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Work { route: u64, dispatch: u64, reply: u64, token: u64,
    entered: bool, pending: bool, terminal: Option<u32>, kernel_job_owner: Option<u64> }
impl Work {
    fn ready_for_nested_step(&self) -> bool { true }
    fn unowned_inline_candidate(&self) -> bool {
        !self.pending && self.kernel_job_owner.is_none()
            && (!self.entered || self.terminal.is_some())
    }
    fn after_dispatch(&self, hold_inline_terminal: bool) -> bool {
        /* hold */
        DIRECT_ACKS.fetch_add(1, Ordering::Relaxed);
        true
    }
}
mod win32k_glue {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct ServiceWaitYield {
        pub route: u64, pub dispatch: u64, pub reply: u64, pub token: u64,
    }
}
mod service_sec_image {
    pub mod kernel_provider_activation {
        use crate::{win32k_glue::ServiceWaitYield, SELECTED, WORK};
        // The resumed pump has not returned SourceWorkYielded yet. This existing
        // guard sees only a post-observation candidate and is false here.
        pub fn pending_resumed_wait(_: ServiceWaitYield) -> bool { false }
        pub fn selected_inline_source_wait(wait: ServiceWaitYield) -> bool {
            unsafe { SELECTED == Some(wait) && (&*core::ptr::addr_of!(WORK))
                .iter().flatten().any(|work| work.route == wait.route
                    && work.dispatch == wait.dispatch && work.reply == wait.reply
                    && work.token == wait.token && work.kernel_job_owner.is_none()
                    && !work.pending) }
        }
    }
}
static mut WORK: Vec<Option<Work>> = Vec::new();
static mut EXECUTING: Vec<usize> = Vec::new();
static mut SELECTED: Option<win32k_glue::ServiceWaitYield> = None;
static CURSOR: AtomicU64 = AtomicU64::new(0);
static DIRECT_ADVANCES: AtomicU64 = AtomicU64::new(0);
static DIRECT_ACKS: AtomicU64 = AtomicU64::new(0);

fn wait() -> win32k_glue::ServiceWaitYield {
    // KVM 49069254150: exact selected Ps owner for source token 0x421.
    win32k_glue::ServiceWaitYield {
        route: 48, dispatch: 0x2041d, reply: 0x1418e, token: 0x421,
    }
}
fn source(entered: bool, pending: bool, terminal: bool, owner: Option<u64>) -> Work {
    Work { route: wait().route, dispatch: wait().dispatch,
        reply: wait().reply, token: wait().token,
        entered, pending, terminal: terminal.then_some(0), kernel_job_owner: owner }
}
unsafe fn reset(source: Work) {
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    rows.clear(); rows.push(Some(source));
    (&mut *core::ptr::addr_of_mut!(EXECUTING)).clear();
    core::ptr::write(core::ptr::addr_of_mut!(SELECTED), Some(wait()));
    CURSOR.store(0, Ordering::Relaxed);
    DIRECT_ADVANCES.store(0, Ordering::Relaxed);
    DIRECT_ACKS.store(0, Ordering::Relaxed);
}
unsafe fn direct_redrive_selects_one(nested_ready_only: bool) -> bool {
    let count = (&*core::ptr::addr_of!(WORK)).len();
    if count == 0 { return false; }
    let start = CURSOR.load(Ordering::Relaxed) as usize % count;
    /* select */
    let _ = (index, &mut work, hold_inline_terminal);
    DIRECT_ADVANCES.fetch_add(1, Ordering::Relaxed);
    true
}
#[test]
fn selected_ps_wait_defers_one_pass_terminal_before_observation() {
    unsafe { reset(source(false, false, false, None)); }
    assert!(service_sec_image::kernel_provider_activation::selected_inline_source_wait(wait()));
    assert!(!service_sec_image::kernel_provider_activation::pending_resumed_wait(wait()));
    assert!(unsafe { direct_redrive_selects_one(false) },
        "RED: selected Work must enter its device once to learn if it is inline or Pending");
    assert_eq!(DIRECT_ADVANCES.load(Ordering::Relaxed), 1);
    unsafe { reset(source(true, false, true, None)); }
    assert!(!unsafe { direct_redrive_selects_one(false) },
        "RED: the unacknowledged inline terminal must wait for selected Ps ownership");
    assert_eq!(DIRECT_ADVANCES.load(Ordering::Relaxed), 0);
    let terminal = source(true, false, true, None);
    assert!(!terminal.after_dispatch(true), "selected inline terminal must pause before ACK");
    assert_eq!(DIRECT_ACKS.load(Ordering::Relaxed), 0);
    assert!(terminal.after_dispatch(false), "bound Work may deliver its terminal");
    assert_eq!(DIRECT_ACKS.load(Ordering::Relaxed), 1);
}
#[test]
fn stale_dispatch_does_not_capture_the_selected_wait() {
    unsafe { let mut work = source(false, false, false, None);
        work.dispatch += 1; reset(work); }
    assert!(unsafe { direct_redrive_selects_one(false) });
    assert_eq!(DIRECT_ADVANCES.load(Ordering::Relaxed), 1);
}
#[test]
fn wrong_reply_does_not_capture_the_selected_wait() {
    unsafe { let mut work = source(false, false, false, None);
        work.reply += 1; reset(work); }
    assert!(unsafe { direct_redrive_selects_one(false) });
    assert_eq!(DIRECT_ADVANCES.load(Ordering::Relaxed), 1);
}
#[test]
fn captured_but_unselected_wait_does_not_capture_source_work() {
    unsafe { reset(source(false, false, false, None));
        core::ptr::write(core::ptr::addr_of_mut!(SELECTED), None); }
    assert!(unsafe { direct_redrive_selects_one(false) });
    assert_eq!(DIRECT_ADVANCES.load(Ordering::Relaxed), 1);
}
#[test]
fn bound_work_can_progress_after_selected_owner_claims_it() {
    unsafe { reset(source(true, false, true, Some(9))); }
    assert!(unsafe { direct_redrive_selects_one(false) });
    assert_eq!(DIRECT_ADVANCES.load(Ordering::Relaxed), 1);
}
#[test]
fn pending_work_does_not_wait_for_an_inline_terminal_owner() {
    unsafe { reset(source(true, true, false, None)); }
    assert!(unsafe { direct_redrive_selects_one(false) });
    assert_eq!(DIRECT_ADVANCES.load(Ordering::Relaxed), 1);
    assert!(source(true, true, false, None).after_dispatch(true));
}
"#;
