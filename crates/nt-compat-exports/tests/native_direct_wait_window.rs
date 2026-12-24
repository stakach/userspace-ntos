//! #1033. A direct source IOCTL restores the parent's page and selects its client window before
//! the parent resumes. A kernel job holds no page, so it can run in between and select the
//! window of another process. Run the production entry of the resumed wait with that order.

use std::process::Command;

const RECEIVE: &str = include_str!("../../../components/ntos-executive/src/win32k_receive.rs");

#[test]
fn an_early_restored_wait_enters_win32k_with_its_own_client_window() {
    let resume = RECEIVE
        .split_once("pub(crate) unsafe fn resume_suspended_service_wait_component(")
        .expect("resume entry")
        .1;
    let start = resume
        .find("    let (selected, restored) = match pending.direct_page_restore {")
        .expect("page and window selection");
    let end = resume.find("    if !restored {").expect("restore refusal");
    run(
        "wait",
        HARNESS.replace("/* production */", &resume[start..end]),
    );
}

#[test]
fn a_gui_reply_enters_win32k_with_its_own_client_window() {
    let start = RECEIVE
        .find("pub(crate) unsafe fn admit_gui_reply(")
        .expect("GUI reply admission");
    let end = start + RECEIVE[start..].find("\n}\n").expect("admission body") + 3;
    run(
        "gui",
        GUI_HARNESS.replace("/* production */", &RECEIVE[start..end]),
    );
    assert_eq!(
        RECEIVE.matches("admit_exact_reply(").count(),
        1,
        "every GUI reply uses the one admission"
    );
}

fn run(name: &str, fixture: String) {
    let directory =
        std::env::temp_dir().join(format!("nt-direct-window-{name}-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&input, fixture).unwrap();
    let compile = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings", "--test"])
        .arg(input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    let result = if compile.status.success() {
        Command::new(binary)
            .arg("--test-threads=1")
            .output()
            .unwrap()
    } else {
        compile
    };
    std::fs::remove_dir_all(directory).unwrap();
    assert!(
        result.status.success(),
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

const HARNESS: &str = r#"
use std::cell::Cell;
const WINLOGON: u64 = 8;
const EXITING: u64 = 17;
thread_local! {
    static WINDOW: Cell<u64> = Cell::new(0);
    static PAGE_CURRENT: Cell<bool> = Cell::new(true);
    static SELECTION_REFUSED: Cell<bool> = Cell::new(false);
    static PAGE_RESTORES: Cell<usize> = Cell::new(0);
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum DirectSourcePageRestore { None, InFlight(u64), Applied(u64) }
#[derive(Clone, Copy)]
struct Snapshot { shared_resume: (), dispatch: u64, client: u64 }
#[derive(Clone, Copy)]
struct Pending { direct_page_restore: DirectSourcePageRestore, snapshot: Snapshot }
#[derive(Debug, PartialEq)]
enum ServiceWaitPumpCompletion { Fenced, Entered { window: u64 } }

mod service_sec_image { pub mod direct_source_page {
    pub unsafe fn restored_page_is_current(_: crate::Pending) -> bool {
        crate::PAGE_CURRENT.with(|current| current.get())
    }
} }
unsafe fn select_win32k_client_window(client: u64) -> bool {
    if SELECTION_REFUSED.with(|refused| refused.get()) { return false; }
    WINDOW.with(|window| window.set(client));
    true
}
unsafe fn select_and_restore_shared_resume_snapshot(_: (), _: u64, client: u64) -> (bool, bool) {
    PAGE_RESTORES.with(|count| count.set(count.get() + 1));
    let selected = select_win32k_client_window(client);
    (selected, selected)
}

unsafe fn resume(mut pending: Pending) -> ServiceWaitPumpCompletion {
/* production */
    assert!(selected && restored);
    assert_eq!(pending.direct_page_restore, DirectSourcePageRestore::None);
    ServiceWaitPumpCompletion::Entered { window: WINDOW.with(|window| window.get()) }
}
fn waiting(direct_page_restore: DirectSourcePageRestore) -> Pending {
    Pending { direct_page_restore, snapshot: Snapshot { shared_resume: (), dispatch: 0xb67, client: WINLOGON } }
}
/// The direct terminal selected winlogon; then the exiting thread's kernel job ran.
fn move_window() { WINDOW.with(|window| window.set(EXITING)); }

#[test]
fn a_kernel_job_moved_the_window_after_the_early_restore() {
    move_window();
    assert_eq!(unsafe { resume(waiting(DirectSourcePageRestore::Applied(1))) },
        ServiceWaitPumpCompletion::Entered { window: WINLOGON });
    assert_eq!(PAGE_RESTORES.with(|count| count.get()), 0, "the page is restored once only");
}
#[test]
fn a_window_that_cannot_be_selected_never_enters_the_provider() {
    move_window();
    SELECTION_REFUSED.with(|refused| refused.set(true));
    assert_eq!(unsafe { resume(waiting(DirectSourcePageRestore::Applied(1))) },
        ServiceWaitPumpCompletion::Fenced);
}
#[test]
fn a_lost_page_is_fenced_before_the_window_moves() {
    move_window();
    PAGE_CURRENT.with(|current| current.set(false));
    assert_eq!(unsafe { resume(waiting(DirectSourcePageRestore::Applied(1))) },
        ServiceWaitPumpCompletion::Fenced);
    assert_eq!(WINDOW.with(|window| window.get()), EXITING);
}
#[test]
fn an_ordinary_wait_still_selects_and_restores_together() {
    move_window();
    assert_eq!(unsafe { resume(waiting(DirectSourcePageRestore::None)) },
        ServiceWaitPumpCompletion::Entered { window: WINLOGON });
    assert_eq!(PAGE_RESTORES.with(|count| count.get()), 1);
}
"#;

const GUI_HARNESS: &str = r#"
use std::cell::Cell;
thread_local! {
    static WINDOW: Cell<u64> = Cell::new(17);
    static ACTIVE: Cell<bool> = Cell::new(true);
    static SELECTION_REFUSED: Cell<bool> = Cell::new(false);
}
type Win32kClientContext = u64;
mod nt_user_callback {
    pub type DispatchContext = u64;
    #[derive(Clone, Copy, Debug, PartialEq)] pub struct SharedPageSnapshot(pub u64);
    pub struct SharedPageLeaseIdentity { pub dispatch: u64, pub client: u64 }
}
mod spawn_hosts { #[derive(Clone, Copy)] pub struct GuiCopyoutReply; }
mod win32k_shared_page_authority {
    use crate::nt_user_callback::*;
    pub fn admit_exact_reply<R>(_: SharedPageLeaseIdentity, page: Option<&SharedPageSnapshot>, reply: R)
        -> Result<R, R> {
        if page.is_some() && crate::ACTIVE.with(|active| active.get()) { Ok(reply) } else { Err(reply) }
    }
}
struct Page(u64);
impl Page {
    fn lease_snapshot(&self, _: u64) -> Option<nt_user_callback::SharedPageSnapshot> {
        Some(nt_user_callback::SharedPageSnapshot(self.0))
    }
}
fn shared_page_client_identity(client: u64) -> u64 { client }
unsafe fn try_capture_exact_shared_resume_snapshot(dispatch: u64, _: u64) -> Option<Page> { Some(Page(dispatch)) }
unsafe fn select_win32k_client_window(client: u64) -> bool {
    if SELECTION_REFUSED.with(|refused| refused.get()) { return false; }
    WINDOW.with(|window| window.set(client));
    true
}
/* production */
#[test]
fn a_kernel_job_moved_the_window_while_the_reply_was_retained() {
    assert_eq!(unsafe { admit_gui_reply(5, 8, spawn_hosts::GuiCopyoutReply) },
        Some(nt_user_callback::SharedPageSnapshot(5)));
    assert_eq!(WINDOW.with(|window| window.get()), 8);
}
#[test]
fn a_window_that_cannot_be_selected_refuses_the_reply() {
    SELECTION_REFUSED.with(|refused| refused.set(true));
    assert_eq!(unsafe { admit_gui_reply(5, 8, spawn_hosts::GuiCopyoutReply) }, None);
}
#[test]
fn a_foreign_page_refuses_the_reply_and_leaves_the_window() {
    ACTIVE.with(|active| active.set(false));
    assert_eq!(unsafe { admit_gui_reply(5, 8, spawn_hosts::GuiCopyoutReply) }, None);
    assert_eq!(WINDOW.with(|window| window.get()), 17);
}
"#;
