//! An owner only the runtime loop can serve may fall due while a driver starts. Bootstrap must
//! arm it once, not after every pass: nothing here can clear it, so each shot is a wasted wake.
use std::process::Command;
const BOOT: &str = include_str!("../../../components/ntos-executive/src/dispatcher_bootstrap.rs");

fn item<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("missing {signature}"));
    let end = start + source[start..].find("\n}\n").expect("item end") + 3;
    &source[start..end]
}

#[test]
fn an_unserviceable_overdue_owner_is_armed_once() {
    let prepare = item(BOOT, "pub(crate) unsafe fn prepare_receive(");
    let collect = item(BOOT, "unsafe fn collect_owned_deadline");
    let dir = std::env::temp_dir().join(format!("nt-bootstrap-due-owner-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    let rearm = include_str!("../../nt-time/src/rearm_checkpoint.rs");
    let rearm = &rearm[..rearm.find("#[cfg(test)]").unwrap()];
    let guard = include_str!("../../nt-driver-start/src/parked_turn_wake.rs");
    let guard = &guard[guard.find("pub struct DueOwnerGuard").unwrap()..];
    let guard_end = guard.find("\nimpl DueOwnerGuard").unwrap();
    let guard = format!(
        "#[derive(Clone, Copy)]\n{}\n{}",
        &guard[..guard_end],
        item(guard, "impl DueOwnerGuard")
    );
    let rearm = rearm.replace("//!", "//");
    std::fs::write(
        &source,
        format!("{SUPPORT}\nmod nt_time {{ pub use crate::time::*; {rearm} }}\nmod nt_driver_start {{ {guard} }}\n{collect}\n{prepare}\n{CASES}"),
    )
    .unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&source)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stdout)
    );
}

const SUPPORT: &str = r#"
use std::cell::RefCell;
mod time {
    #[derive(Clone, Copy)] pub struct TimeSnapshot { pub monotonic_100ns: u64 }
    pub fn earliest_deadline<const N: usize>(owners: [(Option<u64>, u64); N]) -> Option<(u64, u64)> {
        owners.into_iter().filter_map(|(deadline, source)| Some((deadline?, source))).min()
    }
}
thread_local! {
    static OWNERS: RefCell<[(Option<u64>, u64); 2]> = RefCell::new([(None, 22), (None, 74)]);
    static SHOTS: RefCell<Vec<(u64, u64)>> = RefCell::new(Vec::new());
}
const DELAY_TIMER_SOURCE_SYSTEM_WAL_BATCH: u64 = 71;
const DELAY_TIMER_SOURCE_HOSTED_ZW_WAIT: u64 = 74;
fn nt_time_snapshot() -> nt_time::TimeSnapshot { nt_time::TimeSnapshot { monotonic_100ns: 1000 } }
unsafe fn delay_timer_init() -> bool { true }
unsafe fn delay_timer_program(deadline: u64, source: u64) -> bool {
    SHOTS.with_borrow_mut(|shots| shots.push((deadline, source))); true
}
struct Gate; static TIMER_DELIVERY_GATE: Gate = Gate;
impl Gate { fn try_enter(&self) -> Option<()> { Some(()) } }
struct Rearm; static mut REARM: Rearm = Rearm;
impl Rearm { fn pending(&self) -> Option<u64> { Some(1) } fn complete(&mut self, _: u64) -> bool { true } }
static mut DUE_OWNERS: nt_driver_start::DueOwnerGuard = nt_driver_start::DueOwnerGuard::new();
struct Seed { dispatcher: Dispatcher } struct Dispatcher { provider_timers: Option<()> }
struct Boot; static mut BOOTSTRAP: Boot = Boot;
impl Boot {
    fn is_owned(&self) -> bool { true }
    fn with_ref<R>(&self, f: impl FnOnce(&Seed) -> R) -> Result<R, ()> {
        Ok(f(&Seed { dispatcher: Dispatcher { provider_timers: None } }))
    }
}
mod service_sec_image {
    pub fn bootstrap_dispatcher_deadlines(_: Option<&()>, _: crate::nt_time::TimeSnapshot) {}
    pub mod component_resume { pub fn retained_deadline() -> Option<u64> { None } }
}
mod driver_launch {
    pub fn hosted_zw_wait_timer(_: crate::nt_time::TimeSnapshot) -> Option<(u64, u64)> { None }
    pub fn system_wal_batch_timer_publication(_: u64) -> Option<u64> { None }
}
mod timer_deadline {
    pub const OWNER_COUNT: usize = 2;
    pub struct OwnerDeadlines {
        pub dispatcher: (), pub hosted_zw_wait: Option<u64>, pub hosted_file_entry_zw_wait: Option<u64>,
        pub user_timer: Option<u64>, pub job_time: Option<u64>, pub component_resume: Option<u64>,
        pub root_receive_restore: Option<u64>, pub primary_alias: Option<u64>, pub hosted_spawn_abort: Option<u64>,
    }
    pub unsafe fn owners(_: crate::nt_time::TimeSnapshot, _: OwnerDeadlines) -> [(Option<u64>, u64); 2] {
        crate::OWNERS.with_borrow(|owners| *owners)
    }
}
"#;

const CASES: &str = r#"
#[test] fn overdue_owner_is_armed_once_and_never_masks_a_later_one() { unsafe {
    let own = |fold, wait| OWNERS.with_borrow_mut(|owners| *owners = [(fold, 22), (wait, 74)]);
    let shots = || SHOTS.with_borrow_mut(std::mem::take);
    own(Some(900), None);
    for _ in 0..4 { prepare_receive().unwrap(); }
    assert_eq!(shots(), [(900, 22)], "nobody serves it here, so arming it again is a spin");
    own(Some(900), Some(1500));
    prepare_receive().unwrap();
    assert_eq!(shots(), [(1500, 74)], "the overdue owner must not hide a future deadline");
    own(Some(950), Some(1500));
    prepare_receive().unwrap();
    assert_eq!(shots(), [(950, 22)], "a due owner that moved is new work");
} }
"#;
