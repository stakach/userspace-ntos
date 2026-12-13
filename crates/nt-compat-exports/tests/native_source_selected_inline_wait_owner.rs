//! Exercise the production selected Ps source-wait predicate before direct IOCTL effects.
//! The physical source identity, selected frame, and Work must all name the same owner.

use std::process::Command;

const SOURCE: &str = include_str!(
    "../../../components/ntos-executive/src/kernel_provider_source_work.rs"
);
const IOCTL_SOURCE: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_win32k_source_ioctl.rs"
);

fn run_fixture(name: &str, fixture: String) {
    let directory = std::env::temp_dir().join(format!(
        "{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compile = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings", "--test"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    let result = if compile.status.success() {
        Command::new(&binary).arg("--test-threads=1").output().unwrap()
    } else {
        compile
    };
    let _ = std::fs::remove_dir_all(directory);
    assert!(result.status.success(), "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr));
}

#[test]
fn selected_inline_source_wait_requires_one_exact_authenticated_owner() {
    let start = "pub(crate) unsafe fn selected_inline_source_wait(";
    let source = SOURCE.split_once(start).expect("production selected-wait helper").1;
    let body = format!("{start}{}", source.split_once("\n}\n").expect("helper end").0);
    let fixture = HARNESS.replace("/* production helper */", &(body + "\n}"));
    run_fixture("nt-selected-inline-source", fixture);
}

#[test]
fn unique_unowned_work_requires_a_preentry_or_unacknowledged_inline_terminal() {
    let candidate_start = "    fn unowned_inline_candidate(&self) -> bool {";
    let candidate = IOCTL_SOURCE.split_once(candidate_start)
        .expect("production Work candidate").1
        .split_once("\n    }\n").expect("candidate end").0;
    let candidate = format!("{candidate_start}{candidate}\n    }}");
    let lookup_start = "pub(crate) unsafe fn unowned_inline_source_work(";
    let lookup = IOCTL_SOURCE.split_once(lookup_start)
        .expect("production unique Work lookup").1
        .split_once("\n}\n").expect("lookup end").0;
    let lookup = format!("{lookup_start}{lookup}\n}}");
    let fixture = WORK_HARNESS
        .replace("/* production candidate */", &candidate)
        .replace("/* production lookup */", &lookup);
    run_fixture("nt-unowned-inline-work", fixture);
}

const HARNESS: &str = r#"
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Route(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Lane(u16);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Dispatch { lane: Lane, epoch: u64 }
impl Dispatch { fn lane(self) -> Lane { self.lane } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Owner(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Key(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Capture(Key);
impl Capture { fn key(self) -> Key { self.0 } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Caller;
impl Caller {
    fn activation_id(self) -> u64 { 1 }
    fn dispatch(self) -> Dispatch { DISPATCH }
    fn owner(self) -> Owner { Owner(7) }
}
const DISPATCH: Dispatch = Dispatch { lane: Lane(48), epoch: 0x25a84 };
const WAIT: win32k_glue::ServiceWaitYield = win32k_glue::ServiceWaitYield {
    route: Route(42), dispatch: DISPATCH, reply: 82243, token: 1058,
};
mod win32k_glue {
    use super::*;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct ServiceWaitYield {
        pub route: Route, pub dispatch: Dispatch, pub reply: u64, pub token: u64,
    }
}
#[derive(Clone, Copy)]
struct Config {
    work: win32k_glue::ServiceWaitYield,
    work_count: usize,
    work_owned: bool,
    ps: bool,
    resumed: bool,
    selected: bool,
    resuming_frame: bool,
    frame_owner: Owner,
    authenticated: bool,
    shape_matches: bool,
    channel_route: Route,
    physical_reply: u64,
    physical_token: u64,
}
impl Config {
    const fn exact() -> Self {
        Self {
            work: WAIT, work_count: 1, work_owned: false, ps: true,
            resumed: true, selected: true, resuming_frame: true,
            frame_owner: Owner(7), authenticated: true, shape_matches: true,
            channel_route: WAIT.route, physical_reply: WAIT.reply,
            physical_token: WAIT.token,
        }
    }
}
static mut CONFIG: Config = Config::exact();
struct Recipient;
impl Recipient {
    fn ps_retirement(&self) -> Option<()> {
        unsafe { (*core::ptr::addr_of!(CONFIG)).ps.then_some(()) }
    }
    fn resumed_from_wait(&self) -> bool {
        unsafe { (*core::ptr::addr_of!(CONFIG)).resumed }
    }
    fn selected_wait_capture(&self) -> Option<Capture> {
        unsafe { (*core::ptr::addr_of!(CONFIG)).selected.then_some(Capture(Key(0x208b))) }
    }
    fn execution_channel(&self, _: Caller) -> Result<Channel, u32> {
        Ok(Channel { route: unsafe { (*core::ptr::addr_of!(CONFIG)).channel_route } })
    }
    fn matches(&self, _: &Channel) -> bool {
        unsafe { (*core::ptr::addr_of!(CONFIG)).shape_matches }
    }
}
struct Activations { recipient: Recipient }
impl Activations {
    fn next_matching_recipient_after(
        &self, cursor: u64, predicate: impl Fn(&Recipient) -> bool,
    ) -> Option<Caller> {
        (cursor == 0 && predicate(&self.recipient)).then_some(Caller)
    }
    fn recipient(&self, _: Caller) -> Result<&Recipient, u32> { Ok(&self.recipient) }
}
static ACTIVATIONS: Activations = Activations { recipient: Recipient };
#[derive(Clone, Copy)] struct Channel { route: Route }
fn authenticated_channel_caller(_: &Channel) -> Result<Caller, u32> {
    unsafe { (*core::ptr::addr_of!(CONFIG)).authenticated.then_some(Caller).ok_or(1) }
}
enum ComponentNativeContinuation { Kernel(Capture), Other }
mod nt_component_suspension {
    pub enum SuspensionPhase { Resuming { selected: u64 }, Waiting }
}
struct Frame {
    key: Key, owner: Owner, continuation: ComponentNativeContinuation,
    phase: nt_component_suspension::SuspensionPhase,
}
struct Lanes;
impl Lanes {
    fn top(&self, _: Lane) -> Result<Option<Frame>, ()> {
        let config = unsafe { *core::ptr::addr_of!(CONFIG) };
        Ok(Some(Frame {
            key: Key(0x208b), owner: config.frame_owner,
            continuation: ComponentNativeContinuation::Kernel(Capture(Key(0x208b))),
            phase: if config.resuming_frame {
                nt_component_suspension::SuspensionPhase::Resuming { selected: 1 }
            } else {
                nt_component_suspension::SuspensionPhase::Waiting
            },
        }))
    }
}
static COMPONENT_SUSPENSIONS: Lanes = Lanes;
mod driver_launch {
    pub mod hosted_kernel_win32k_source_ioctl {
        use super::super::*;
        pub unsafe fn unowned_inline_source_work(
            route: Route, dispatch: Dispatch, reply: u64, token: u64,
        ) -> bool {
            let config = *core::ptr::addr_of!(CONFIG);
            config.work_count == 1 && !config.work_owned
                && (route, dispatch, reply, token)
                    == (config.work.route, config.work.dispatch,
                        config.work.reply, config.work.token)
        }
    }
}
mod ingress {
    use super::*;
    pub fn channel_route(channel: &Channel) -> Result<Option<Route>, ()> {
        Ok(Some(channel.route))
    }
    pub fn dispatch(route: Route) -> Result<Dispatch, ()> {
        if route == WAIT.route { Ok(DISPATCH) } else { Err(()) }
    }
    pub fn parked_service_wait_identity(
        route: Route, dispatch: Dispatch,
    ) -> Result<Option<(u64, u64)>, ()> {
        let config = unsafe { *core::ptr::addr_of!(CONFIG) };
        Ok(((route, dispatch) == (WAIT.route, DISPATCH))
            .then_some((config.physical_reply, config.physical_token)))
    }
}
/* production helper */
unsafe fn check(config: Config, wait: win32k_glue::ServiceWaitYield) -> bool {
    *core::ptr::addr_of_mut!(CONFIG) = config;
    selected_inline_source_wait(wait)
}
#[test]
fn selected_resuming_ps_frame_owns_exact_physical_source() {
    assert!(unsafe { check(Config::exact(), WAIT) });
}
#[test]
fn different_route_cannot_claim_even_when_work_matches_requested_identity() {
    let mut config = Config::exact();
    let mut wait = WAIT;
    wait.route = Route(43);
    config.work = wait;
    assert!(!unsafe { check(config, wait) });
}
#[test]
fn different_reply_or_token_cannot_claim_even_when_work_matches() {
    let mut config = Config::exact();
    let mut wait = WAIT;
    wait.reply += 1;
    config.work = wait;
    assert!(!unsafe { check(config, wait) });
    let mut wait = WAIT;
    wait.token += 1;
    config.work = wait;
    assert!(!unsafe { check(config, wait) });
}
#[test]
fn waiting_frame_and_unselected_job_cannot_claim() {
    let mut config = Config::exact();
    config.resuming_frame = false;
    assert!(!unsafe { check(config, WAIT) });
    config = Config::exact();
    config.selected = false;
    assert!(!unsafe { check(config, WAIT) });
}
#[test]
fn failed_authentication_or_channel_match_cannot_claim() {
    let mut config = Config::exact();
    config.authenticated = false;
    assert!(!unsafe { check(config, WAIT) });
    config = Config::exact();
    config.shape_matches = false;
    assert!(!unsafe { check(config, WAIT) });
}
#[test]
fn duplicate_or_owned_work_cannot_claim() {
    let mut config = Config::exact();
    config.work_count = 2;
    assert!(!unsafe { check(config, WAIT) });
    config = Config::exact();
    config.work_owned = true;
    assert!(!unsafe { check(config, WAIT) });
}
"#;

const WORK_HARNESS: &str = r#"
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Route(u64);
mod nt_component_suspension { pub type LaneDispatchIdentity = u64; }
#[derive(Clone, Copy)]
struct Work {
    route: Route, dispatch: u64, reply: u64, token: u64,
    entered: bool, pending: bool, discarding: bool, indeterminate: bool,
    reply_entered: bool, terminal_acknowledged: bool,
    kernel_job_owner: Option<u64>, terminal: Option<(u32, u64)>,
}
impl Work {
/* production candidate */
}
static mut WORK: Vec<Option<Work>> = Vec::new();
static mut EXECUTING: Vec<usize> = Vec::new();
/* production lookup */
const ROUTE: Route = Route(42);
const DISPATCH: u64 = 0x25a84;
const REPLY: u64 = 82243;
const TOKEN: u64 = 1058;
fn source() -> Work {
    Work {
        route: ROUTE, dispatch: DISPATCH, reply: REPLY, token: TOKEN,
        entered: false, pending: false, discarding: false,
        indeterminate: false, reply_entered: false,
        terminal_acknowledged: false, kernel_job_owner: None, terminal: None,
    }
}
unsafe fn check(work: Work, duplicate: bool, executing: bool) -> bool {
    let rows = &mut *core::ptr::addr_of_mut!(WORK);
    rows.clear();
    rows.push(Some(work));
    if duplicate { rows.push(Some(work)); }
    let executing_rows = &mut *core::ptr::addr_of_mut!(EXECUTING);
    executing_rows.clear();
    if executing { executing_rows.push(0); }
    unowned_inline_source_work(ROUTE, DISPATCH, REPLY, TOKEN)
}
#[test]
fn exact_unentered_and_entered_unacknowledged_terminal_are_candidates() {
    assert!(unsafe { check(source(), false, false) });
    let mut work = source();
    work.entered = true;
    work.terminal = Some((0, 0));
    assert!(unsafe { check(work, false, false) });
}
#[test]
fn entered_without_terminal_and_pending_are_refused() {
    let mut work = source();
    work.entered = true;
    assert!(!unsafe { check(work, false, false) });
    work.terminal = Some((0, 0));
    work.pending = true;
    assert!(!unsafe { check(work, false, false) });
}
#[test]
fn owned_entered_reply_and_indeterminate_are_refused() {
    let mut work = source();
    work.kernel_job_owner = Some(9);
    assert!(!unsafe { check(work, false, false) });
    work = source();
    work.reply_entered = true;
    assert!(!unsafe { check(work, false, false) });
    work = source();
    work.indeterminate = true;
    assert!(!unsafe { check(work, false, false) });
}
#[test]
fn duplicate_row_or_executing_work_is_refused() {
    assert!(!unsafe { check(source(), true, false) });
    assert!(!unsafe { check(source(), false, true) });
}
"#;
