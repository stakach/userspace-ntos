//! KVM 49053540890: a Ps exit job resumed from a captured ProviderWait reached
//! an inline source terminal, but no selected-frame owner carried its old wait
//! through the terminal. The initial kernel-job page is no longer live here.

use std::process::Command;

const SOURCE: &str =
    include_str!("../../../components/ntos-executive/src/kernel_provider_source_work.rs");
const WAIT_RESUME: &str =
    include_str!("../../../components/ntos-executive/src/kernel_provider_resume.rs");

fn section<'a>(source: &'a str, start: &str, end: &str, include_end: bool) -> &'a str {
    let start_at = source.find(start).expect(start);
    let rest = &source[start_at..];
    let end_at = rest.find(end).expect(end);
    &rest[..end_at + if include_end { end.len() } else { 0 }]
}

fn run_fixture(name: &str, fixture: String) {
    let directory = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&input, fixture).unwrap();
    let compile = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings", "--test"])
        .arg(&input)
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

#[test]
fn resumed_ps_exit_source_terminal_is_selected_by_its_old_wait() {
    let fixture = SELECT_HARNESS.replace(
        "/* select */",
        section(
            SOURCE,
            "pub(crate) unsafe fn source_work_yield(",
            "/// Before a direct source step",
            false,
        ),
    );
    run_fixture("nt-resumed-ps-select", fixture);
}

#[test]
fn selected_source_stop_retains_the_original_wait_completion_frame() {
    let fixture = WAIT_HARNESS.replace(
        "/* finish */",
        section(
            WAIT_RESUME,
            "pub(super) unsafe fn finish_stopped_wait(",
            "\n}",
            true,
        ),
    );
    run_fixture("nt-resumed-ps-wait", fixture);
}

#[test]
fn resumed_owner_waits_for_terminal_reply_and_next_call() {
    let fixture = READY_HARNESS
        .replace(
            "/* terminal */",
            section(SOURCE, "    unsafe fn terminal(self)", "\n}", false),
        )
        .replace(
            "/* readiness */",
            section(
                SOURCE,
                "unsafe fn exact_source_terminal(",
                "impl ParkedSourceWork {",
                false,
            ),
        );
    run_fixture("nt-resumed-ps-ready", fixture);
}

const SELECT_HARNESS: &str = r#"
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Route(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Dispatch(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct KernelProviderCaller { dispatch: Dispatch }
impl KernelProviderCaller { fn dispatch(self) -> Dispatch { self.dispatch } }
const CALLER: KernelProviderCaller = KernelProviderCaller { dispatch: Dispatch(143207) };
const WAIT: win32k_glue::ServiceWaitYield = win32k_glue::ServiceWaitYield {
    route: Route(49), dispatch: Dispatch(143207), reply: 82237, token: 1045,
};
mod win32k_glue {
    use super::*;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct ServiceWaitYield {
        pub route: Route, pub dispatch: Dispatch, pub reply: u64, pub token: u64,
    }
}
mod nt_user_host { pub mod provider_kernel_pump {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum KernelSourceTerminal { Unacknowledged, Acknowledged, Indeterminate }
} }
mod spawn_hosts {
    use super::*;
    #[derive(Clone, Copy)]
    pub struct PumpChannel {
        pub kernel_caller: Option<KernelProviderCaller>,
        pub route: Route, pub dispatch: Dispatch, pub generation: u64,
    }
}
mod driver_launch {
    use super::*;
    pub fn win32k_source_ioctl_inline_terminal(
        route: Route, dispatch: Dispatch, reply: u64, token: u64,
    ) -> Option<nt_user_host::provider_kernel_pump::KernelSourceTerminal> {
        ((route, dispatch, reply, token) == (WAIT.route, WAIT.dispatch, WAIT.reply, WAIT.token))
            .then_some(nt_user_host::provider_kernel_pump::KernelSourceTerminal::Unacknowledged)
    }
}
pub mod ingress {
    use super::*;
    pub fn channel_route(channel: &spawn_hosts::PumpChannel) -> Result<Option<Route>, u32> {
        Ok(Some(channel.route))
    }
    pub fn dispatch(route: Route) -> Result<Dispatch, u32> {
        (route == WAIT.route).then_some(WAIT.dispatch).ok_or(1)
    }
    pub fn parked_service_wait_identity(
        route: Route, dispatch: Dispatch,
    ) -> Result<Option<(u64, u64)>, u32> {
        Ok(((route, dispatch) == (WAIT.route, WAIT.dispatch)).then_some((WAIT.reply, WAIT.token)))
    }
}
mod spawn_hosts_shared_ingress { pub mod owner { pub use crate::ingress as runtime; } }
#[derive(Clone, Copy)] struct Recipient {
    ps: bool, resumed: bool, channel: spawn_hosts::PumpChannel,
}
impl Recipient {
    fn ps_retirement(&self) -> Option<(u32, u32)> { self.ps.then_some((14, 280)) }
    fn resumed_from_wait(&self) -> bool { self.resumed }
    fn matches(&self, channel: &spawn_hosts::PumpChannel) -> bool {
        self.channel.dispatch == channel.dispatch && self.channel.generation == channel.generation
    }
    fn execution_channel(&self, caller: KernelProviderCaller) -> Result<spawn_hosts::PumpChannel, u32> {
        (caller == CALLER).then_some(self.channel).ok_or(1)
    }
}
struct Activations { recipient: Recipient }
impl Activations {
    fn recipient(&self, caller: KernelProviderCaller) -> Result<&Recipient, u32> {
        (caller == CALLER).then_some(&self.recipient).ok_or(1)
    }
}
static mut ACTIVATIONS: Activations = Activations { recipient: Recipient {
    ps: true, resumed: true,
    channel: spawn_hosts::PumpChannel { kernel_caller: Some(CALLER),
        route: WAIT.route, dispatch: WAIT.dispatch, generation: 3 },
} };
fn authenticated_channel_caller(channel: &spawn_hosts::PumpChannel) -> Result<KernelProviderCaller, u32> {
    channel.kernel_caller.ok_or(1)
}
mod source_work {
    use super::*;
    use nt_user_host::provider_kernel_pump::KernelSourceTerminal;
    use spawn_hosts_shared_ingress::owner::runtime as ingress;
    /* select */
}
#[test]
fn selected_resumed_wait_owns_the_exact_inline_terminal_without_a_page_lease() {
    let channel = unsafe { (*core::ptr::addr_of!(ACTIVATIONS)).recipient.channel };
    let selected = unsafe { source_work::source_work_yield(&channel) }
        .expect("RED: resumed Ps exit source terminal has no selected wait owner");
    assert_eq!(selected, WAIT);
}
#[test]
fn a_replaced_dispatch_cannot_claim_the_old_source_terminal() {
    let mut channel = unsafe { (*core::ptr::addr_of!(ACTIVATIONS)).recipient.channel };
    channel.dispatch = Dispatch(143208);
    assert!(unsafe { source_work::source_work_yield(&channel) }.is_none());
}
"#;

const WAIT_HARNESS: &str = r#"
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct KernelProviderCaller(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct KernelProviderWaitCapture(u64);
impl KernelProviderWaitCapture { fn key(self) -> u64 { self.0 } }
mod spawn_hosts { #[derive(Debug)] pub struct PumpResult(pub u64); }
mod nt_user_host { pub mod provider_kernel_wait {
    use crate::KernelProviderWaitCapture;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum KernelProviderStoppedOutcome {
        WaitCaptured(KernelProviderWaitCapture), Returned(u32), Walled,
        CallbackSuspended, LpcWaitSuspended, SourceWorkYielded,
    }
} }
use nt_user_host::provider_kernel_wait::KernelProviderStoppedOutcome as Stop;
#[derive(Debug)]
enum DriverEntryWaitOutcome {
    WaitCaptured(KernelProviderWaitCapture), Returned(u64),
    Stopped(spawn_hosts::PumpResult),
    SourceWorkYielded(KernelProviderWaitCapture, spawn_hosts::PumpResult),
}
mod component_terminal {
    use crate::KernelProviderCaller;
    pub struct NativeTerminal;
    impl NativeTerminal {
        pub fn kernel_return(_: KernelProviderCaller, status: u32) -> u32 { status }
    }
}
struct Recipient;
impl Recipient {
    fn stopped_outcome(&self) -> Result<Stop, u32> {
        Ok(unsafe { *core::ptr::addr_of!(CURRENT_STOP) })
    }
}
struct Activations;
impl Activations {
    fn recipient(&self, caller: KernelProviderCaller) -> Result<Recipient, u32> {
        (caller == KernelProviderCaller(9)).then_some(Recipient).ok_or(1)
    }
    fn retain_terminal_completion(&mut self, _: KernelProviderCaller, _: &mut (), _: &(), _: &mut (),
        previous_key: u64, terminal: u32, status: u32,
    ) -> Result<u64, (u32, ())> {
        let record = unsafe { &mut *core::ptr::addr_of_mut!(RECORD) };
        record.previous_key = previous_key;
        record.status = status;
        record.retained += 1;
        assert_eq!(terminal, status);
        Ok(101)
    }
}
static mut ACTIVATIONS: Activations = Activations;
static mut CURRENT_STOP: Stop = Stop::SourceWorkYielded;
static PROVIDER_WAIT_DOMAINS: () = ();
static mut COMPONENT_SUSPENSIONS: () = ();
#[derive(Default)] struct Record { previous_key: u64, status: u32, retained: u64 }
static mut RECORD: Record = Record { previous_key: 0, status: 0, retained: 0 };
fn with_provider_process_manager<R>(f: impl FnOnce(&mut ()) -> R) -> R { f(&mut ()) }
mod wait_resume {
    use super::*;
    /* finish */
}
#[test]
fn source_stop_carries_the_original_selected_wait_frame() {
    unsafe {
        *core::ptr::addr_of_mut!(RECORD) = Record::default();
        *core::ptr::addr_of_mut!(CURRENT_STOP) = Stop::SourceWorkYielded;
    }
    let result = unsafe { wait_resume::finish_stopped_wait(
        KernelProviderCaller(9), KernelProviderWaitCapture(77),
        spawn_hosts::PumpResult(1045),
    ) }.unwrap();
    assert!(matches!(result,
        DriverEntryWaitOutcome::SourceWorkYielded(KernelProviderWaitCapture(77),
            spawn_hosts::PumpResult(1045))),
        "RED: a resumed Ps source terminal was classified as an unowned Stopped result");
    assert_eq!(unsafe { (*core::ptr::addr_of!(RECORD)).retained }, 0,
        "the source stop must not consume the prior wait terminal");
}
#[test]
fn eventual_return_settles_through_that_same_wait_frame() {
    unsafe {
        *core::ptr::addr_of_mut!(RECORD) = Record::default();
        *core::ptr::addr_of_mut!(CURRENT_STOP) = Stop::Returned(0);
    }
    let outcome = unsafe { wait_resume::finish_stopped_wait(
        KernelProviderCaller(9), KernelProviderWaitCapture(77),
        spawn_hosts::PumpResult(1045),
    ) }.unwrap();
    assert!(matches!(outcome, DriverEntryWaitOutcome::Returned(101)));
    let record = unsafe { &*core::ptr::addr_of!(RECORD) };
    assert_eq!((record.previous_key, record.status, record.retained), (77, 0, 1));
}
"#;

const READY_HARNESS: &str = r#"
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Route(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Dispatch(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct KernelProviderCaller(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct KernelProviderWaitCapture(u64);
mod nt_user_host { pub mod provider_kernel_pump {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum KernelSourceTerminal { Unacknowledged, Acknowledged, Indeterminate }
} }
use nt_user_host::provider_kernel_pump::KernelSourceTerminal;
mod win32k_glue {
    use super::*;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct ServiceWaitYield {
        pub route: Route, pub dispatch: Dispatch, pub reply: u64, pub token: u64,
    }
}
const WAIT: win32k_glue::ServiceWaitYield = win32k_glue::ServiceWaitYield {
    route: Route(49), dispatch: Dispatch(143207), reply: 82237, token: 1045,
};
mod driver_launch {
    use super::*;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)] pub struct NestedIoctlKey(pub u64);
    pub mod hosted_kernel_win32k_source_ioctl {
        use super::*;
        pub fn kernel_job_source_work_page_ready(
            source: NestedIoctlKey, caller: KernelProviderCaller,
        ) -> KernelSourceTerminal {
            let probe = unsafe { &*core::ptr::addr_of!(PROBE) };
            if source != NestedIoctlKey(1045) || caller != KernelProviderCaller(9) {
                return KernelSourceTerminal::Indeterminate;
            }
            if probe.terminal_ack && probe.reply_ack && probe.resources_committed {
                KernelSourceTerminal::Acknowledged
            } else { KernelSourceTerminal::Unacknowledged }
        }
    }
}
mod ingress {
    use super::*;
    pub fn service_wait_resume_ready_exact(
        route: Route, dispatch: Dispatch, reply: u64, token: u64,
    ) -> Result<bool, u32> {
        let probe = unsafe { &mut *core::ptr::addr_of_mut!(PROBE) };
        probe.next_call_checks += 1;
        if (route, dispatch, reply, token) !=
            (WAIT.route, WAIT.dispatch, WAIT.reply, WAIT.token)
        { return Err(1); }
        Ok(probe.next_call)
    }
}
#[derive(Default)]
struct Probe { terminal_ack: bool, reply_ack: bool, resources_committed: bool,
    next_call: bool, next_call_checks: u64 }
static mut PROBE: Probe = Probe { terminal_ack: false, reply_ack: false,
    resources_committed: false, next_call: false, next_call_checks: 0 };
mod source_work {
    use super::*;
    #[derive(Clone, Copy)]
    pub struct ResumedSourceWork {
        caller: KernelProviderCaller, capture: KernelProviderWaitCapture,
        wait: win32k_glue::ServiceWaitYield, source: driver_launch::NestedIoctlKey,
    }
    impl ResumedSourceWork {
        /* terminal */
    }
    /* readiness */
    pub fn owner(wait: win32k_glue::ServiceWaitYield) -> ResumedSourceWork {
        ResumedSourceWork { caller: KernelProviderCaller(9),
            capture: KernelProviderWaitCapture(77), wait,
            source: driver_launch::NestedIoctlKey(1045) }
    }
    pub fn observed_terminal(owner: ResumedSourceWork) -> KernelSourceTerminal {
        unsafe { owner.terminal() }
    }
}
#[test]
fn terminal_requires_acknowledged_packet_physical_reply_and_committed_resources() {
    let owner = source_work::owner(WAIT);
    for (terminal_ack, reply_ack, resources_committed) in
        [(false, true, true), (true, false, true), (true, true, false)]
    {
        unsafe {
            *core::ptr::addr_of_mut!(PROBE) = Probe {
                terminal_ack, reply_ack, resources_committed,
                next_call: true, next_call_checks: 0,
            };
            assert_eq!(source_work::observed_terminal(owner), KernelSourceTerminal::Unacknowledged);
            assert_eq!((*core::ptr::addr_of!(PROBE)).next_call_checks, 0,
                "a missing physical terminal or Reply cannot inspect the next Call");
        }
    }
}
#[test]
fn exact_next_call_is_required_before_original_receive_continues() {
    let owner = source_work::owner(WAIT);
    unsafe {
        *core::ptr::addr_of_mut!(PROBE) = Probe {
            terminal_ack: true, reply_ack: true, resources_committed: true,
            next_call: false, next_call_checks: 0,
        };
        assert_eq!(source_work::observed_terminal(owner), KernelSourceTerminal::Unacknowledged);
        (*core::ptr::addr_of_mut!(PROBE)).next_call = true;
        assert_eq!(source_work::observed_terminal(owner), KernelSourceTerminal::Acknowledged);
        assert_eq!((*core::ptr::addr_of!(PROBE)).next_call_checks, 2);
    }
    let changed = win32k_glue::ServiceWaitYield { token: 1046, ..WAIT };
    assert_eq!(source_work::observed_terminal(source_work::owner(changed)),
        KernelSourceTerminal::Indeterminate);
}
"#;
