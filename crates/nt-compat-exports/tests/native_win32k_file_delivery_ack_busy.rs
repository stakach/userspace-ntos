//! A held win32k provider-pool gate cannot turn a File delivery ACK into an
//! invalid-parameter Reply. The component treats any failed ACK as a bugcheck.
//! Execute the native root ACK and its pump arm with the physical holder-tagged lock.
//! A later redrive test must prove exact route/dispatch/Reply ownership and one-use
//! completion after the gate releases; this fixture covers the first Busy turn only.

use std::{process::{Command, Stdio}, sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant}};
use nt_hosted_runtime::{try_acquire_hosted_pool_lock, HostedPoolLockHolder};

const ROOT: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_file_read_query.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const COMPONENT: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_subsystem/file_query.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let first = source.find(start).expect("native ACK boundary");
    let last = source[first..].find(end).expect("native ACK boundary end") + first;
    &source[first..last]
}

fn fixture_source() -> String {
    let ack = &ROOT[ROOT.find("pub(crate) enum FileDeliveryAck {").expect("native ACK boundary")..];
    let arm = between(PUMP,
        "} else if label == crate::win32k_subsystem::W32_FILE_QUERY_DELIVERED_LABEL",
        "} else if label == crate::win32k_subsystem::W32_FILE_CANCEL_LABEL");
    let body = arm.split_once("        {\n").expect("File delivery pump arm").1;
    let holder = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_pool_lock.rs");
    format!(
        "#[path = {:?}] mod hosted_pool_lock;\n{MOCKS}\n{ack}\n\
         unsafe fn pump_once(ch: &spawn_hosts::PumpChannel, mut msg: PumpMessage, \
         reply_cap: &mut u64) -> bool {{\n\
         let mut outcome = PumpLoopOutcome::default();\n\
         let retain_gui_copyout_for_nested_parent = false;\n\
         let label = msg.label();\nloop {{\n\
         if label == win32k_subsystem::W32_FILE_QUERY_DELIVERED_LABEL \
         && ch.caps.kind == ReqKind::Syscall {{\n{body}\n\
         }} else {{ break; }}\n}}\nfalse\n}}\n{CASE}",
        holder,
    )
}

#[test]
fn pool_busy_does_not_reply_with_failure_or_signal_the_file_event() {
    assert!(COMPONENT.contains("if words != 1 || raw as u32 != nt_process::STATUS_SUCCESS"),
        "the real component bugchecks if root replies with an error to this ACK");
    let held = AtomicU64::new(0);
    let component = HostedPoolLockHolder::Component { stack_pointer: 0x53a0_1000 };
    try_acquire_hosted_pool_lock(&held, component).expect("component holds the physical gate");

    let directory = std::env::temp_dir().join(format!(
        "nt-win32k-file-delivery-ack-busy-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-test");
    std::fs::write(&input, fixture_source()).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native File ACK fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let mut child = Command::new(&binary).arg(held.load(Ordering::Acquire).to_string())
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if child.try_wait().unwrap().is_some() { break; }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&directory);
            panic!("File delivery ACK spun root while a component held the pool gate");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(output.status.success(), "Busy ACK sent a failure Reply or signaled early:\n{}{}",
        String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
}

const MOCKS: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};

const STATUS_INVALID_HANDLE: i32 = 0xc000_0008u32 as i32;
const STATUS_INVALID_PARAMETER: i32 = 0xc000_000du32 as i32;
const STATUS_SUCCESS: i32 = 0;
mod nt_process { pub const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d; }
static GATE: AtomicU64 = AtomicU64::new(0);
static REPLIES: AtomicU64 = AtomicU64::new(0);
static SIGNALS: AtomicU64 = AtomicU64::new(0);
static SIGNAL_FAIL: AtomicU64 = AtomicU64::new(0);
static LAST_REPLY: AtomicU64 = AtomicU64::new(0);
static LAST_STATUS: AtomicU64 = AtomicU64::new(u64::MAX);

mod allocator { pub fn enter_durable() {} }
#[derive(Clone, Copy, PartialEq, Eq)] enum ReqKind { Syscall }
struct Caps { kind: ReqKind }
mod spawn_hosts {
    use super::*;
    pub struct PumpChannel {
        pub route: u64, pub caps: Caps, pub dispatch: u64,
        pub generation: u64, pub reply_cap: u64,
        pub tcb: u64, pub pml4: u64, pub client_pi: u64,
    }
}
#[derive(Clone, Copy)]
struct PumpMessage { badge: u64, mi: u64, m0: u64, m1: u64, m2: u64, m3: u64 }
impl PumpMessage { fn label(&self) -> u64 { self.mi >> 12 } }
mod win32k_subsystem {
    use super::*;
    pub const W32_FILE_QUERY_DELIVERED_LABEL: u64 = 0x795;
    #[derive(Clone, Copy)] pub struct ProviderPoolPacketLease(pub u64);
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum RootPoolError {
        BusyNoEffect, InvalidIdentity, Indeterminate,
    }
    pub fn provider_pool_packet_lease_live(lease: ProviderPoolPacketLease) -> bool {
        try_provider_pool_packet_lease_live(lease).unwrap_or(false)
    }
    pub fn try_provider_pool_packet_lease_live(
        lease: ProviderPoolPacketLease,
    ) -> Result<bool, RootPoolError> {
        if lease.0 != 0x71 { return Ok(false); }
        let owner = hosted_pool_lock::HostedPoolLockHolder::Root;
        hosted_pool_lock::try_acquire_hosted_pool_lock(&GATE, owner)
            .map_err(|_| RootPoolError::BusyNoEffect)?;
        hosted_pool_lock::release_hosted_pool_lock(&GATE, owner).unwrap();
        Ok(true)
    }
}
mod runtime {
    use super::*;
    pub fn channel_route(ch: &spawn_hosts::PumpChannel) -> Result<Option<u64>, ()> {
        Ok(Some(ch.route))
    }
    pub fn dispatch(_: u64) -> Result<u64, ()> { Ok(0x12) }
    pub fn physical_source(_: u64) -> Result<u64, ()> { Ok(0x81) }
    pub fn current_reply(_: u64) -> Result<u64, ()> { Ok(0x900) }
}
mod shared_ingress {
    pub mod owner {
        pub mod runtime { pub use crate::runtime::*; }
    }
}
enum PacketSource { Win32k { lease: win32k_subsystem::ProviderPoolPacketLease }, Fsd }
struct File;
impl File { fn file_id(&self) -> u64 { 0x42 } }
struct Work {
    route: u64, dispatch: u64, physical_source: Option<u64>,
    generation: u64, handle: u64, packet: u64, source: PacketSource, file: File,
    reply_entered: bool, delivery_required: bool, delivery_effect_entered: bool,
    delivery_acked: bool, uncertain: bool,
}
impl Work { fn cancelled(&self) -> bool { false } }
static mut WORK: Vec<Option<Work>> = Vec::new();
static mut EXECUTING: Vec<usize> = Vec::new();
struct Completion;
impl Completion {
    fn set_signaled(&mut self, _: u64, _: bool) -> Result<(), ()> {
        SIGNALS.fetch_add(1, Ordering::Relaxed);
        if SIGNAL_FAIL.load(Ordering::Acquire) != 0 { Err(()) } else { Ok(()) }
    }
}
struct ExecNtHandler { file_completion: Completion }
impl ExecNtHandler { fn dispatcher_objects(&mut self, _: Option<()>) -> Vec<()> { Vec::new() } }
mod service_sec_image {
    use super::*;
    pub fn provider_wait_select_ready(_: &mut Vec<()>) {}
    pub unsafe fn service_win32k_file_query_delivered(
        ch: &spawn_hosts::PumpChannel, reply_cap: u64, badge: u64, mi: u64,
        packet: u64, handle: u64, retained: Option<GuiCopyoutPending>,
        _: [u64; 2], effect_entered: &mut bool,
    ) -> Result<i32, GuiCopyoutPending> {
        let mut handler = ExecNtHandler { file_completion: Completion };
        match acknowledge_win32k_delivery(ch, packet, handle,
            retained.map(|owner| owner.generation), &mut handler, effect_entered) {
            FileDeliveryAck::Ready(status) => Ok(status),
            FileDeliveryAck::BusyNoEffect { generation } => Err(GuiCopyoutPending {
                route: ch.route, dispatch: ch.dispatch, reply_cap,
                tcb: ch.tcb, pml4: ch.pml4, client_pi: ch.client_pi,
                client_generation: ch.generation, physical_source: 0x81,
                badge, mi, packet, bytes: 0, generation,
                capture_state: GuiCopyoutCaptureState::BusyNoEffect,
                kind: GuiCopyoutPendingKind::FileDeliveryAck { handle },
            }),
            FileDeliveryAck::Stale { generation } => Err(GuiCopyoutPending {
                route: ch.route, dispatch: ch.dispatch, reply_cap,
                tcb: ch.tcb, pml4: ch.pml4, client_pi: ch.client_pi,
                client_generation: ch.generation, physical_source: 0x81,
                badge, mi, packet, bytes: 0, generation,
                capture_state: GuiCopyoutCaptureState::Stale,
                kind: GuiCopyoutPendingKind::FileDeliveryAck { handle },
            }),
            FileDeliveryAck::Indeterminate { generation } => Err(GuiCopyoutPending {
                route: ch.route, dispatch: ch.dispatch, reply_cap,
                tcb: ch.tcb, pml4: ch.pml4, client_pi: ch.client_pi,
                client_generation: ch.generation, physical_source: 0x81,
                badge, mi, packet, bytes: 0, generation,
                capture_state: GuiCopyoutCaptureState::Indeterminate,
                kind: GuiCopyoutPendingKind::FileDeliveryAck { handle },
            }),
        }
    }
    pub unsafe fn service_win32k_gui_client_info(
        _: &spawn_hosts::PumpChannel, _: u64, _: u64, _: u64,
        _: u64, _: u64, _: u64, _: u64, _: &mut bool,
    ) -> Result<i32, GuiCopyoutPending> { unreachable!() }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum GuiCopyoutCaptureState { BusyNoEffect, Stale, Indeterminate }
#[derive(Clone, Copy, PartialEq, Eq)]
enum GuiCopyoutPendingKind { GuiClientInfo, FileDeliveryAck { handle: u64 } }
#[derive(Clone, Copy)]
struct GuiCopyoutPending {
    route: u64, dispatch: u64, reply_cap: u64,
    tcb: u64, pml4: u64, client_pi: u64, client_generation: u64,
    physical_source: u64, badge: u64, mi: u64,
    packet: u64, bytes: u64, generation: u64,
    capture_state: GuiCopyoutCaptureState, kind: GuiCopyoutPendingKind,
}
impl GuiCopyoutPending {
    fn matches_channel(self, ch: &spawn_hosts::PumpChannel) -> bool {
        self.route == ch.route && self.dispatch == ch.dispatch
            && self.reply_cap == ch.reply_cap && self.client_generation == ch.generation
            && self.tcb == ch.tcb && self.pml4 == ch.pml4
            && self.client_pi == ch.client_pi && self.physical_source == 0x81
            && self.generation != 0
    }
}
#[derive(Default)]
struct PumpLoopOutcome {
    gui_copyout_pending: Option<GuiCopyoutPending>,
    gui_copyout_reply: Option<()>,
}
enum ProviderServiceReply { Replied(PumpMessage), Retained(()) }
fn reply_to_provider_service(
    _: &spawn_hosts::PumpChannel, message: &PumpMessage, reply_cap: u64, status: i32,
    retain: bool, _: bool,
) -> ProviderServiceReply {
    if retain { ProviderServiceReply::Retained(()) }
    else {
        LAST_REPLY.store(reply_cap, Ordering::Release);
        LAST_STATUS.store(status as u32 as u64, Ordering::Release);
        REPLIES.fetch_add(1, Ordering::Relaxed);
        ProviderServiceReply::Replied(*message)
    }
}
mod shared_pump {
    use super::*;
    pub fn authenticated_badge(_: &spawn_hosts::PumpChannel, badge: u64) -> bool {
        badge == 0x44
    }
}
macro_rules! pump_reply_recv_into {
    ($ch:expr, $reply:expr, $msg:ident, $len:expr, $status:expr) => {{
        let _ = ($ch, $reply, &$msg, $len);
        assert_eq!(REPLIES.fetch_add(1, Ordering::Relaxed), 0,
            "the original physical Reply must be sent at most once");
        assert_eq!($status as u32, 0, "a failed ACK would bugcheck the component");
        return true;
    }};
}

"#;

const CASE: &str = r#"
fn main() {
    let word: u64 = std::env::args().nth(1).unwrap().parse().unwrap();
    GATE.store(word, Ordering::Release);
    unsafe {
        WORK.push(Some(Work {
            route: 7, dispatch: 0x12, physical_source: Some(0x81), generation: 8,
            handle: 0x55, packet: 0x66,
            source: PacketSource::Win32k {
                lease: win32k_subsystem::ProviderPoolPacketLease(0x71),
            },
            file: File, reply_entered: true, delivery_required: true,
            delivery_effect_entered: false, delivery_acked: false, uncertain: false,
        }));
        let ch = spawn_hosts::PumpChannel {
            route: 7, caps: Caps { kind: ReqKind::Syscall }, dispatch: 0x12,
            generation: 8, reply_cap: 0x900, tcb: 0x31, pml4: 0x41, client_pi: 2,
        };
        let mut reply = 0x900;
        let msg = PumpMessage {
            badge: 0x44,
            mi: (win32k_subsystem::W32_FILE_QUERY_DELIVERED_LABEL << 12) | 4,
            m0: 0x66, m1: 0x55, m2: 0, m3: 0,
        };
        let _ = pump_once(&ch, msg, &mut reply);
        assert_eq!(REPLIES.load(Ordering::Acquire), 0,
            "Busy must not send a failure Reply to the component");
        assert_eq!(SIGNALS.load(Ordering::Acquire), 0,
            "Busy cannot signal the File event");
        assert!(!WORK[0].as_ref().unwrap().delivery_acked,
            "Busy cannot mark this delivery acknowledged");
        assert!(!WORK[0].as_ref().unwrap().delivery_effect_entered,
            "Busy cannot enter the File signal effect");
    }
}
"#;
