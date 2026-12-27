//! #583: the File-delivery ACK is a second physical Call. A pool-lock refusal must retain
//! that Call and its Reply, then redrive it without asking the component to send it again.
//! The first-turn test lives in `native_win32k_file_delivery_ack_busy.rs`; this fixture
//! extends its native-source pump seam through the one-use completion and refusal cases.
//!
//! The executive's native retained service continuation is compiled into this fixture;
//! each executable mode starts with a fresh physical ACK owner.

use std::{process::{Command, Stdio}, time::{Duration, Instant}};

const ROOT: &str = include_str!("../../../components/ntos-executive/src/hosted_kernel_file_read_query.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const FIRST_TURN: &str = include_str!("native_win32k_file_delivery_ack_busy.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let first = source.find(start).expect("native ACK boundary");
    let last = source[first..].find(end).expect("native ACK boundary end") + first;
    &source[first..last]
}

fn native_function(source: &str, start: &str) -> String {
    let rest = &source[source.find(start).expect("native retained ACK function")..];
    rest[..rest.find("\n}\n").expect("native retained ACK function end") + 3].to_owned()
}

fn fixture_source() -> String {
    let ack = &ROOT[ROOT.find("pub(crate) enum FileDeliveryAck {").expect("native ACK boundary")..];
    let arm = between(PUMP,
        "} else if label == crate::win32k_subsystem::W32_FILE_QUERY_DELIVERED_LABEL",
        "} else if label == crate::win32k_subsystem::W32_FILE_CANCEL_LABEL");
    let body = arm.split_once("        {\n").expect("File-delivery pump arm").1;
    let raw_mocks = between(FIRST_TURN, "const MOCKS: &str = r#\"", "\"#;\n\nconst CASE:");
    let mocks = raw_mocks
        .strip_prefix("const MOCKS: &str = r#\"")
        .unwrap_or(raw_mocks)
        .split("macro_rules! pump_reply_recv_into!")
        .next().expect("first-turn native fixture mocks")
        .replace(
            "if lease.0 != 0x71 { return Ok(false); }",
            "LEASE_CHECKS.fetch_add(1, Ordering::Relaxed);\n\
             if UNCERTAIN.load(Ordering::Acquire) { return Err(RootPoolError::Indeterminate); }\n\
             if lease.0 != 0x71 { return Ok(false); }",
        );
    let holder = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_pool_lock.rs");
    let resume = native_function(PUMP, "pub(crate) unsafe fn resume_gui_copyout_capture(");
    format!(
        "#[path = {:?}] mod hosted_pool_lock;\n{mocks}\n{HARNESS}\n{ack}\n{resume}\n\
         unsafe fn pump_once(ch: &spawn_hosts::PumpChannel, mut msg: PumpMessage,\n\
         reply_cap: &mut u64) -> PumpLoopOutcome {{\n\
         let mut outcome = PumpLoopOutcome::default();\n\
         let retain_gui_copyout_for_nested_parent = false;\n\
         let label = msg.label();\nloop {{\n\
         if label == win32k_subsystem::W32_FILE_QUERY_DELIVERED_LABEL\n\
         && ch.caps.kind == ReqKind::Syscall {{\n{body}\n\
         }} else {{ break; }}\n}}\noutcome\n}}\n{CASE}",
        holder,
    )
}

#[test]
fn busy_ack_retains_exact_second_reply_and_redrives_once() {
    let directory = std::env::temp_dir().join(format!(
        "nt-win32k-file-ack-retention-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-test");
    std::fs::write(&input, fixture_source()).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native File ACK retention fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    for mode in ["release", "stale", "reused", "uncertain", "signal_fail"] {
        let mut child = Command::new(&binary).arg(mode)
            .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if child.try_wait().unwrap().is_some() { break; }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                let _ = child.wait();
                panic!("File ACK {mode} spun root or lost its retained Reply");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "second ACK Reply {mode} contract:\n{}{}",
            String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    }
    let _ = std::fs::remove_dir_all(&directory);
}

const HARNESS: &str = r#"
use std::sync::atomic::AtomicBool;
use spawn_hosts::PumpChannel;
static UNCERTAIN: AtomicBool = AtomicBool::new(false);
static LEASE_CHECKS: AtomicU64 = AtomicU64::new(0);
mod provider_service_ingress {
    use super::*;
    pub fn physical_win32k_provider(
        ch: &spawn_hosts::PumpChannel, route: u64, dispatch: u64,
    ) -> Result<u64, ()> {
        if ch.route == route && ch.dispatch == dispatch && ch.generation == 8
            && ch.reply_cap == 0x900 { Ok(0x81) } else { Err(()) }
    }
}

#[derive(Clone, Copy)]
struct GuiCopyoutReply {
    route: Option<u64>, tcb: u64, client_pi: u64,
    client_generation: u64, reply_cap: u64, status: i32,
}
struct PumpResult {
    reply_cap: u64,
    gui_copyout_pending: Option<GuiCopyoutPending>,
    gui_copyout_reply: Option<GuiCopyoutReply>,
}

"#;

const CASE: &str = r#"
fn main() {
    let mode = std::env::args().nth(1).expect("ACK contract mode");
    let component = hosted_pool_lock::HostedPoolLockHolder::Component {
        stack_pointer: 0x53a0_1000,
    };
    hosted_pool_lock::try_acquire_hosted_pool_lock(&GATE, component).unwrap();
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
        let channel = spawn_hosts::PumpChannel {
            route: 7, dispatch: 0x12, generation: 8, reply_cap: 0x900,
            tcb: 0x31, pml4: 0x41, client_pi: 2,
            caps: Caps { kind: ReqKind::Syscall },
        };
        let mut reply = channel.reply_cap;
        let message = PumpMessage {
            badge: 0x44,
            mi: (win32k_subsystem::W32_FILE_QUERY_DELIVERED_LABEL << 12) | 4,
            m0: 0x66, m1: 0x55, m2: 0, m3: 0,
        };
        let expected_mi = message.mi;
        let mut turn = pump_once(&channel, message, &mut reply);
        assert_eq!(REPLIES.load(Ordering::Acquire), 0,
            "Busy must retain the second physical ACK Reply, not answer invalid parameter");
        assert_eq!(SIGNALS.load(Ordering::Acquire), 0,
            "Busy must leave the File event unchanged");
        let pending = turn.gui_copyout_pending.take()
            .expect("Busy must publish a retained ACK owner");
        assert!(pending.capture_state == GuiCopyoutCaptureState::BusyNoEffect);
        assert!(matches!(pending.kind,
            GuiCopyoutPendingKind::FileDeliveryAck { handle: 0x55 }));
        assert_eq!(LEASE_CHECKS.load(Ordering::Acquire), 1,
            "the first ACK turn must encounter the held physical pool gate");
        assert_eq!((pending.route, pending.dispatch, pending.generation, pending.reply_cap,
                    pending.packet, pending.bytes, pending.badge, pending.mi),
            (7, 0x12, 8, 0x900, 0x66, 0, 0x44, expected_mi));
        let mut pump = PumpResult {
            reply_cap: reply, gui_copyout_pending: Some(pending), gui_copyout_reply: None,
        };

        // The same original Call is redriven after the component releases the lock.
        // There is deliberately no second pump_once or fabricated incoming ACK message.
        hosted_pool_lock::release_hosted_pool_lock(&GATE, component).unwrap();
        let mut effect_entered = false;
        match mode.as_str() {
            "release" => {
                assert!(matches!(resume_gui_copyout_capture(
                    &channel, &mut pump, &mut effect_entered), Ok(true)),
                    "the retained physical ACK must complete once after the gate opens");
                assert!(effect_entered);
                assert!(pump.gui_copyout_pending.is_none());
                let ready = pump.gui_copyout_reply.take().expect("exact ACK success Reply");
                assert_eq!((ready.route, ready.tcb, ready.client_pi,
                    ready.client_generation, ready.reply_cap, ready.status),
                    (Some(7), 0x31, 2, 8, 0x900, STATUS_SUCCESS));
                assert_eq!(SIGNALS.load(Ordering::Acquire), 1);
                assert_eq!(LEASE_CHECKS.load(Ordering::Acquire), 2,
                    "the retained ACK must revalidate its lease after the gate opens");
                assert!(WORK[0].as_ref().unwrap().delivery_acked);
                // The outer owner consumes this one ready Reply; no new component Call occurs.
                let _ = reply_to_provider_service(
                    &channel, &message, ready.reply_cap, ready.status, false, false);
                assert_eq!(REPLIES.load(Ordering::Acquire), 1);
                assert_eq!(LAST_REPLY.load(Ordering::Acquire), 0x900);
                assert_eq!(LAST_STATUS.load(Ordering::Acquire) as u32, STATUS_SUCCESS as u32);
                assert!(pump.gui_copyout_reply.is_none());
                assert!(resume_gui_copyout_capture(
                    &channel, &mut pump, &mut effect_entered).is_err());
                assert_eq!(REPLIES.load(Ordering::Acquire), 1, "ACK Reply is one-use");
                assert_eq!(SIGNALS.load(Ordering::Acquire), 1, "File event signals once");
                assert_eq!(LEASE_CHECKS.load(Ordering::Acquire), 2,
                    "a completed ACK cannot revisit the pool lease");
            }
            "stale" => {
                // A stale generation is not authority to send this Reply or signal.
                let stale = spawn_hosts::PumpChannel {
                    route: 7, dispatch: 0x12, generation: 9, reply_cap: 0x900,
                    tcb: 0x31, pml4: 0x41, client_pi: 2,
                    caps: Caps { kind: ReqKind::Syscall },
                };
                assert!(resume_gui_copyout_capture(
                    &stale, &mut pump, &mut effect_entered).is_err());
                assert_eq!(LEASE_CHECKS.load(Ordering::Acquire), 1,
                    "stale physical generation must be refused before pool access");
                assert_eq!(REPLIES.load(Ordering::Acquire), 0);
                assert_eq!(SIGNALS.load(Ordering::Acquire), 0);
                assert!(!WORK[0].as_ref().unwrap().delivery_acked);
            }
            "reused" => {
                // The physical route and Reply still match, but the File Work at this
                // packet address belongs to another generation. It must never be signaled.
                WORK[0].as_mut().unwrap().generation = 9;
                assert!(resume_gui_copyout_capture(
                    &channel, &mut pump, &mut effect_entered).is_err());
                assert!(effect_entered);
                assert_eq!(LEASE_CHECKS.load(Ordering::Acquire), 1,
                    "a reused Work generation is stale before lease validation");
                assert_eq!(REPLIES.load(Ordering::Acquire), 0);
                assert_eq!(SIGNALS.load(Ordering::Acquire), 0);
                assert!(!WORK[0].as_ref().unwrap().delivery_acked);
            }
            "uncertain" => {
                // Once the pool identity is unreadable, later access cannot replay the ACK.
                UNCERTAIN.store(true, Ordering::Release);
                assert!(resume_gui_copyout_capture(
                    &channel, &mut pump, &mut effect_entered).is_err());
                assert_eq!(LEASE_CHECKS.load(Ordering::Acquire), 2,
                    "current ACK owner must reach the unreadable lease identity");
                assert!(effect_entered && WORK[0].as_ref().unwrap().uncertain,
                    "unreadable lease identity must fence the ACK owner");
                UNCERTAIN.store(false, Ordering::Release);
                assert!(resume_gui_copyout_capture(
                    &channel, &mut pump, &mut effect_entered).is_err());
                assert_eq!(LEASE_CHECKS.load(Ordering::Acquire), 2,
                    "an uncertain ACK cannot replay lease validation");
                assert_eq!(REPLIES.load(Ordering::Acquire), 0);
                assert_eq!(SIGNALS.load(Ordering::Acquire), 0);
                assert!(!WORK[0].as_ref().unwrap().delivery_acked);
            }
            "signal_fail" => {
                // Set may have changed the event before returning an error. The exact
                // physical ACK stays fenced; a later turn cannot signal or Reply again.
                SIGNAL_FAIL.store(1, Ordering::Release);
                assert!(resume_gui_copyout_capture(
                    &channel, &mut pump, &mut effect_entered).is_err());
                assert!(effect_entered && WORK[0].as_ref().unwrap().uncertain);
                assert_eq!(SIGNALS.load(Ordering::Acquire), 1);
                assert_eq!(REPLIES.load(Ordering::Acquire), 0);
                SIGNAL_FAIL.store(0, Ordering::Release);
                assert!(resume_gui_copyout_capture(
                    &channel, &mut pump, &mut effect_entered).is_err());
                assert_eq!(SIGNALS.load(Ordering::Acquire), 1,
                    "an uncertain File signal cannot be replayed");
                assert_eq!(REPLIES.load(Ordering::Acquire), 0);
            }
            _ => panic!("unknown ACK contract mode"),
        }
    }
}
"#;
