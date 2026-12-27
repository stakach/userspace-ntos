//! A pre-effect process-query pool Busy cannot become a guest error or consume its physical Reply.
//! Execute the native pump arm under a retained-service Busy decision. The component holder is
//! modeled by the tagged lock word; the subprocess bounds an accidental wait or Reply.

use nt_hosted_runtime::{try_acquire_hosted_pool_lock, HostedPoolLockHolder};
use std::{process::{Command, Stdio}, sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant}};

const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");

fn pump_ingress_arm() -> &'static str {
    let start = PUMP.find("} else if label == crate::win32k_subsystem::W32_PROCESS_QUERY_LABEL")
        .expect("native process-query pump arm");
    let body_start = PUMP[start..].find("        {\n")
        .map(|offset| start + offset + "        {\n".len()).unwrap();
    let end = PUMP[body_start..]
        .find("} else if label == crate::win32k_subsystem::W32_ACTIVE_CONSOLE_LABEL")
        .map(|offset| body_start + offset)
        .expect("next native pump arm");
    &PUMP[body_start..end]
}

#[test]
fn pre_effect_pool_busy_suspends_the_exact_process_query_reply() {
    let held_word = AtomicU64::new(0);
    let component = HostedPoolLockHolder::Component { stack_pointer: 0x3210_4560 };
    try_acquire_hosted_pool_lock(&held_word, component)
        .expect("component owns physical pool lock");
    let holder = held_word.load(Ordering::Acquire);
    assert_eq!(HostedPoolLockHolder::decode(holder), Some(component));

    let fixture = format!("{MOCKS}\nfn pump_once(ch: &PumpChannel, mut msg: PumpMessage, reply_cap: &mut u64) -> PumpOutcome {{\n    let label = msg.label();\n    let mut outcome = PumpOutcome::default();\n    loop {{\n        if label == crate::win32k_subsystem::W32_PROCESS_QUERY_LABEL && ch.caps.kind == ReqKind::Syscall {{\n{}\n        }} else {{ break; }}\n    }}\n    outcome\n}}\n{CASE}", pump_ingress_arm());
    let directory = std::env::temp_dir().join(format!(
        "nt-native-process-query-busy-reply-{}", std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-test");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native process-query ingress fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let mut child = Command::new(&binary).arg(holder.to_string())
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if child.try_wait().unwrap().is_some() { break; }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("native process-query Busy ingress blocked on the component holder");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(output.status.success(), "native process-query Busy consumed its Reply:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr));
}

const MOCKS: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

const INVALID_HANDLE: u32 = 0xc000_0008;
static LOCK: AtomicU64 = AtomicU64::new(0);
static REPLIES: AtomicU64 = AtomicU64::new(0);
static REPLY_VALUE: AtomicU64 = AtomicU64::new(0);
static ENTERED_EFFECTS: AtomicU64 = AtomicU64::new(0);
static RETAINED: Mutex<Option<RetainedRequest>> = Mutex::new(None);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReqKind { Syscall }
struct Caps { kind: ReqKind }
struct PumpChannel { route: u64, tcb: u64, reply_cap: u64, caps: Caps }
#[derive(Clone, Copy)]
struct PumpMessage { badge: u64, mi: u64, m0: u64, m1: u64, m2: u64, m3: u64 }
impl PumpMessage { fn label(&self) -> u64 { self.mi >> 12 } }

#[derive(Default)]
struct PumpOutcome { provider_wait_suspended: bool }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RetainedRequest {
    route: u64, tcb: u64, reply: u64,
    packet: u64, length: u64, generation: u64,
}

mod nt_process { pub const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d; }
mod win32k_subsystem {
    pub const W32_PROCESS_QUERY_LABEL: u64 = 0x7ac;
}
mod shared_pump {
    use super::*;
    pub fn authenticated_badge(ch: &PumpChannel, badge: u64) -> bool {
        ch.tcb != 0 && badge == 0x44
    }
    pub fn service_wait_yields(_: &PumpChannel) -> bool { true }
}
mod service_sec_image {
    use super::*;
    pub enum ProcessQuerySubmit { Ready(i32), Deferred }
    pub fn service_win32k_process_query_request(
        ch: &PumpChannel, reply: u64, _: u64, _: u64,
        packet: u64, length: u64, generation: u64, _: u64,
    ) -> ProcessQuerySubmit {
        assert_ne!(LOCK.load(Ordering::Acquire), 0);
        *RETAINED.lock().unwrap() = Some(RetainedRequest {
            route: ch.route, tcb: ch.tcb, reply, packet, length, generation,
        });
        ProcessQuerySubmit::Deferred
    }
}
fn pump_recv(_: &PumpChannel, _: u64) -> PumpMessage {
    panic!("Busy must yield rather than receive inside the held Reply")
}
macro_rules! pump_reply_recv_into {
    ($ch:expr, $reply:expr, $msg:ident, $len:expr, $value:expr) => {{
        assert_eq!($len, 1);
        assert_eq!($reply, $ch.reply_cap);
        REPLIES.fetch_add(1, Ordering::SeqCst);
        REPLY_VALUE.store($value, Ordering::SeqCst);
        return PumpOutcome::default();
    }};
}
"#;

const CASE: &str = r#"
fn main() {
    let component = std::env::args().nth(1).unwrap().parse::<u64>().unwrap();
    LOCK.store(component, Ordering::Release);
    let channel = PumpChannel { route: 81, tcb: 0x500, reply_cap: 0x900, caps: Caps { kind: ReqKind::Syscall } };
    let message = PumpMessage {
        badge: 0x44, mi: (win32k_subsystem::W32_PROCESS_QUERY_LABEL << 12) | 4,
        m0: 0x2000, m1: 32, m2: 19, m3: 0,
    };
    let mut reply = channel.reply_cap;
    let outcome = pump_once(&channel, message, &mut reply);
    assert_eq!(REPLIES.load(Ordering::SeqCst), 0,
        "pre-effect Busy sent guest INVALID_HANDLE instead of retaining the physical Reply");
    assert_ne!(REPLY_VALUE.load(Ordering::SeqCst), INVALID_HANDLE as u64);
    assert_eq!(ENTERED_EFFECTS.load(Ordering::SeqCst), 0);
    assert_eq!(LOCK.load(Ordering::Acquire), component);
    assert_eq!(reply, channel.reply_cap);
    assert!(outcome.provider_wait_suspended);
    assert_eq!(*RETAINED.lock().unwrap(), Some(RetainedRequest {
        route: channel.route, tcb: channel.tcb, reply: channel.reply_cap,
        packet: message.m0, length: message.m1, generation: message.m2,
    }));
}
"#;
