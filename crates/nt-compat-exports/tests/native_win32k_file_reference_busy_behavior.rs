//! A pre-effect File-object handle pool refusal must not be sent as a guest Reply.
//!
//! This executes the current native ingress and pump arms. The mocked File owner
//! parks the authenticated Reply while the component holds the lock; the
//! owner-level test separately exercises the real shared-pool contention.

use nt_hosted_runtime::{try_acquire_hosted_pool_lock, HostedPoolLockHolder};
use std::{process::{Command, Stdio}, sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant}};

const SERVICE: &str = include_str!(
    "../../../components/ntos-executive/src/provider_file_objects.rs");
const PUMP: &str = include_str!(
    "../../../components/ntos-executive/src/spawn_hosts.rs");

fn native_file_service() -> &'static str {
    let start = SERVICE.find("pub(crate) unsafe fn service_win32k_file_object_request(")
        .expect("native File-object service entry");
    &SERVICE[start..]
}

fn native_file_pump_arm() -> &'static str {
    let start = PUMP.find("} else if label == crate::win32k_subsystem::W32_FILE_OBJECT_LABEL")
        .expect("native File-object pump arm");
    let body_start = PUMP[start..].find("        {\n")
        .map(|offset| start + offset + "        {\n".len()).unwrap();
    let end = PUMP[body_start..]
        .find("} else if label == crate::win32k_subsystem::W32_DIRECTORY_LABEL")
        .map(|offset| body_start + offset)
        .expect("next native pump arm");
    &PUMP[body_start..end]
}

#[test]
fn pre_effect_file_reference_refusal_does_not_send_a_guest_reply() {
    let lock = AtomicU64::new(0);
    let holder = HostedPoolLockHolder::Component { stack_pointer: 0x53a0_1000 };
    try_acquire_hosted_pool_lock(&lock, holder).expect("component holds pool");
    let holder_word = lock.load(Ordering::Acquire);

    let fixture = format!(
        "{MOCKS}\n{}\nunsafe fn pump_once(ch: &spawn_hosts::PumpChannel, mut msg: PumpMessage, reply_cap: &mut u64) -> PumpOutcome {{\n    let label = msg.label();\n    let mut outcome = PumpOutcome::default();\n    loop {{\n        if label == win32k_subsystem::W32_FILE_OBJECT_LABEL && ch.caps.kind == ReqKind::Syscall {{\n{}\n        }} else {{ break; }}\n    }}\n    outcome\n}}\n{CASE}",
        native_file_service(), native_file_pump_arm(),
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-native-file-reference-busy-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-test");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native File-object fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));

    let mut child = Command::new(&binary).arg(holder_word.to_string())
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if child.try_wait().unwrap().is_some() { break; }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("File-object root ingress blocked on the suspended pool holder");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(output.status.success(), "pre-effect File-object refusal sent a Reply:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr));
}

const MOCKS: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};

const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xc000_009au32 as i32;
const STATUS_INVALID_PARAMETER: i32 = nt_process::STATUS_INVALID_PARAMETER as i32;
static LOCK: AtomicU64 = AtomicU64::new(0);
static REPLIES: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, PartialEq, Eq)] enum ReqKind { Syscall }
struct Caps { kind: ReqKind }
mod spawn_hosts {
    use super::*;
    pub struct PumpChannel { pub route: u64, pub source: u64, pub caps: Caps }
}
struct PumpMessage { badge: u64, mi: u64, m0: u64, m1: u64, m2: u64, m3: u64, m4: u64 }
impl PumpMessage { fn label(&self) -> u64 { self.mi >> 12 } }
#[derive(Default)] struct PumpOutcome { provider_wait_suspended: bool }

mod nt_process { pub const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d; }
mod win32k_subsystem {
    pub const W32_FILE_OBJECT_LABEL: u64 = 0x793;
    pub const W32_FILE_OBJECT_REFERENCE_HANDLE: u64 = 1;
    pub const W32_FILE_OBJECT_REFERENCE_POINTER: u64 = 2;
    pub const W32_FILE_OBJECT_DEREFERENCE_POINTER: u64 = 3;
    pub const W32_FILE_OBJECT_RELATED_DEVICE: u64 = 4;
    pub const W32_FILE_OBJECT_WAIT_IDENTITY: u64 = 5;
    pub const W32_FILE_OBJECT_RELEASE_WAIT: u64 = 7;
    pub const W32_FILE_OBJECT_DEVICE_NAME: u64 = 6;
}
static SERVICE_DELAY_DRAIN_HANDLER: AtomicU64 = AtomicU64::new(1);

fn authenticate_win32k_service_request(
    channel: &spawn_hosts::PumpChannel, reply: u64, badge: u64,
    message: u64, expected: u64,
) -> Result<(u64, u64, u64), u32> {
    assert_eq!(badge, 0x44);
    assert_eq!(message, expected);
    assert_eq!(reply, 0x900);
    Ok((channel.route, 23, 0x71))
}
fn service_win32k_retained_file_object_request(
    _: &spawn_hosts::PumpChannel, _: u64, _: u64, _: u64,
    _: u64, _: u64, _: u64, _: u64,
) -> (i32, u64, u64, u64) { unreachable!() }
fn submit_device_name(
    _: u64, _: u64, _: u64, _: u64, _: u64,
    _: u64, _: u64, _: u64, _: u64,
) -> Option<(i32, u64, u64, u64)> { unreachable!() }
fn submit_related_device(
    _: u64, _: u64, _: u64, _: u64, _: u64,
) -> Option<(i32, u64, u64, u64)> { unreachable!() }
fn submit_file_reference(
    route: u64, dispatch: u64, reply: u64, source: u64, caller: u64,
    handle: u64, access: u32, mode: u8,
) -> Option<(i32, u64, u64, u64)> {
    assert_eq!((route, dispatch, reply, source, caller, handle, access, mode),
        (81, 23, 0x900, 0x501, 0x71, 0x1234, 0, 0));
    assert_ne!(LOCK.load(Ordering::Acquire), 0);
    None
}
mod provider_service_ingress {
    pub fn authenticate(
        _: &crate::spawn_hosts::PumpChannel, _: u64, _: u64, _: u64, _: u64,
    ) -> Result<(u64, u64), u32> { unreachable!() }
    pub fn physical_win32k_provider(
        channel: &crate::spawn_hosts::PumpChannel, _: u64, _: u64,
    ) -> Result<u64, u32> { Ok(channel.source) }
}
mod service_sec_image {
    pub(crate) use crate::service_win32k_file_object_request;
}
mod shared_pump {
    use super::*;
    pub fn authenticated_badge(_: &spawn_hosts::PumpChannel, badge: u64) -> bool {
        badge == 0x44
    }
    pub fn service_wait_yields(_: &spawn_hosts::PumpChannel) -> bool { true }
}
fn pump_recv(_: &spawn_hosts::PumpChannel, _: u64) -> PumpMessage {
    panic!("Busy must yield with the original Reply, not receive")
}
macro_rules! pump_reply_recv4_into {
    ($ch:expr, $reply:expr, $msg:ident, $len:expr,
        $status:expr, $out1:expr, $out2:expr, $out3:expr) => {{
        let _ = ($ch, $reply, &$msg, $len, $status, $out1, $out2, $out3);
        REPLIES.fetch_add(1, Ordering::SeqCst);
        break;
    }};
}
"#;

const CASE: &str = r#"
fn main() {
    let holder = std::env::args().nth(1).unwrap().parse::<u64>().unwrap();
    LOCK.store(holder, Ordering::Release);
    let channel = spawn_hosts::PumpChannel {
        route: 81, source: 0x501, caps: Caps { kind: ReqKind::Syscall },
    };
    let message = PumpMessage {
        badge: 0x44,
        mi: (win32k_subsystem::W32_FILE_OBJECT_LABEL << 12) | 4,
        m0: win32k_subsystem::W32_FILE_OBJECT_REFERENCE_HANDLE,
        m1: 0x1234, m2: 0, m3: 0, m4: 0,
    };
    let mut reply = 0x900;
    let outcome = unsafe { pump_once(&channel, message, &mut reply) };
    assert_eq!(REPLIES.load(Ordering::SeqCst), 0,
        "pre-effect pool Busy sent a guest Reply instead of retaining it");
    assert_eq!(LOCK.load(Ordering::Acquire), holder);
    assert_eq!(reply, 0x900);
    assert!(outcome.provider_wait_suspended);
}
"#;
