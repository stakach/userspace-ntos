//! The timer drain completes every due driver wait, and an uncertain Reply only by its retry.

use std::process::Command;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const POLICY: &str = include_str!("../../nt-component-suspension/src/root_service.rs");

fn function(source: &str, signature: &str) -> String {
    let start = source.find(signature).expect("production function");
    let body = start + source[start..].find('{').expect("function body");
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[body..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return source[start..=body + offset].to_owned();
                }
            }
            _ => {}
        }
    }
    panic!("unterminated function")
}

#[test]
fn the_timer_drain_keeps_uncertain_replies_owned() {
    let drain = function(DRIVER, "pub(crate) unsafe fn hosted_driver_wait_wake_due(");
    let redrive = function(DRIVER, "unsafe fn hosted_driver_wait_redrive_selected(");
    let selection = function(POLICY, "pub fn oldest_due_wait(");
    let fixture = format!(
        r#"
use std::sync::atomic::{{AtomicBool, AtomicU64, Ordering}};

#[derive(Clone, Copy)]
struct Deadline(u64);
impl Deadline {{
    fn is_due(self, now: nt_time::TimeSnapshot) -> bool {{ self.0 <= now.monotonic_100ns }}
    fn ordering_key(self, _: nt_time::TimeSnapshot) -> i128 {{ self.0 as i128 }}
}}
struct HostedDriverRawWaiter {{
    sequence: u64, deadline: Deadline,
    wake_status: Option<i32>, reply_retry_at: u64, api_multiple: bool,
    token: u64, reply_entered: bool,
}}
mod nt_time {{
    #[derive(Clone, Copy)]
    pub struct TimeSnapshot {{ pub monotonic_100ns: u64 }}
}}
mod nt_component_suspension {{
    {selection}
}}
static mut HOSTED_DRIVER_WAITERS: Option<Vec<HostedDriverRawWaiter>> = None;
static NOW: AtomicU64 = AtomicU64::new(0);
static FAIL_ONCE: AtomicBool = AtomicBool::new(true);
static REPLY_ENTERS: AtomicU64 = AtomicU64::new(0);
static ACKS: AtomicU64 = AtomicU64::new(0);
static TIMEOUTS: AtomicU64 = AtomicU64::new(0);
unsafe fn hosted_driver_waiters_mut() -> &'static mut Vec<HostedDriverRawWaiter> {{
    (*std::ptr::addr_of_mut!(HOSTED_DRIVER_WAITERS)).as_mut().unwrap()
}}
fn nt_time_snapshot() -> nt_time::TimeSnapshot {{
    nt_time::TimeSnapshot {{ monotonic_100ns: NOW.load(Ordering::SeqCst) }}
}}
const STATUS_TIMEOUT_I32: i32 = 0x102;
fn record_hosted_driver_wait_timeout(_: bool) {{ TIMEOUTS.fetch_add(1, Ordering::SeqCst); }}
fn record_hosted_driver_wait_wake_error(_: bool) {{}}
unsafe fn reply_hosted_driver_waiter(
    mut waiter: HostedDriverRawWaiter, status: i32, cause: &'static [u8],
) -> bool {{
    if !waiter.reply_entered {{
        assert_eq!(cause, b"deadline");
        waiter.reply_entered = true;
        REPLY_ENTERS.fetch_add(1, Ordering::SeqCst);
    }} else {{
        assert_eq!(cause, b"reply-redrive");
    }}
    waiter.wake_status = Some(status);
    if waiter.token == 35 && FAIL_ONCE.swap(false, Ordering::SeqCst) {{
        waiter.reply_retry_at = NOW.load(Ordering::SeqCst) + 10;
        hosted_driver_waiters_mut().push(waiter);
        return false;
    }}
    ACKS.fetch_add(1, Ordering::SeqCst);
    true
}}
{redrive}
{drain}

fn waiter(token: u64, sequence: u64, deadline: u64) -> HostedDriverRawWaiter {{
    HostedDriverRawWaiter {{ sequence, deadline: Deadline(deadline), wake_status: None,
        reply_retry_at: 0, api_multiple: false, token, reply_entered: false }}
}}
fn drain(now: u64) -> u64 {{
    NOW.store(now, Ordering::SeqCst);
    unsafe {{ hosted_driver_wait_wake_due(nt_time::TimeSnapshot {{ monotonic_100ns: now }}) }}
}}
fn tokens() -> Vec<u64> {{
    unsafe {{ hosted_driver_waiters_mut() }}.iter().map(|row| row.token).collect()
}}

#[test]
fn a_due_drain_leaves_later_waits_and_retries_one_uncertain_reply() {{
    unsafe {{ HOSTED_DRIVER_WAITERS = Some(vec![
        waiter(36, 3, 500), waiter(35, 2, 100), waiter(34, 1, 90),
    ]); }}
    assert_eq!(drain(80), 0, "nothing is due");
    assert_eq!(drain(101), 1, "the Reply of 35 is uncertain, that of 34 is acknowledged");
    assert_eq!(REPLY_ENTERS.load(Ordering::SeqCst), 2);
    assert_eq!(ACKS.load(Ordering::SeqCst), 1);
    assert_eq!(tokens(), [36, 35]);

    assert_eq!(drain(111), 1);
    assert_eq!(REPLY_ENTERS.load(Ordering::SeqCst), 2, "an uncertain Reply was replayed");
    assert_eq!(ACKS.load(Ordering::SeqCst), 2);
    assert_eq!(tokens(), [36], "a wait that is not due stays");
    assert_eq!(TIMEOUTS.load(Ordering::SeqCst), 1);
}}
"#
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-driver-wait-due-drain-{}-{}",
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
    let compiled = Command::new("rustc")
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "driver wait due drain fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "driver wait due drain regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
