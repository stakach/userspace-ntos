//! Exercise the production NtDelayExecution capture method with controlled user memory and APCs.

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
static DELAY_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
static TEST_LOCK: Mutex<()> = Mutex::new(());

mod exec_handler {
    pub(crate) fn nt_boolean_arg(value: u64) -> bool { (value as u8) != 0 }
}

struct ExecNtHandler {
    interval: i64,
    readable: bool,
    reads: Cell<u32>,
    apc_result: Result<bool, u32>,
    apc_calls: u32,
}

impl ExecNtHandler {
    fn new(interval: i64) -> Self {
        Self { interval, readable: true, reads: Cell::new(0), apc_result: Ok(false), apc_calls: 0 }
    }

    unsafe fn xas_read(&self, address: u64, bytes: &mut [u8]) -> bool {
        self.reads.set(self.reads.get() + 1);
        if address != 0x1000 || !self.readable { return false; }
        bytes.copy_from_slice(&self.interval.to_le_bytes());
        true
    }

    unsafe fn try_deliver_current_user_apc(&mut self, status: u32) -> Result<bool, u32> {
        assert_eq!(status, 0x0000_00C0);
        self.apc_calls += 1;
        self.apc_result
    }
}

#[path = "../../../components/ntos-executive/src/delay_execution_capture.rs"]
mod delay_execution_capture;
use delay_execution_capture::DelayExecutionCapture;

#[test]
fn invalid_interval_pointer_precedes_apc_and_preserves_access_violation() {
    let _lock = TEST_LOCK.lock().unwrap();
    DELAY_TRACE_COUNT.store(0, Ordering::Relaxed);
    let mut handler = ExecNtHandler::new(-10_000);
    assert_eq!(unsafe { handler.capture_delay_execution(&[1, 0]) },
        DelayExecutionCapture::Immediate(STATUS_ACCESS_VIOLATION));
    assert_eq!((handler.reads.get(), handler.apc_calls), (0, 0));

    handler.readable = false;
    assert_eq!(unsafe { handler.capture_delay_execution(&[1, 0x1000]) },
        DelayExecutionCapture::Immediate(STATUS_ACCESS_VIOLATION));
    assert_eq!((handler.reads.get(), handler.apc_calls), (1, 0));
    assert_eq!(DELAY_TRACE_COUNT.load(Ordering::Relaxed), 2);
}

#[test]
fn alertable_apc_completion_and_error_do_not_publish_a_timed_wait() {
    let _lock = TEST_LOCK.lock().unwrap();
    DELAY_TRACE_COUNT.store(0, Ordering::Relaxed);
    let mut handler = ExecNtHandler::new(-10_000);
    handler.apc_result = Ok(true);
    assert_eq!(unsafe { handler.capture_delay_execution(&[1, 0x1000]) },
        DelayExecutionCapture::Immediate(0x0000_00C0));
    handler.apc_result = Err(0xC000_009A);
    assert_eq!(unsafe { handler.capture_delay_execution(&[1, 0x1000]) },
        DelayExecutionCapture::Immediate(0xC000_009A));
    assert_eq!((handler.reads.get(), handler.apc_calls), (2, 2));
    assert_eq!(DELAY_TRACE_COUNT.load(Ordering::Relaxed), 0);
}

#[test]
fn timed_capture_preserves_interval_and_leaves_zero_for_the_existing_deadline_tail() {
    let _lock = TEST_LOCK.lock().unwrap();
    DELAY_TRACE_COUNT.store(0, Ordering::Relaxed);
    let mut handler = ExecNtHandler::new(-10_000);
    assert_eq!(unsafe { handler.capture_delay_execution(&[0, 0x1000]) },
        DelayExecutionCapture::Timed { interval_100ns: -10_000, alertable: false });
    handler.interval = 0;
    assert_eq!(unsafe { handler.capture_delay_execution(&[1, 0x1000]) },
        DelayExecutionCapture::Timed { interval_100ns: 0, alertable: true });
    assert_eq!((handler.reads.get(), handler.apc_calls), (2, 1));
    assert_eq!(DELAY_TRACE_COUNT.load(Ordering::Relaxed), 2);
}
