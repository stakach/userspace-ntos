//! Exercise the production NtDelayExecution capture method with controlled user memory and interruptions.

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
const STATUS_IN_PAGE_ERROR: u32 = 0xC000_0006;
static DELAY_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
static TEST_LOCK: Mutex<()> = Mutex::new(());

mod exec_handler {
    pub(crate) fn nt_boolean_arg(value: u64) -> bool { (value as u8) != 0 }
}

struct ExecNtHandler {
    interval: i64,
    fault: Option<u32>,
    reads: Cell<u32>,
    interruption: Result<Option<u32>, u32>,
    interruption_checks: u32,
}

impl ExecNtHandler {
    fn new(interval: i64) -> Self {
        Self { interval, fault: None, reads: Cell::new(0), interruption: Ok(None), interruption_checks: 0 }
    }

    /// The prepared reader: a refused page reports its exact status.
    unsafe fn capture_user_u64(&mut self, address: u64) -> Result<u64, u32> {
        self.reads.set(self.reads.get() + 1);
        if address != 0x1000 { return Err(STATUS_ACCESS_VIOLATION); }
        match self.fault {
            Some(status) => Err(status),
            None => Ok(self.interval as u64),
        }
    }

    unsafe fn interrupt_alertable_wait(&mut self) -> Result<Option<u32>, u32> {
        self.interruption_checks += 1;
        self.interruption
    }
}

#[path = "../../../components/ntos-executive/src/delay_execution_capture.rs"]
mod delay_execution_capture;
use delay_execution_capture::DelayExecutionCapture;

#[test]
fn invalid_interval_pointer_precedes_apc_and_reports_the_reader_status() {
    let _lock = TEST_LOCK.lock().unwrap();
    DELAY_TRACE_COUNT.store(0, Ordering::Relaxed);
    let mut handler = ExecNtHandler::new(-10_000);
    assert_eq!(unsafe { handler.capture_delay_execution(&[1, 0]) },
        DelayExecutionCapture::Immediate(STATUS_ACCESS_VIOLATION));
    assert_eq!((handler.reads.get(), handler.interruption_checks), (0, 0));

    // A refused page reports the reader's own status (here a page-in failure), not a
    // collapsed ACCESS_VIOLATION, so the syscall tail can park and reissue the call.
    handler.fault = Some(STATUS_IN_PAGE_ERROR);
    assert_eq!(unsafe { handler.capture_delay_execution(&[1, 0x1000]) },
        DelayExecutionCapture::Immediate(STATUS_IN_PAGE_ERROR));
    assert_eq!((handler.reads.get(), handler.interruption_checks), (1, 0));
    assert_eq!(DELAY_TRACE_COUNT.load(Ordering::Relaxed), 2);
}

#[test]
fn an_apc_an_alert_or_an_error_do_not_publish_a_timed_wait() {
    let _lock = TEST_LOCK.lock().unwrap();
    DELAY_TRACE_COUNT.store(0, Ordering::Relaxed);
    let mut handler = ExecNtHandler::new(-10_000);
    for status in [0x0000_00C0, 0x0000_0101] {
        handler.interruption = Ok(Some(status));
        assert_eq!(unsafe { handler.capture_delay_execution(&[1, 0x1000]) },
            DelayExecutionCapture::Immediate(status));
    }
    handler.interruption = Err(0xC000_009A);
    assert_eq!(unsafe { handler.capture_delay_execution(&[1, 0x1000]) },
        DelayExecutionCapture::Immediate(0xC000_009A));
    assert_eq!((handler.reads.get(), handler.interruption_checks), (3, 3));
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
    assert_eq!((handler.reads.get(), handler.interruption_checks), (2, 1));
    assert_eq!(DELAY_TRACE_COUNT.load(Ordering::Relaxed), 2);
}
