//! Capture the current NtDelayExecution call before its existing root wait path.
//!
//! A timed result is still passed to the old side signal and deadline tail. In particular,
//! a zero or already due interval is not completed here; the tail samples its usual clock.

use crate::*;
use crate::exec_handler::nt_boolean_arg;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DelayExecutionCapture {
    Immediate(u32),
    Timed { interval_100ns: i64, alertable: bool },
}

impl ExecNtHandler {
    /// Read the interval first, then attempt an alertable APC exactly once. A future worker
    /// route can call this same capture method without repeating either effect.
    pub(crate) unsafe fn capture_delay_execution(&mut self, args: &[u64]) -> DelayExecutionCapture {
        let alertable = nt_boolean_arg(args[0]);
        let interval_ptr = args[1];
        let captured = if interval_ptr == 0 {
            Err(0xC000_0005)
        } else {
            unsafe { self.capture_user_u64(interval_ptr) }
        };
        let interval_100ns = match captured {
            Ok(interval) => interval as i64,
            Err(status) => {
                DELAY_TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
                return DelayExecutionCapture::Immediate(status);
            }
        };
        if alertable {
            match unsafe { self.try_deliver_current_user_apc(0x0000_00C0) } {
                Ok(true) => return DelayExecutionCapture::Immediate(0x0000_00C0),
                Ok(false) => {}
                Err(status) => return DelayExecutionCapture::Immediate(status),
            }
        }
        DELAY_TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
        DelayExecutionCapture::Timed { interval_100ns, alertable }
    }
}
