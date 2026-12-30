//! A call from a library into a driver that it serves (#1269).
//!
//! Such a call enters the driver on its primary lane. On NT it would simply run beside whatever
//! else the driver is doing; here it has to wait until that lane is free.

use super::*;

/// Root's answer to a call that did not start because the driver is busy. Nothing was written
/// yet, so the same call may be made again. No status and no pointer has this value.
pub(super) const BUSY: u64 = u64::from_le_bytes(*b"CALLBUSY");

/// Each wait is twice as long as the one before, from one millisecond to about one second: two
/// seconds in all. A driver that waits for this very call never becomes free.
const ATTEMPTS: u32 = 12;

/// Make the call that `frame` describes. A thread that may not sleep has only one attempt.
pub(super) unsafe fn call(callback_cookie: u64, frame: &ProviderCallFrame) -> u64 {
    let mut attempt = if current_lane_can_wait() { 1 } else { ATTEMPTS };
    loop {
        let result = attempt_call(callback_cookie, frame, attempt == ATTEMPTS);
        if result != BUSY { return result; }
        let interval = -(10_000i64 << (attempt - 1));
        let _ = s_ke_delay_execution_thread(0, 0, &interval as *const i64 as u64);
        attempt += 1;
    }
}

/// `last`: root is to give the driver's refusal instead of [`BUSY`].
unsafe fn attempt_call(callback_cookie: u64, frame: &ProviderCallFrame, last: bool) -> u64 {
    let (_label, mut result, _, _, _) = call_on4(
        (FSD_SERVICE_PROVIDER_CALLBACK_LABEL << 12) | 4,
        callback_cookie,
        core::ptr::from_ref(frame) as u64,
        u64::from(last),
        0,
    );
    while result == FSD_DISPATCH_LABEL {
        component_dispatch_provider_callback_wait_request();
        let (_label, next, _, _, _) = call_on(FSD_DISPATCH_LABEL << 12);
        result = next;
    }
    result
}
