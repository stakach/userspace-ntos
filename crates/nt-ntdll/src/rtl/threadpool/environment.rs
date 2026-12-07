//! `TP_CALLBACK_ENVIRON` validation, as `tp_threadpool_lock` and `tp_object_initialize` read it.

use super::{Priority, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED};

/// `TP_CALLBACK_ENVIRON_V1` (x64 `winnt.h`). Version 3 appends `CallbackPriority` and `Size`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CallbackEnvironV1 {
    pub version: u32,
    pub pool: usize,
    pub cleanup_group: usize,
    pub cleanup_group_cancel_callback: usize,
    pub race_dll: usize,
    pub activation_context: usize,
    pub finalization_callback: usize,
    pub flags: u32,
}

/// `TP_CALLBACK_ENVIRON_V3`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CallbackEnvironV3 {
    pub v1: CallbackEnvironV1,
    pub callback_priority: u32,
    pub size: u32,
}

const _: [(); 0x40] = [(); core::mem::size_of::<CallbackEnvironV1>()];
const _: [(); 0x48] = [(); core::mem::size_of::<CallbackEnvironV3>()];

/// `TP_CALLBACK_ENVIRON.u.s.LongFunction`.
const LONG_FUNCTION: u32 = 1;

/// The validated settings an object takes from its callback environment.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Environment {
    pub pool: usize,
    pub group: usize,
    pub group_cancel_callback: usize,
    pub finalization_callback: usize,
    pub race_dll: usize,
    pub may_run_long: bool,
    pub priority: Priority,
}

impl Environment {
    /// Validate a caller's environment; null means the default pool and settings.
    ///
    /// Windows rejects versions other than 1 and 3 and V3 priorities outside high, normal and
    /// low with `STATUS_INVALID_PARAMETER` (Wine's `ntdll/tests/threadpool.c`). An activation
    /// context is refused as unsupported: no callback is ever run in one. `Persistent` is a
    /// placement hint for a thread that does not exit, which every worker already satisfies
    /// while its pool has objects.
    ///
    /// # Safety
    /// `environment` is null or reads as a V1 environment, and as V3 when its version is 3.
    pub unsafe fn read(environment: *const CallbackEnvironV1) -> Result<Self, u32> {
        if environment.is_null() {
            return Ok(Self::default());
        }
        let v1 = unsafe { environment.read_unaligned() };
        let priority = match v1.version {
            1 => Priority::Normal,
            3 => {
                let v3 = unsafe { environment.cast::<CallbackEnvironV3>().read_unaligned() };
                Priority::from_raw(v3.callback_priority).ok_or(STATUS_INVALID_PARAMETER)?
            }
            _ => return Err(STATUS_INVALID_PARAMETER),
        };
        if v1.activation_context != 0 {
            return Err(STATUS_NOT_SUPPORTED);
        }
        Ok(Self {
            pool: v1.pool,
            group: v1.cleanup_group,
            group_cancel_callback: v1.cleanup_group_cancel_callback,
            finalization_callback: v1.finalization_callback,
            race_dll: v1.race_dll,
            may_run_long: v1.flags & LONG_FUNCTION != 0,
            priority,
        })
    }
}
