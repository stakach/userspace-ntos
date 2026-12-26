//! Which GDI stock objects win32k has handed out, reported with the desktop checks.

use core::sync::atomic::{AtomicU32, Ordering};

const WIN32K_STOCK_OBJECT_COUNT: u32 = 22;

static STOCK_OBJECTS_OBSERVED: AtomicU32 = AtomicU32::new(0);

/// Whether this is the first sighting of a real handle for the object.
pub(crate) fn observe_win32k_stock_object(object_id: u32, handle: u32) -> bool {
    if handle == 0 || object_id >= WIN32K_STOCK_OBJECT_COUNT {
        return false;
    }
    let bit = 1u32 << object_id;
    STOCK_OBJECTS_OBSERVED.fetch_or(bit, Ordering::Relaxed) & bit == 0
}

pub(crate) fn win32k_session_stock_counters() -> u64 {
    u64::from(STOCK_OBJECTS_OBSERVED.load(Ordering::Relaxed).count_ones())
}
