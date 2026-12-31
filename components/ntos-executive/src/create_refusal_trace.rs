//! One line for each create that a file system refused for a reason other than the file's name:
//! programs show such a refusal as a general failure. Instrumentation only.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::{print_hex, print_str, print_u64};

const MAX_REPORTED: u32 = 32;
static REPORTED: AtomicU32 = AtomicU32::new(0);

pub(crate) fn report(process_index: usize, file_id: u64, major: u8, status: u32) {
    const OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
    const OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
    const OBJECT_PATH_NOT_FOUND: u32 = 0xC000_003A;
    if matches!(status, OBJECT_NAME_NOT_FOUND | OBJECT_NAME_COLLISION | OBJECT_PATH_NOT_FOUND)
        || REPORTED.fetch_add(1, Ordering::Relaxed) >= MAX_REPORTED
    {
        return;
    }
    print_str(b"[create-refused] pi=");
    print_u64(process_index as u64);
    print_str(b" file=");
    print_u64(file_id);
    print_str(b" major=");
    print_u64(u64::from(major));
    print_str(b" status=");
    print_hex(status);
    print_str(b"\n");
}
