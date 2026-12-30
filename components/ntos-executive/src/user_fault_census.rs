//! How many page faults of user threads the root answered at once, by what the page belongs to,
//! and what they cost it.

use super::*;

#[derive(Clone, Copy)]
pub(crate) enum FaultedPage {
    Private,
    Image,
    Section,
}

static COUNTS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static TICKS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
/// Pages mapped because a fault next to them was answered.
static NEIGHBOURS: AtomicU64 = AtomicU64::new(0);

/// A fault that arrived at `started` has its page now.
pub(crate) fn answered(page: FaultedPage, started: u64) {
    COUNTS[page as usize].fetch_add(1, Ordering::Relaxed);
    TICKS[page as usize].fetch_add(unsafe { core::arch::x86_64::_rdtsc() }.saturating_sub(started), Ordering::Relaxed);
}

pub(crate) fn neighbours_mapped(pages: u64) {
    NEIGHBOURS.fetch_add(pages, Ordering::Relaxed);
}

pub(crate) fn print() {
    print_str(b"[census] user-faults count/ktick-each");
    for (page, label) in [
        (FaultedPage::Private, b" private=".as_slice()),
        (FaultedPage::Image, b" image=".as_slice()),
        (FaultedPage::Section, b" section=".as_slice()),
    ] {
        let count = COUNTS[page as usize].load(Ordering::Relaxed);
        let ticks = TICKS[page as usize].load(Ordering::Relaxed);
        print_str(label);
        print_u64(count);
        print_str(b"/");
        print_u64(ticks / count.max(1) / 1_000);
    }
    print_str(b" image-neighbours=");
    print_u64(NEIGHBOURS.load(Ordering::Relaxed));
    print_str(b"\n");
}
