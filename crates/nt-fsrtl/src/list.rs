//! `LIST_ENTRY`, the circular list of NT.

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ListEntry {
    pub flink: *mut ListEntry,
    pub blink: *mut ListEntry,
}

impl ListEntry {
    pub const UNLINKED: Self = Self {
        flink: core::ptr::null_mut(),
        blink: core::ptr::null_mut(),
    };

    pub unsafe fn initialize_head(head: *mut Self) {
        head.write(Self {
            flink: head,
            blink: head,
        });
    }

    pub unsafe fn is_empty(head: *const Self) -> bool {
        core::ptr::eq((*head).flink, head)
    }

    pub unsafe fn insert_head(head: *mut Self, entry: *mut Self) {
        let first = (*head).flink;
        entry.write(Self {
            flink: first,
            blink: head,
        });
        (*first).blink = entry;
        (*head).flink = entry;
    }

    pub unsafe fn insert_tail(head: *mut Self, entry: *mut Self) {
        let last = (*head).blink;
        entry.write(Self {
            flink: head,
            blink: last,
        });
        (*last).flink = entry;
        (*head).blink = entry;
    }

    /// Take an entry out of its list and mark it as being in none.
    pub unsafe fn remove(entry: *mut Self) {
        let Self { flink, blink } = *entry;
        (*blink).flink = flink;
        (*flink).blink = blink;
        entry.write(Self::UNLINKED);
    }

    pub unsafe fn find(
        head: *const Self,
        mut matches: impl FnMut(*mut Self) -> bool,
    ) -> Option<*mut Self> {
        let mut entry = (*head).flink;
        while !core::ptr::eq(entry, head) {
            if matches(entry) {
                return Some(entry);
            }
            entry = (*entry).flink;
        }
        None
    }
}
