//! Where the root executive's boot stack is, and what lies below it.
//!
//! The kernel places the rootserver's stack above its image (`rust-micro/src/rootserver.rs`):
//! it rounds the end of the last loaded segment up to a page and leaves that page unmapped as
//! a guard, then maps the stack, then leaves one more unmapped page, then maps the IPC
//! buffer. So the image end and the published IPC buffer address bound the stack exactly.
//! The stack grows down: an overflow writes into the guard page.

use core::ops::Range;

pub const PAGE: u64 = 0x1000;

/// Where an address lies relative to the root boot stack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StackSite {
    /// The unmapped page below the stack: the stack is exhausted.
    Guard,
    /// Inside the mapped stack.
    Stack,
    /// Neither.
    Outside,
}

impl StackSite {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Guard => "guard",
            Self::Stack => "stack",
            Self::Outside => "outside",
        }
    }
}

/// The root boot stack and its guard page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootStack {
    guard: u64,
    top: u64,
}

impl RootStack {
    /// The stack the kernel placed between `image_end`, the end of the image's last loaded
    /// segment, and `ipc_buffer`, the root's published IPC buffer. `None` when the two do not
    /// leave a page-aligned stack of at least one page above a guard page.
    pub const fn from_boot(image_end: u64, ipc_buffer: u64) -> Option<Self> {
        let Some(rounded) = image_end.checked_add(PAGE - 1) else {
            return None;
        };
        let guard = rounded & !(PAGE - 1);
        if !ipc_buffer.is_multiple_of(PAGE) || ipc_buffer < guard + 3 * PAGE {
            return None;
        }
        Some(Self {
            guard,
            top: ipc_buffer - PAGE,
        })
    }

    /// The unmapped guard page.
    pub const fn guard(&self) -> Range<u64> {
        self.guard..self.guard + PAGE
    }

    /// The mapped stack, lowest address first.
    pub const fn stack(&self) -> Range<u64> {
        self.guard + PAGE..self.top
    }

    pub const fn classify(&self, address: u64) -> StackSite {
        if address >= self.guard && address < self.guard + PAGE {
            StackSite::Guard
        } else if address >= self.guard + PAGE && address < self.top {
            StackSite::Stack
        } else {
            StackSite::Outside
        }
    }
}
