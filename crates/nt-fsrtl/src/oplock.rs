//! `OPLOCK`: who may cache a file, and who waits until that ended.
//!
//! The holder's request stays open while the lock is granted. Another open that needs the file
//! completes it, which is the break, and waits until the holder has written what it cached and
//! acknowledged. A level 2 lock, which only allows cached reads, ends without that.
//!
//! The state is a block of the driver's pool, as are its entries. Nothing here completes a
//! request: the caller does so once it has released the state.

use crate::list::ListEntry;

pub const STATUS_OPLOCK_NOT_GRANTED: i32 = 0xC000_00E2_u32 as i32;
pub const STATUS_INVALID_OPLOCK_PROTOCOL: i32 = 0xC000_00E3_u32 as i32;
pub const STATUS_OPLOCK_BREAK_IN_PROGRESS: i32 = 0x0000_0108;

/// `IoStatus.Information` of a holder's request.
pub const BROKEN_TO_LEVEL_2: u64 = 7;
pub const BROKEN_TO_NONE: u64 = 8;

const FILE_READ_DATA: u32 = 0x0001;
const FILE_READ_EA: u32 = 0x0008;
const FILE_EXECUTE: u32 = 0x0020;
const FILE_READ_ATTRIBUTES: u32 = 0x0080;
const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
const READ_CONTROL: u32 = 0x0002_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_SHARE_READ: u32 = 1;
const FILE_SUPERSEDE: u32 = 0;
const FILE_OVERWRITE: u32 = 4;
const FILE_OVERWRITE_IF: u32 = 5;

/// Locks that only one open can hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Level1,
    Batch,
    Filter,
}

/// What is left to the holder after a break.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Left {
    Level2,
    Nothing,
}

impl Left {
    pub const fn information(self) -> u64 {
        match self {
            Self::Level2 => BROKEN_TO_LEVEL_2,
            Self::Nothing => BROKEN_TO_NONE,
        }
    }
}

/// What a request does to the file, as far as a lock cares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Open {
        desired: u32,
        share: u32,
        disposition: u32,
        reserve_filter: bool,
    },
    Read,
    Flush,
    /// Writes, and everything that changes the file's data or size.
    Write,
    ByteRangeLock,
    /// A new name or link.
    Rename,
}

impl Access {
    /// What this leaves of another open's lock. `None` does not disturb it.
    pub fn breaks(self, kind: Kind) -> Option<Left> {
        match self {
            Self::Open {
                desired,
                share,
                disposition,
                reserve_filter,
            } => {
                const HARMLESS: u32 = FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;
                const READING: u32 =
                    HARMLESS | FILE_READ_DATA | FILE_READ_EA | FILE_EXECUTE | READ_CONTROL;
                let replaces = reserve_filter || replaces(disposition);
                if desired & !HARMLESS == 0 && !reserve_filter {
                    None
                } else if kind == Kind::Filter {
                    // Its holder reads, and lets others read.
                    (replaces || desired & !READING != 0 || share & FILE_SHARE_READ == 0)
                        .then_some(Left::Nothing)
                } else if replaces {
                    Some(Left::Nothing)
                } else {
                    Some(Left::Level2)
                }
            }
            Self::Read if kind == Kind::Filter => None,
            Self::Flush if kind == Kind::Filter => Some(Left::Nothing),
            Self::Read | Self::Flush => Some(Left::Level2),
            Self::Write => Some(Left::Nothing),
            Self::ByteRangeLock => (kind != Kind::Filter).then_some(Left::Nothing),
            Self::Rename => (kind != Kind::Level1).then_some(Left::Nothing),
        }
    }

    /// Whether this ends every level 2 lock, also the caller's own.
    pub fn breaks_level_2(self) -> bool {
        match self {
            Self::Open {
                desired: _,
                share: _,
                disposition,
                reserve_filter,
            } => reserve_filter || replaces(disposition),
            Self::Write | Self::ByteRangeLock => true,
            Self::Read | Self::Flush | Self::Rename => false,
        }
    }
}

const IRP_MJ_CREATE: u8 = 0x00;
const IRP_MJ_READ: u8 = 0x03;
const IRP_MJ_WRITE: u8 = 0x04;
const IRP_MJ_SET_INFORMATION: u8 = 0x06;
const IRP_MJ_FLUSH_BUFFERS: u8 = 0x09;
const IRP_MJ_FILE_SYSTEM_CONTROL: u8 = 0x0d;
const IRP_MJ_LOCK_CONTROL: u8 = 0x11;
const FSCTL_SET_ZERO_DATA: u32 = 0x0009_80c8;
const FILE_COMPLETE_IF_OPLOCKED: u32 = 0x0000_0100;
const FILE_RESERVE_OPFILTER: u32 = 0x0010_0000;

/// A request that can break a lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub access: Access,
    /// The caller does not want to wait for the holder.
    pub may_go_on: bool,
}

impl Request {
    /// Read the request at an `IO_STACK_LOCATION`. `None` leaves every lock alone.
    pub unsafe fn at(stack: *const u8) -> Option<Self> {
        let long = |offset| stack.add(offset).cast::<u32>().read_unaligned();
        let mut may_go_on = false;
        let access = match stack.read() {
            IRP_MJ_CREATE => {
                let security = stack.add(0x08).cast::<*const u8>().read_unaligned();
                let options = long(0x10);
                may_go_on = options & FILE_COMPLETE_IF_OPLOCKED != 0;
                Access::Open {
                    desired: security.add(0x10).cast::<u32>().read_unaligned(),
                    share: u32::from(stack.add(0x1a).cast::<u16>().read_unaligned()),
                    disposition: options >> 24,
                    reserve_filter: options & FILE_RESERVE_OPFILTER != 0,
                }
            }
            IRP_MJ_READ => Access::Read,
            IRP_MJ_FLUSH_BUFFERS => Access::Flush,
            IRP_MJ_WRITE => Access::Write,
            IRP_MJ_LOCK_CONTROL => Access::ByteRangeLock,
            IRP_MJ_FILE_SYSTEM_CONTROL if long(0x18) == FSCTL_SET_ZERO_DATA => Access::Write,
            IRP_MJ_SET_INFORMATION => match long(0x10) {
                // Rename, link and short name, also in their extended forms.
                10 | 11 | 40 | 65 | 72 => Access::Rename,
                // End of file, except where the cache only tells how far the data is valid.
                20 if stack.add(0x21).read() == 0 => Access::Write,
                // Allocation and valid data length.
                19 | 39 => Access::Write,
                _ => return None,
            },
            _ => return None,
        };
        Some(Self { access, may_go_on })
    }
}

/// `REQUEST_OPLOCK_INPUT_BUFFER`, the newer way to ask, by what the holder may cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CachingRequest {
    level: u32,
    flags: u32,
}

impl CachingRequest {
    pub const BYTES: u32 = 12;
    const CACHE_WRITE: u32 = 4;
    const FLAG_REQUEST: u32 = 1;

    pub unsafe fn at(buffer: *const u8) -> Self {
        let long = |offset| buffer.add(offset).cast::<u32>().read_unaligned();
        Self {
            level: long(4),
            flags: long(8),
        }
    }

    /// Whether this asks for a lock, not answers a break.
    pub const fn asks(self) -> bool {
        self.flags & Self::FLAG_REQUEST != 0
    }

    /// Whether others could hold the same lock.
    pub const fn is_shared(self) -> bool {
        self.asks() && self.level != 0 && self.level & Self::CACHE_WRITE == 0
    }
}

const fn replaces(disposition: u32) -> bool {
    matches!(
        disposition,
        FILE_SUPERSEDE | FILE_OVERWRITE | FILE_OVERWRITE_IF
    )
}

/// A level 2 lock, or a request that waits for a break.
#[repr(C)]
pub struct Entry {
    links: ListEntry,
    pub irp: u64,
    pub file: u64,
    /// For a waiting request: level 2 locks end too before it goes on.
    pub breaks_level_2: bool,
    /// The break it waited for is over.
    released: bool,
    /// The driver knows that its request waits, so it may go on.
    pub armed: bool,
    /// The driver's routine for a waiting request and its argument.
    pub routine: u64,
    pub context: u64,
    /// `IoStatus.Information`, which leads the cancel routine here meanwhile.
    pub information: u64,
}

impl Entry {
    pub const fn new(irp: u64, file: u64) -> Self {
        Self {
            links: ListEntry::UNLINKED,
            irp,
            file,
            breaks_level_2: false,
            released: false,
            armed: false,
            routine: 0,
            context: 0,
            information: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Free,
    Granted,
    /// The holder was told and has not answered.
    Breaking(Left),
    /// The holder answered that it closes the file.
    Closing,
}

#[repr(C)]
pub struct State {
    phase: Phase,
    kind: Kind,
    /// The holder's open and its request. The request is gone once the lock breaks.
    file: u64,
    irp: u64,
    level_2: ListEntry,
    waiting: ListEntry,
}

/// What a request has to do before it goes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    Proceed,
    /// End all level 2 locks and go on.
    EndLevel2,
    /// Wait for the holder. A request that comes with it is the holder's, to be completed with
    /// what is left once the caller's own one is armed.
    Wait(Option<(u64, Left)>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Acknowledged {
    /// The caller has no break to answer.
    Invalid,
    /// The acknowledgement is now the request of a level 2 lock.
    Level2,
    Done,
}

impl State {
    pub unsafe fn initialize(this: *mut Self) {
        this.write(Self {
            phase: Phase::Free,
            kind: Kind::Level1,
            file: 0,
            irp: 0,
            level_2: ListEntry::UNLINKED,
            waiting: ListEntry::UNLINKED,
        });
        ListEntry::initialize_head(&raw mut (*this).level_2);
        ListEntry::initialize_head(&raw mut (*this).waiting);
    }

    /// Grant a lock that nobody else can have. The caller then ends the level 2 locks.
    pub unsafe fn request(this: *mut Self, kind: Kind, irp: u64, file: u64) -> bool {
        if (*this).phase != Phase::Free {
            return false;
        }
        (*this).phase = Phase::Granted;
        ((*this).kind, (*this).irp, (*this).file) = (kind, irp, file);
        true
    }

    /// Grant a level 2 lock. The entry is in no list when this is refused.
    pub unsafe fn request_level_2(this: *mut Self, entry: *mut Entry) -> bool {
        if (*this).phase != Phase::Free {
            return false;
        }
        ListEntry::insert_tail(&raw mut (*this).level_2, entry.cast());
        true
    }

    /// `claim` takes the holder's request from whoever may cancel it. If that is under way, the
    /// lock ends without this caller, which still waits for it.
    pub unsafe fn check(
        this: *mut Self,
        access: Access,
        file: u64,
        claim: impl FnOnce(u64) -> bool,
    ) -> Check {
        if (*this).phase == Phase::Free {
            let ends = access.breaks_level_2() && !ListEntry::is_empty(&raw const (*this).level_2);
            return if ends {
                Check::EndLevel2
            } else {
                Check::Proceed
            };
        }
        let left = access.breaks((*this).kind);
        let Some(left) = left.filter(|_| file != (*this).file) else {
            return Check::Proceed;
        };
        if (*this).phase != Phase::Granted || !claim((*this).irp) {
            return Check::Wait(None);
        }
        // A filter lock has no level 2 to fall back to.
        let left = if (*this).kind == Kind::Filter {
            Left::Nothing
        } else {
            left
        };
        (*this).phase = Phase::Breaking(left);
        Check::Wait(Some((core::mem::take(&mut (*this).irp), left)))
    }

    /// Queue a request in the same step as the [`Self::check`] that asked for it. Otherwise the
    /// holder could answer before anybody waits.
    pub unsafe fn wait(this: *mut Self, entry: *mut Entry) {
        ListEntry::insert_tail(&raw mut (*this).waiting, entry.cast());
    }

    pub unsafe fn is_breaking(this: *const Self) -> bool {
        matches!((*this).phase, Phase::Breaking(_) | Phase::Closing)
    }

    /// Answer a break. `entry` keeps the answer's own request if a level 2 lock remains.
    pub unsafe fn acknowledge(this: *mut Self, file: u64, entry: *mut Entry) -> Acknowledged {
        let Phase::Breaking(left) = (*this).phase else {
            return Acknowledged::Invalid;
        };
        if (*this).file != file {
            return Acknowledged::Invalid;
        }
        Self::free(this);
        if left == Left::Level2 && !entry.is_null() {
            ListEntry::insert_tail(&raw mut (*this).level_2, entry.cast());
            Acknowledged::Level2
        } else {
            Acknowledged::Done
        }
    }

    /// Answer a break by closing the file soon. Nobody goes on before that, except after a
    /// level 1 lock, which ends here.
    pub unsafe fn acknowledge_closing(this: *mut Self, file: u64) -> Acknowledged {
        if !matches!((*this).phase, Phase::Breaking(_)) || (*this).file != file {
            return Acknowledged::Invalid;
        }
        if (*this).kind == Kind::Level1 {
            Self::free(this);
        } else {
            (*this).phase = Phase::Closing;
        }
        Acknowledged::Done
    }

    unsafe fn free(this: *mut Self) {
        ((*this).phase, (*this).file, (*this).irp) = (Phase::Free, 0, 0);
        ListEntry::find(&raw const (*this).waiting, |entry| {
            (*entry.cast::<Entry>()).released = true;
            false
        });
    }

    /// The holder's open goes away. Returns its request if that is still open.
    pub unsafe fn close(
        this: *mut Self,
        file: u64,
        claim: impl FnOnce(u64) -> bool,
    ) -> Option<u64> {
        if (*this).phase == Phase::Free || (*this).file != file {
            return None;
        }
        Self::end(this, claim)
    }

    /// End the exclusive lock, whoever holds it.
    pub unsafe fn end(this: *mut Self, claim: impl FnOnce(u64) -> bool) -> Option<u64> {
        let irp = (*this).irp;
        if irp != 0 && !claim(irp) {
            return None; // Its cancel routine ends the lock.
        }
        Self::free(this);
        (irp != 0).then_some(irp)
    }

    /// The holder's request was cancelled. False if this is not it.
    pub unsafe fn cancelled(this: *mut Self, irp: u64) -> bool {
        let is = (*this).phase == Phase::Granted && (*this).irp == irp;
        if is {
            Self::free(this);
        }
        is
    }

    /// Take a level 2 lock; `is` also claims its request.
    pub unsafe fn take_level_2(
        this: *mut Self,
        mut is: impl FnMut(&Entry) -> bool,
    ) -> Option<*mut Entry> {
        Self::take(&raw const (*this).level_2, |entry| is(&*entry))
    }

    /// Take a waiting request, whether its break is over or not.
    pub unsafe fn take_waiting(
        this: *mut Self,
        mut is: impl FnMut(&Entry) -> bool,
    ) -> Option<*mut Entry> {
        Self::take(&raw const (*this).waiting, |entry| is(&*entry))
    }

    /// Take the oldest armed request whose break is over.
    pub unsafe fn take_released(
        this: *mut Self,
        mut claim: impl FnMut(&Entry) -> bool,
    ) -> Option<*mut Entry> {
        Self::take(&raw const (*this).waiting, |entry| {
            (*entry).released && (*entry).armed && claim(&*entry)
        })
    }

    unsafe fn take(
        head: *const ListEntry,
        mut is: impl FnMut(*mut Entry) -> bool,
    ) -> Option<*mut Entry> {
        let entry = ListEntry::find(head, |entry| is(entry.cast()))?;
        ListEntry::remove(entry);
        Some(entry.cast())
    }

    /// Whether anything still refers to this block.
    pub unsafe fn is_idle(this: *const Self) -> bool {
        (*this).phase == Phase::Free
            && ListEntry::is_empty(&raw const (*this).level_2)
            && ListEntry::is_empty(&raw const (*this).waiting)
    }

    /// Whether cached reads and writes may bypass the checks.
    pub unsafe fn is_fast_io_possible(this: *const Self) -> bool {
        match (*this).phase {
            Phase::Free => ListEntry::is_empty(&raw const (*this).level_2),
            Phase::Granted => true,
            Phase::Breaking(_) | Phase::Closing => false,
        }
    }

    /// Whether the holder may close the file when asked, so a sharing violation can go away.
    pub unsafe fn is_batch(this: *const Self) -> bool {
        (*this).phase != Phase::Free && (*this).kind != Kind::Level1
    }
}

#[cfg(test)]
#[path = "oplock_tests.rs"]
mod tests;
