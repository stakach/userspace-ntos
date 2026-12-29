//! The `ERESOURCE` rules on the native structure alone, for a driver that shares nothing else
//! between its threads.
//!
//! Every method needs the resource's spin lock. None of them allocates or blocks: they say what
//! the caller must do after it drops the lock. A release hands ownership to the waiters it wakes,
//! so a woken thread never has to compete for the resource again.

use super::{
    eresource_layout as layout, owner_entry_layout, NativeOwnerEntry, OWNER_COUNT_MASK,
    RESOURCE_OWNED_EXCLUSIVE,
};

const OWNER_ENTRY_BYTES: usize = owner_entry_layout::SIZE_OF;
/// Stands for the thread an exclusive hand-over is waking.
const HANDED_OVER: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// `ExAcquireResourceExclusiveLite`
    Exclusive,
    /// `ExAcquireResourceSharedLite`: a new sharer queues behind waiting exclusive callers.
    Shared,
    /// `ExAcquireSharedStarveExclusive`: passes waiting exclusive callers.
    SharedStarveExclusive,
    /// `ExAcquireSharedWaitForExclusive`: without `Wait`, even a thread that already shares the
    /// resource is refused while an exclusive caller waits.
    SharedWaitForExclusive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attempt {
    Acquired,
    /// Not available, and the caller will not wait.
    Refused,
    /// Queued. Wait on the shared semaphore; the resource is owned when the wait ends.
    WaitShared,
    /// Queued. Wait on the exclusive Event, then call [`NativeResource::finish_exclusive`].
    WaitExclusive,
    /// Install an owner table of this many bytes and ask again.
    NeedOwnerTable(usize),
    /// Install the wait objects and ask again.
    NeedWaitObjects,
}

/// Whom to wake after the lock is dropped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wake {
    /// Count to release on the shared semaphore.
    pub shared: u32,
    /// Whether to set the exclusive Event.
    pub exclusive: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotOwned;

/// A native `ERESOURCE` whose spin lock the caller holds.
pub struct NativeResource(*mut u8);

impl NativeResource {
    /// Zero and link a new resource, or one whose memory is reused.
    ///
    /// # Safety
    /// `resource` must be valid for [`layout::SIZE_OF`] writes and used by no other thread.
    pub unsafe fn initialize(resource: *mut u8) {
        core::ptr::write_bytes(resource, 0, layout::SIZE_OF);
        let this = Self(resource);
        for link in [0, 8] {
            this.write(layout::SYSTEM_RESOURCES_LIST + link, resource as u64);
        }
    }

    /// # Safety
    /// `resource` must be an initialized `ERESOURCE`. The caller must hold its spin lock for as
    /// long as it uses the result.
    pub unsafe fn locked(resource: *mut u8) -> Self {
        Self(resource)
    }

    unsafe fn read<T: Copy>(&self, offset: usize) -> T {
        core::ptr::read_unaligned(self.0.add(offset) as *const T)
    }

    unsafe fn write<T>(&self, offset: usize, value: T) {
        core::ptr::write_unaligned(self.0.add(offset) as *mut T, value)
    }

    fn embedded(&self) -> *mut NativeOwnerEntry {
        unsafe { self.0.add(layout::OWNER_ENTRY) as *mut NativeOwnerEntry }
    }

    unsafe fn active_entries(&self) -> u32 {
        self.read(layout::ACTIVE_ENTRIES)
    }

    unsafe fn set_active(&self, entries: u32) {
        self.write(layout::ACTIVE_ENTRIES, entries);
        self.write(layout::ACTIVE_COUNT, i16::from(entries != 0));
    }

    unsafe fn exclusive(&self) -> bool {
        self.read::<u16>(layout::FLAG) & RESOURCE_OWNED_EXCLUSIVE != 0
    }

    unsafe fn set_exclusive(&self, exclusive: bool) {
        let flags = self.read::<u16>(layout::FLAG) & !RESOURCE_OWNED_EXCLUSIVE;
        let owned = if exclusive { RESOURCE_OWNED_EXCLUSIVE } else { 0 };
        self.write(layout::FLAG, flags | owned);
    }

    /// `ExGetSharedWaiterCount`
    pub unsafe fn shared_waiters(&self) -> u32 {
        self.read(layout::NUMBER_OF_SHARED_WAITERS)
    }

    /// `ExGetExclusiveWaiterCount`
    pub unsafe fn exclusive_waiters(&self) -> u32 {
        self.read(layout::NUMBER_OF_EXCLUSIVE_WAITERS)
    }

    /// The owner table's entries, without its header entry.
    unsafe fn table(&self) -> impl Iterator<Item = *mut NativeOwnerEntry> {
        let table: *mut NativeOwnerEntry = self.read(layout::OWNER_TABLE);
        let entries = if table.is_null() { 0 } else { (*table).owner_count_or_table_size };
        (1..entries as usize).map(move |index| table.add(index))
    }

    unsafe fn entry_of(&self, thread: u64) -> Option<*mut NativeOwnerEntry> {
        core::iter::once(self.embedded())
            .chain(self.table())
            .find(|&entry| (*entry).owner_thread == thread)
    }

    /// Record `thread` as an owner. An exclusive hand-over writes the embedded entry, so a
    /// queued sharer must not sit there.
    unsafe fn add_owner(&self, thread: u64, embedded: bool) -> Result<(), Attempt> {
        let entry = embedded
            .then(|| self.embedded())
            .into_iter()
            .chain(self.table())
            .find(|&entry| (*entry).owner_thread == 0);
        let Some(entry) = entry else {
            let used = self.table().count() + 1;
            return Err(Attempt::NeedOwnerTable((used + 4) * OWNER_ENTRY_BYTES));
        };
        *entry = NativeOwnerEntry {
            owner_thread: thread,
            owner_count_or_table_size: 1,
            reserved: 0,
        };
        Ok(())
    }

    /// Ask for the resource. The answer may be to supply memory and ask again.
    pub unsafe fn request(&self, thread: u64, request: Request, wait: bool) -> Attempt {
        let shares = request != Request::Exclusive;
        if self.active_entries() == 0 {
            *self.embedded() = NativeOwnerEntry {
                owner_thread: thread,
                owner_count_or_table_size: 1,
                reserved: 0,
            };
            self.set_exclusive(!shares);
            self.set_active(1);
            return Attempt::Acquired;
        }
        let exclusive = self.exclusive();
        let behind = self.exclusive_waiters() != 0 && request != Request::SharedStarveExclusive;
        if exclusive || shares {
            if let Some(entry) = self.entry_of(thread) {
                if !exclusive && behind && !wait && request == Request::SharedWaitForExclusive {
                    return Attempt::Refused;
                }
                let count = (*entry).owner_count_or_table_size;
                assert!(count < OWNER_COUNT_MASK, "ERESOURCE recursion overflow");
                (*entry).owner_count_or_table_size = count + 1;
                return Attempt::Acquired;
            }
        }
        if shares && !exclusive && !behind {
            if let Err(need) = self.add_owner(thread, true) {
                return need;
            }
            self.set_active(self.active_entries() + 1);
            return Attempt::Acquired;
        }
        if !wait {
            return Attempt::Refused;
        }
        if self.read::<u64>(layout::SHARED_WAITERS) == 0 {
            return Attempt::NeedWaitObjects;
        }
        if shares {
            if let Err(need) = self.add_owner(thread, false) {
                return need;
            }
        }
        let (counter, attempt) = if shares {
            (layout::NUMBER_OF_SHARED_WAITERS, Attempt::WaitShared)
        } else {
            (layout::NUMBER_OF_EXCLUSIVE_WAITERS, Attempt::WaitExclusive)
        };
        self.write(counter, self.read::<u32>(counter) + 1);
        self.write(
            layout::CONTENTION_COUNT,
            self.read::<u32>(layout::CONTENTION_COUNT).wrapping_add(1),
        );
        attempt
    }

    /// The woken exclusive waiter names itself as the owner.
    pub unsafe fn finish_exclusive(&self, thread: u64) {
        debug_assert_eq!((*self.embedded()).owner_thread, HANDED_OVER);
        (*self.embedded()).owner_thread = thread;
    }

    /// Give up one acquisition of `thread`, which need not be the caller.
    pub unsafe fn release(&self, thread: u64) -> Result<Wake, NotOwned> {
        let entry = self.entry_of(thread).filter(|_| thread != 0).ok_or(NotOwned)?;
        (*entry).owner_count_or_table_size -= 1;
        if (*entry).owner_count_or_table_size != 0 {
            return Ok(Wake::default());
        }
        (*entry).owner_thread = 0;
        let was_exclusive = self.exclusive();
        self.set_active(self.active_entries() - 1);
        if self.active_entries() != 0 {
            return Ok(Wake::default());
        }
        self.set_exclusive(false);
        // Turns alternate: sharers follow an exclusive owner, an exclusive owner follows sharers.
        if was_exclusive || self.exclusive_waiters() == 0 {
            let shared = self.admit_sharers();
            if shared != 0 {
                return Ok(Wake { shared, exclusive: false });
            }
        }
        let waiting = self.exclusive_waiters();
        if waiting == 0 {
            return Ok(Wake::default());
        }
        self.write(layout::NUMBER_OF_EXCLUSIVE_WAITERS, waiting - 1);
        *self.embedded() = NativeOwnerEntry {
            owner_thread: HANDED_OVER,
            owner_count_or_table_size: 1,
            reserved: 0,
        };
        self.set_exclusive(true);
        self.set_active(1);
        Ok(Wake { shared: 0, exclusive: true })
    }

    /// `ExConvertExclusiveToSharedLite`: keep sharing, and let every waiting sharer in.
    pub unsafe fn convert_to_shared(&self, thread: u64) -> Result<Wake, NotOwned> {
        if !self.is_exclusive(thread) {
            return Err(NotOwned);
        }
        self.set_exclusive(false);
        Ok(Wake { shared: self.admit_sharers(), exclusive: false })
    }

    /// `ExSetResourceOwnerPointer`: what `thread` holds belongs to `owner` from now on. Another
    /// thread can release it under that name.
    pub unsafe fn set_owner(&self, thread: u64, owner: u64) -> Result<(), NotOwned> {
        let held = self.entry_of(thread).filter(|_| thread != 0).ok_or(NotOwned)?;
        match self.entry_of(owner).filter(|&entry| entry != held) {
            Some(shared) => {
                let count = (*held).owner_count_or_table_size;
                (*shared).owner_count_or_table_size += count;
                (*held).owner_thread = 0;
                self.set_active(self.active_entries() - 1);
            }
            None => (*held).owner_thread = owner,
        }
        Ok(())
    }

    unsafe fn admit_sharers(&self) -> u32 {
        let waiting = self.shared_waiters();
        self.write(layout::NUMBER_OF_SHARED_WAITERS, 0u32);
        self.set_active(self.active_entries() + waiting);
        waiting
    }

    /// `ExIsResourceAcquiredExclusiveLite`
    pub unsafe fn is_exclusive(&self, thread: u64) -> bool {
        self.exclusive() && (*self.embedded()).owner_thread == thread
    }

    /// `ExIsResourceAcquiredSharedLite`: how often `thread` holds it, in either mode.
    pub unsafe fn held_count(&self, thread: u64) -> u32 {
        self.entry_of(thread)
            .map_or(0, |entry| (*entry).owner_count_or_table_size)
    }

    /// Replace the owner table with a larger one. Returns the block to free: the old table, or
    /// `table` itself when another thread installed one as large.
    ///
    /// # Safety
    /// `table` must be valid for `bytes` writes until it is returned.
    pub unsafe fn install_owner_table(&self, table: *mut u8, bytes: usize) -> *mut u8 {
        let old: *mut NativeOwnerEntry = self.read(layout::OWNER_TABLE);
        let old_entries = if old.is_null() { 0 } else { (*old).owner_count_or_table_size as usize };
        let entries = bytes / OWNER_ENTRY_BYTES;
        if entries <= old_entries {
            return table;
        }
        let table = table as *mut NativeOwnerEntry;
        core::ptr::write_bytes(table, 0, entries);
        if old_entries > 1 {
            core::ptr::copy_nonoverlapping(old.add(1), table.add(1), old_entries - 1);
        }
        (*table).owner_count_or_table_size = entries as u32;
        self.write(layout::OWNER_TABLE, table);
        old as *mut u8
    }

    /// Install the shared semaphore and exclusive Event. False when another thread already did.
    pub unsafe fn install_wait_objects(&self, semaphore: u64, event: u64) -> bool {
        if self.read::<u64>(layout::SHARED_WAITERS) != 0 {
            return false;
        }
        self.write(layout::SHARED_WAITERS, semaphore);
        self.write(layout::EXCLUSIVE_WAITERS, event);
        true
    }

    /// The shared semaphore and the exclusive Event.
    pub unsafe fn wait_objects(&self) -> (u64, u64) {
        (self.read(layout::SHARED_WAITERS), self.read(layout::EXCLUSIVE_WAITERS))
    }

    /// `ExDeleteResourceLite`: forget everything and return the owner table and the semaphore for
    /// the caller to free.
    pub unsafe fn delete(&self) -> (*mut u8, u64) {
        let owned = (self.read(layout::OWNER_TABLE), self.read(layout::SHARED_WAITERS));
        let spin_lock: u64 = self.read(layout::SPIN_LOCK);
        Self::initialize(self.0);
        self.write(layout::SPIN_LOCK, spin_lock);
        owned
    }
}

#[cfg(test)]
#[path = "native_resource_tests.rs"]
mod tests;
