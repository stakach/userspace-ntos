//! Native x64 `ERESOURCE`, critical-region, and `FAST_MUTEX` mechanics.
//!
//! Hosted kernel personalities share the ownership rules here and provide only current-thread
//! identity plus blocking/wake transport. An acquire that cannot complete immediately returns
//! [`AcquireResult::WouldBlock`]; callers must park through their real dispatcher rather than
//! reporting success before ownership has transferred.

use alloc::vec::Vec;

mod fast_mutex_wait;
mod guarded_mutex;
pub mod native_resource;
pub use fast_mutex_wait::{FastMutexWaitAdmission, FastMutexWaitStore, FastMutexWaitTicket};
pub use guarded_mutex::{guarded_mutex_layout, GuardedMutexStore, GuardedMutexWaitAdmission,
    GuardedMutexWaitTicket};

/// Native x64 `ERESOURCE` offsets (NT 5.x / ReactOS ABI).
pub mod eresource_layout {
    pub const SYSTEM_RESOURCES_LIST: usize = 0x00;
    pub const OWNER_TABLE: usize = 0x10;
    pub const ACTIVE_COUNT: usize = 0x18;
    pub const FLAG: usize = 0x1a;
    pub const SHARED_WAITERS: usize = 0x20;
    pub const EXCLUSIVE_WAITERS: usize = 0x28;
    pub const OWNER_ENTRY: usize = 0x30;
    pub const ACTIVE_ENTRIES: usize = 0x40;
    pub const CONTENTION_COUNT: usize = 0x44;
    pub const NUMBER_OF_SHARED_WAITERS: usize = 0x48;
    pub const NUMBER_OF_EXCLUSIVE_WAITERS: usize = 0x4c;
    pub const RESERVED2: usize = 0x50;
    pub const ADDRESS: usize = 0x58;
    pub const SPIN_LOCK: usize = 0x60;
    pub const SIZE_OF: usize = 0x68;
}

/// Native x64 `OWNER_ENTRY` offsets.
pub mod owner_entry_layout {
    pub const OWNER_THREAD: usize = 0x00;
    pub const OWNER_COUNT_OR_TABLE_SIZE: usize = 0x08;
    pub const SIZE_OF: usize = 0x10;
}

/// Native x64 `FAST_MUTEX` offsets.
pub mod fast_mutex_layout {
    pub const COUNT: usize = 0x00;
    pub const OWNER: usize = 0x08;
    pub const CONTENTION: usize = 0x10;
    pub const EVENT: usize = 0x18;
    pub const OLD_IRQL: usize = 0x30;
    pub const SIZE_OF: usize = 0x38;
}

/// Native x64 `KTHREAD` fields used by critical/guarded regions.
pub mod kthread_layout {
    pub const KERNEL_APC_DISABLE: usize = 0x1b4;
    pub const SPECIAL_APC_DISABLE: usize = 0x1b6;
}

pub const RESOURCE_OWNED_EXCLUSIVE: u16 = 0x0080;
const OWNER_COUNT_MASK: u32 = 0x3fff_ffff;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutiveSyncError {
    InvalidAddress,
    InvalidOwner,
    NotInitialized,
    ResourceBusy,
    NotOwned,
    RecursionOverflow,
    AllocationFailed,
    ApcDisableOverflow,
    ApcDisableUnderflow,
    FastMutexCorrupt,
    FastMutexRecursiveAcquire,
    GuardedMutexRecursiveAcquire,
    BlockingWaitRequired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceMode {
    Shared,
    Exclusive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcquireResult {
    Acquired,
    WouldBlock,
}

/// Bounded read-only ownership view for diagnosing a rejected native acquire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceOwnershipSnapshot {
    pub exclusive: bool,
    pub owner_count: usize,
    pub owners: [(u64, u32); 4],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct NativeOwnerEntry {
    owner_thread: u64,
    owner_count_or_table_size: u32,
    reserved: u32,
}

const _: () = assert!(core::mem::size_of::<NativeOwnerEntry>() == owner_entry_layout::SIZE_OF);

#[derive(Clone, Copy, Debug)]
struct ResourceOwner {
    thread: u64,
    recursion: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceWaitTicket(u64);

impl ResourceWaitTicket {
    /// Diagnostic identity of this admission within the resource store.
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceWaitAdmission {
    Acquired,
    Queued(ResourceWaitTicket),
}

struct ResourceWaiter {
    ticket: ResourceWaitTicket,
    thread: u64,
    event: u64,
    mode: ResourceMode,
    granted: bool,
}

struct ExecutiveResource {
    address: u64,
    exclusive: bool,
    owners: Vec<ResourceOwner>,
    waiters: Vec<ResourceWaiter>,
    /// Entry zero is the native table header; actual secondary owners start at entry one.
    owner_table: Vec<NativeOwnerEntry>,
    #[cfg(test)]
    fail_next_owner_table_growth: bool,
    contention_count: u32,
    shared_waiters: u32,
    exclusive_waiters: u32,
}

impl ExecutiveResource {
    fn is_active(&self) -> bool {
        !self.owners.is_empty()
    }

    fn owner_index(&self, thread: u64) -> Option<usize> {
        self.owners.iter().position(|owner| owner.thread == thread)
    }

    fn ensure_owner_table_for(&mut self, owner_count: usize) -> Result<(), ExecutiveSyncError> {
        if owner_count <= 1 {
            return Ok(());
        }
        let required_owner_slots = owner_count - 1;
        let mut table_size = self.owner_table.len().max(3);
        while table_size.saturating_sub(1) < required_owner_slots {
            table_size = table_size
                .checked_add(4)
                .ok_or(ExecutiveSyncError::AllocationFailed)?;
        }
        if self.owner_table.len() < table_size {
            #[cfg(test)]
            if core::mem::take(&mut self.fail_next_owner_table_growth) {
                return Err(ExecutiveSyncError::AllocationFailed);
            }
            self.owner_table
                .try_reserve_exact(table_size - self.owner_table.len())
                .map_err(|_| ExecutiveSyncError::AllocationFailed)?;
            self.owner_table
                .resize(table_size, NativeOwnerEntry::default());
        }
        Ok(())
    }

    unsafe fn project_native(&mut self) {
        // Every path that adds an owner reserves the table before committing the owner.
        debug_assert!(self.owners.len() <= 1 || self.owner_table.len() >= self.owners.len());
        let resource = self.address as *mut u8;

        let mut flags =
            core::ptr::read_unaligned(resource.add(eresource_layout::FLAG) as *const u16);
        if self.exclusive {
            flags |= RESOURCE_OWNED_EXCLUSIVE;
        } else {
            flags &= !RESOURCE_OWNED_EXCLUSIVE;
        }
        core::ptr::write_unaligned(resource.add(eresource_layout::FLAG) as *mut u16, flags);
        core::ptr::write_unaligned(
            resource.add(eresource_layout::ACTIVE_COUNT) as *mut i16,
            if self.is_active() { 1 } else { 0 },
        );
        core::ptr::write_unaligned(
            resource.add(eresource_layout::ACTIVE_ENTRIES) as *mut u32,
            self.owners.len() as u32,
        );
        core::ptr::write_unaligned(
            resource.add(eresource_layout::CONTENTION_COUNT) as *mut u32,
            self.contention_count,
        );
        core::ptr::write_unaligned(
            resource.add(eresource_layout::NUMBER_OF_SHARED_WAITERS) as *mut u32,
            self.shared_waiters,
        );
        core::ptr::write_unaligned(
            resource.add(eresource_layout::NUMBER_OF_EXCLUSIVE_WAITERS) as *mut u32,
            self.exclusive_waiters,
        );

        let embedded = self.owners.first().copied().unwrap_or(ResourceOwner {
            thread: 0,
            recursion: 0,
        });
        core::ptr::write_unaligned(
            resource.add(eresource_layout::OWNER_ENTRY + owner_entry_layout::OWNER_THREAD)
                as *mut u64,
            embedded.thread,
        );
        core::ptr::write_unaligned(
            resource
                .add(eresource_layout::OWNER_ENTRY + owner_entry_layout::OWNER_COUNT_OR_TABLE_SIZE)
                as *mut u32,
            embedded.recursion & OWNER_COUNT_MASK,
        );

        if !self.owner_table.is_empty() {
            self.owner_table.fill(NativeOwnerEntry::default());
            self.owner_table[0].owner_count_or_table_size = self.owner_table.len() as u32;
            for (entry, owner) in self.owner_table[1..]
                .iter_mut()
                .zip(self.owners.iter().skip(1))
            {
                entry.owner_thread = owner.thread;
                entry.owner_count_or_table_size = owner.recursion & OWNER_COUNT_MASK;
            }
        }
        let owner_table = if self.owner_table.is_empty() {
            0
        } else {
            self.owner_table.as_mut_ptr() as u64
        };
        core::ptr::write_unaligned(
            resource.add(eresource_layout::OWNER_TABLE) as *mut u64,
            owner_table,
        );
    }
}

#[derive(Default)]
pub struct ExecutiveResourceStore {
    resources: Vec<ExecutiveResource>,
    next_wait_ticket: u64,
}

impl ExecutiveResourceStore {
    pub const fn new() -> Self {
        Self {
            resources: Vec::new(),
            next_wait_ticket: 1,
        }
    }

    fn index_of(&self, address: u64) -> Option<usize> {
        self.resources
            .iter()
            .position(|resource| resource.address == address)
    }

    pub fn ownership_snapshot(&self, address: u64) -> Option<ResourceOwnershipSnapshot> {
        let state = &self.resources[self.index_of(address)?];
        let mut owners = [(0, 0); 4];
        for (slot, owner) in owners.iter_mut().zip(state.owners.iter()) {
            *slot = (owner.thread, owner.recursion);
        }
        Some(ResourceOwnershipSnapshot {
            exclusive: state.exclusive,
            owner_count: state.owners.len(),
            owners,
        })
    }

    /// Initializes caller-owned native `ERESOURCE` storage and registers its ownership state.
    ///
    /// # Safety
    /// `resource` must be aligned and writable for [`eresource_layout::SIZE_OF`] bytes for the
    /// lifetime of this store entry.
    pub unsafe fn initialize(&mut self, resource: *mut u8) -> Result<(), ExecutiveSyncError> {
        if resource.is_null() || (resource as usize & 7) != 0 {
            return Err(ExecutiveSyncError::InvalidAddress);
        }
        let address = resource as u64;
        let index = if let Some(index) = self.index_of(address) {
            if self.resources[index].is_active() || !self.resources[index].waiters.is_empty() {
                return Err(ExecutiveSyncError::ResourceBusy);
            }
            index
        } else {
            self.resources
                .try_reserve(1)
                .map_err(|_| ExecutiveSyncError::AllocationFailed)?;
            self.resources.push(ExecutiveResource {
                address,
                exclusive: false,
                owners: Vec::new(),
                waiters: Vec::new(),
                owner_table: Vec::new(),
                #[cfg(test)]
                fail_next_owner_table_growth: false,
                contention_count: 0,
                shared_waiters: 0,
                exclusive_waiters: 0,
            });
            self.resources.len() - 1
        };

        core::ptr::write_bytes(resource, 0, eresource_layout::SIZE_OF);
        let list_head = resource.add(eresource_layout::SYSTEM_RESOURCES_LIST) as u64;
        core::ptr::write_unaligned(resource as *mut u64, list_head);
        core::ptr::write_unaligned(resource.add(8) as *mut u64, list_head);
        let state = &mut self.resources[index];
        state.exclusive = false;
        state.owners.clear();
        state.waiters.clear();
        state.owner_table.clear();
        #[cfg(test)]
        { state.fail_next_owner_table_growth = false; }
        state.contention_count = 0;
        state.shared_waiters = 0;
        state.exclusive_waiters = 0;
        state.project_native();
        Ok(())
    }

    /// Deletes an idle resource. An owned resource is rejected instead of silently discarding
    /// ownership.
    ///
    /// # Safety
    /// `resource` must still refer to the registered native storage.
    pub unsafe fn delete(&mut self, resource: *mut u8) -> Result<(), ExecutiveSyncError> {
        if resource.is_null() {
            return Err(ExecutiveSyncError::InvalidAddress);
        }
        let index = self
            .index_of(resource as u64)
            .ok_or(ExecutiveSyncError::NotInitialized)?;
        if self.resources[index].is_active()
            || self.resources[index].shared_waiters != 0
            || self.resources[index].exclusive_waiters != 0
            || !self.resources[index].waiters.is_empty()
        {
            return Err(ExecutiveSyncError::ResourceBusy);
        }
        core::ptr::write_unaligned(resource.add(eresource_layout::OWNER_TABLE) as *mut u64, 0);
        self.resources.swap_remove(index);
        Ok(())
    }

    /// Attempts to acquire a resource. `WouldBlock` never grants or records ownership.
    ///
    /// # Safety
    /// `resource` must refer to registered native storage.
    pub unsafe fn acquire(
        &mut self,
        resource: *mut u8,
        thread: u64,
        mode: ResourceMode,
    ) -> Result<AcquireResult, ExecutiveSyncError> {
        if resource.is_null() {
            return Err(ExecutiveSyncError::InvalidAddress);
        }
        if thread == 0 {
            return Err(ExecutiveSyncError::InvalidOwner);
        }
        let index = self
            .index_of(resource as u64)
            .ok_or(ExecutiveSyncError::NotInitialized)?;
        let state = &mut self.resources[index];

        if let Some(owner_index) = state.owner_index(thread) {
            if mode == ResourceMode::Exclusive && !state.exclusive {
                return Ok(AcquireResult::WouldBlock);
            }
            let recursion = state.owners[owner_index]
                .recursion
                .checked_add(1)
                .filter(|count| *count <= OWNER_COUNT_MASK)
                .ok_or(ExecutiveSyncError::RecursionOverflow)?;
            state.owners[owner_index].recursion = recursion;
            state.project_native();
            return Ok(AcquireResult::Acquired);
        }

        if state.exclusive || (mode == ResourceMode::Exclusive && state.is_active()) {
            return Ok(AcquireResult::WouldBlock);
        }

        state
            .owners
            .try_reserve(1)
            .map_err(|_| ExecutiveSyncError::AllocationFailed)?;
        // This is the final fallible step: growth may relocate the table pointer already
        // published in native ERESOURCE storage, so commit and reproject immediately after it.
        state.ensure_owner_table_for(state.owners.len() + 1)?;
        state.owners.push(ResourceOwner {
            thread,
            recursion: 1,
        });
        state.exclusive = mode == ResourceMode::Exclusive;
        state.project_native();
        Ok(AcquireResult::Acquired)
    }

    /// Recheck ownership after the caller has published an Event, then acquire or queue.
    /// No provider call may occur between this check and ticket insertion.
    pub unsafe fn begin_wait(
        &mut self,
        resource: *mut u8,
        thread: u64,
        mode: ResourceMode,
        event: u64,
    ) -> Result<ResourceWaitAdmission, ExecutiveSyncError> {
        if event == 0 { return Err(ExecutiveSyncError::InvalidAddress); }
        match self.acquire(resource, thread, mode)? {
            AcquireResult::Acquired => return Ok(ResourceWaitAdmission::Acquired),
            AcquireResult::WouldBlock => {}
        }
        let index = self.index_of(resource as u64).ok_or(ExecutiveSyncError::NotInitialized)?;
        let state = &mut self.resources[index];
        if state.owner_index(thread).is_some() {
            return Err(ExecutiveSyncError::InvalidOwner);
        }
        if state.waiters.iter().any(|waiter| waiter.thread == thread) {
            return Err(ExecutiveSyncError::InvalidOwner);
        }
        let next_count = match mode {
            ResourceMode::Shared => state.shared_waiters.checked_add(1),
            ResourceMode::Exclusive => state.exclusive_waiters.checked_add(1),
        }.ok_or(ExecutiveSyncError::AllocationFailed)?;
        state.waiters.try_reserve(1).map_err(|_| ExecutiveSyncError::AllocationFailed)?;
        let ticket = ResourceWaitTicket(self.next_wait_ticket.max(1));
        self.next_wait_ticket = ticket.0.checked_add(1).ok_or(ExecutiveSyncError::AllocationFailed)?;
        state.waiters.push(ResourceWaiter { ticket, thread, event, mode, granted: false });
        match mode {
            ResourceMode::Shared => state.shared_waiters = next_count,
            ResourceMode::Exclusive => state.exclusive_waiters = next_count,
        }
        state.project_native();
        Ok(ResourceWaitAdmission::Queued(ticket))
    }

    /// Complete a ticket whose ownership was transferred before its Event was signaled.
    pub fn complete_wait(
        &mut self,
        resource: *mut u8,
        thread: u64,
        ticket: ResourceWaitTicket,
    ) -> Result<(), ExecutiveSyncError> {
        let index = self.index_of(resource as u64).ok_or(ExecutiveSyncError::NotInitialized)?;
        let state = &mut self.resources[index];
        let waiter_index = state.waiters.iter().position(|waiter| waiter.ticket == ticket && waiter.thread == thread)
            .ok_or(ExecutiveSyncError::InvalidOwner)?;
        if !state.waiters[waiter_index].granted || state.owner_index(thread).is_none() {
            return Err(ExecutiveSyncError::NotOwned);
        }
        let waiter = state.waiters.remove(waiter_index);
        match waiter.mode {
            ResourceMode::Shared => state.shared_waiters -= 1,
            ResourceMode::Exclusive => state.exclusive_waiters -= 1,
        }
        unsafe { state.project_native() };
        Ok(())
    }

    /// Withdraw a wait after a known, validated cancellation result. A granted ticket owns
    /// the resource already, so cancellation releases it and may hand off to the next waiter.
    pub unsafe fn cancel_wait(
        &mut self,
        resource: *mut u8,
        thread: u64,
        ticket: ResourceWaitTicket,
    ) -> Result<Option<u64>, ExecutiveSyncError> {
        let index = self.index_of(resource as u64).ok_or(ExecutiveSyncError::NotInitialized)?;
        let state = &mut self.resources[index];
        let waiter_index = state.waiters.iter().position(|waiter| waiter.ticket == ticket && waiter.thread == thread)
            .ok_or(ExecutiveSyncError::InvalidOwner)?;
        if state.waiters[waiter_index].granted && state.owner_index(thread).is_none() {
            return Err(ExecutiveSyncError::NotOwned);
        }
        let waiter = state.waiters.remove(waiter_index);
        match waiter.mode {
            ResourceMode::Shared => state.shared_waiters -= 1,
            ResourceMode::Exclusive => state.exclusive_waiters -= 1,
        }
        if waiter.granted {
            self.release_with_handoff(resource, thread)
        } else {
            state.project_native();
            Ok(None)
        }
    }

    /// Releases one recursive acquisition held by `thread`.
    ///
    /// # Safety
    /// `resource` must refer to registered native storage.
    pub unsafe fn release(
        &mut self,
        resource: *mut u8,
        thread: u64,
    ) -> Result<(), ExecutiveSyncError> {
        let index = self.index_of(resource as u64).ok_or(ExecutiveSyncError::NotInitialized)?;
        if !self.resources[index].waiters.is_empty() {
            return Err(ExecutiveSyncError::BlockingWaitRequired);
        }
        self.release_with_handoff(resource, thread).map(|_| ())
    }

    /// Transfer ownership before the caller signals the returned exact waiter Event.
    /// The caller must drop its store borrow before entering the provider signal broker.
    pub unsafe fn release_with_handoff(
        &mut self,
        resource: *mut u8,
        thread: u64,
    ) -> Result<Option<u64>, ExecutiveSyncError> {
        if resource.is_null() {
            return Err(ExecutiveSyncError::InvalidAddress);
        }
        if thread == 0 {
            return Err(ExecutiveSyncError::InvalidOwner);
        }
        let index = self
            .index_of(resource as u64)
            .ok_or(ExecutiveSyncError::NotInitialized)?;
        let state = &mut self.resources[index];
        let owner_index = state
            .owner_index(thread)
            .ok_or(ExecutiveSyncError::NotOwned)?;
        if state.waiters.iter().any(|waiter| waiter.thread == thread && waiter.granted) {
            return Err(ExecutiveSyncError::BlockingWaitRequired);
        }
        if state.owners[owner_index].recursion > 1 {
            state.owners[owner_index].recursion -= 1;
        } else {
            state.owners.remove(owner_index);
            if state.owners.is_empty() {
                state.exclusive = false;
            }
        }
        let mut wake = None;
        if state.owners.is_empty() {
            if let Some(waiter) = state.waiters.iter_mut().find(|waiter| !waiter.granted) {
                state.owners.push(ResourceOwner { thread: waiter.thread, recursion: 1 });
                state.exclusive = waiter.mode == ResourceMode::Exclusive;
                waiter.granted = true;
                wake = Some(waiter.event);
            }
        }
        state.project_native();
        Ok(wake)
    }

    pub fn is_acquired_exclusive(
        &self,
        resource: u64,
        thread: u64,
    ) -> Result<bool, ExecutiveSyncError> {
        let state = self
            .resources
            .iter()
            .find(|resource_state| resource_state.address == resource)
            .ok_or(ExecutiveSyncError::NotInitialized)?;
        Ok(state.exclusive && state.owner_index(thread).is_some())
    }

    pub fn acquired_count(&self, resource: u64, thread: u64) -> Result<u32, ExecutiveSyncError> {
        let state = self
            .resources
            .iter()
            .find(|resource_state| resource_state.address == resource)
            .ok_or(ExecutiveSyncError::NotInitialized)?;
        Ok(state
            .owner_index(thread)
            .map(|index| state.owners[index].recursion)
            .unwrap_or(0))
    }
}

/// Disables normal kernel APC delivery for the current thread.
///
/// # Safety
/// `thread` must point to a writable native x64 `KTHREAD` projection.
pub unsafe fn enter_critical_region(thread: *mut u8) -> Result<i16, ExecutiveSyncError> {
    if thread.is_null() {
        return Err(ExecutiveSyncError::InvalidOwner);
    }
    let field = thread.add(kthread_layout::KERNEL_APC_DISABLE) as *mut i16;
    let current = core::ptr::read_unaligned(field);
    let next = current
        .checked_sub(1)
        .ok_or(ExecutiveSyncError::ApcDisableOverflow)?;
    core::ptr::write_unaligned(field, next);
    Ok(next)
}

/// Re-enables one level of normal kernel APC delivery.
///
/// # Safety
/// `thread` must point to a writable native x64 `KTHREAD` projection.
pub unsafe fn leave_critical_region(thread: *mut u8) -> Result<i16, ExecutiveSyncError> {
    if thread.is_null() {
        return Err(ExecutiveSyncError::InvalidOwner);
    }
    let field = thread.add(kthread_layout::KERNEL_APC_DISABLE) as *mut i16;
    let current = core::ptr::read_unaligned(field);
    if current >= 0 {
        return Err(ExecutiveSyncError::ApcDisableUnderflow);
    }
    let next = current
        .checked_add(1)
        .ok_or(ExecutiveSyncError::ApcDisableUnderflow)?;
    core::ptr::write_unaligned(field, next);
    Ok(next)
}

/// Disables both normal and special kernel APC delivery for the current thread.
///
/// # Safety
/// `thread` must point to a writable native x64 `KTHREAD` projection.
pub unsafe fn enter_guarded_region(thread: *mut u8) -> Result<i16, ExecutiveSyncError> {
    if thread.is_null() {
        return Err(ExecutiveSyncError::InvalidOwner);
    }
    let field = thread.add(kthread_layout::SPECIAL_APC_DISABLE) as *mut i16;
    let current = core::ptr::read_unaligned(field);
    let next = current
        .checked_sub(1)
        .ok_or(ExecutiveSyncError::ApcDisableOverflow)?;
    core::ptr::write_unaligned(field, next);
    Ok(next)
}

/// Re-enables one level of special kernel APC delivery.
///
/// # Safety
/// `thread` must point to a writable native x64 `KTHREAD` projection.
pub unsafe fn leave_guarded_region(thread: *mut u8) -> Result<i16, ExecutiveSyncError> {
    if thread.is_null() {
        return Err(ExecutiveSyncError::InvalidOwner);
    }
    let field = thread.add(kthread_layout::SPECIAL_APC_DISABLE) as *mut i16;
    let current = core::ptr::read_unaligned(field);
    if current >= 0 {
        return Err(ExecutiveSyncError::ApcDisableUnderflow);
    }
    let next = current
        .checked_add(1)
        .ok_or(ExecutiveSyncError::ApcDisableUnderflow)?;
    core::ptr::write_unaligned(field, next);
    Ok(next)
}

/// `KeAreAllApcsDisabled`: whether neither normal nor special kernel APCs can be delivered to the
/// current thread, because it is in a guarded region or runs at `APC_LEVEL` or above. A critical
/// region alone still admits special APCs.
///
/// # Safety
/// `thread` must point to a readable native x64 `KTHREAD` projection.
pub unsafe fn all_apcs_disabled(thread: *const u8, irql: u8) -> Result<bool, ExecutiveSyncError> {
    const APC_LEVEL: u8 = 1;
    if thread.is_null() {
        return Err(ExecutiveSyncError::InvalidOwner);
    }
    let special = core::ptr::read_unaligned(
        thread.add(kthread_layout::SPECIAL_APC_DISABLE) as *const i16
    );
    Ok(special != 0 || irql >= APC_LEVEL)
}

/// `KeAreApcsDisabled`: also inside a critical region, which holds back only normal APCs.
///
/// # Safety
/// `thread` must point to a readable native x64 `KTHREAD` projection.
pub unsafe fn normal_apcs_disabled(thread: *const u8, irql: u8) -> Result<bool, ExecutiveSyncError> {
    let all = all_apcs_disabled(thread, irql)?;
    let normal = core::ptr::read_unaligned(
        thread.add(kthread_layout::KERNEL_APC_DISABLE) as *const i16
    );
    Ok(all || normal != 0)
}

/// Initializes inline `FAST_MUTEX` storage, including its synchronization event.
///
/// # Safety
/// `mutex` must point to [`fast_mutex_layout::SIZE_OF`] writable bytes.
pub unsafe fn initialize_fast_mutex(mutex: *mut u8) -> Result<(), ExecutiveSyncError> {
    if mutex.is_null() || (mutex as usize & 7) != 0 {
        return Err(ExecutiveSyncError::InvalidAddress);
    }
    core::ptr::write_bytes(mutex, 0, fast_mutex_layout::SIZE_OF);
    core::ptr::write_unaligned(mutex.add(fast_mutex_layout::COUNT) as *mut i32, 1);
    crate::kevent::init_kevent(
        mutex.add(fast_mutex_layout::EVENT),
        crate::EventKind::Synchronization,
        false,
    );
    Ok(())
}

/// Attempts an unsafe fast-mutex acquire without changing IRQL or APC state.
///
/// # Safety
/// `mutex` must contain initialized native `FAST_MUTEX` storage.
pub unsafe fn acquire_fast_mutex_unsafe(
    mutex: *mut u8,
    thread: u64,
) -> Result<AcquireResult, ExecutiveSyncError> {
    if mutex.is_null() || (mutex as usize & 7) != 0 {
        return Err(ExecutiveSyncError::InvalidAddress);
    }
    if thread == 0 {
        return Err(ExecutiveSyncError::InvalidOwner);
    }
    let count = core::ptr::read_unaligned(mutex.add(fast_mutex_layout::COUNT) as *const i32);
    let owner = core::ptr::read_unaligned(mutex.add(fast_mutex_layout::OWNER) as *const u64);
    if owner == thread {
        return Err(ExecutiveSyncError::FastMutexRecursiveAcquire);
    }
    if count == 1 && owner == 0 {
        core::ptr::write_unaligned(mutex.add(fast_mutex_layout::COUNT) as *mut i32, 0);
        core::ptr::write_unaligned(mutex.add(fast_mutex_layout::OWNER) as *mut u64, thread);
        return Ok(AcquireResult::Acquired);
    }
    if count > 1 || (count == 1 && owner != 0) || (count <= 0 && owner == 0) {
        return Err(ExecutiveSyncError::FastMutexCorrupt);
    }
    Ok(AcquireResult::WouldBlock)
}

/// Releases an unsafe fast mutex owned by `thread`.
///
/// # Safety
/// `mutex` must contain initialized native `FAST_MUTEX` storage.
pub unsafe fn release_fast_mutex_unsafe(
    mutex: *mut u8,
    thread: u64,
) -> Result<(), ExecutiveSyncError> {
    if mutex.is_null() || (mutex as usize & 7) != 0 {
        return Err(ExecutiveSyncError::InvalidAddress);
    }
    if thread == 0 {
        return Err(ExecutiveSyncError::InvalidOwner);
    }
    let count = core::ptr::read_unaligned(mutex.add(fast_mutex_layout::COUNT) as *const i32);
    let owner = core::ptr::read_unaligned(mutex.add(fast_mutex_layout::OWNER) as *const u64);
    if owner != thread || count != 0 {
        return Err(ExecutiveSyncError::NotOwned);
    }
    core::ptr::write_unaligned(mutex.add(fast_mutex_layout::OWNER) as *mut u64, 0);
    core::ptr::write_unaligned(mutex.add(fast_mutex_layout::COUNT) as *mut i32, 1);
    Ok(())
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[repr(align(8))]
    struct Aligned<const N: usize>([u8; N]);

    unsafe fn read_u64(base: *const u8, offset: usize) -> u64 {
        core::ptr::read_unaligned(base.add(offset) as *const u64)
    }

    unsafe fn read_u32(base: *const u8, offset: usize) -> u32 {
        core::ptr::read_unaligned(base.add(offset) as *const u32)
    }

    unsafe fn read_i16(base: *const u8, offset: usize) -> i16 {
        core::ptr::read_unaligned(base.add(offset) as *const i16)
    }

    #[test]
    fn native_layout_constants_match_x64_contract() {
        assert_eq!(eresource_layout::OWNER_TABLE, 0x10);
        assert_eq!(eresource_layout::ACTIVE_COUNT, 0x18);
        assert_eq!(eresource_layout::OWNER_ENTRY, 0x30);
        assert_eq!(eresource_layout::ACTIVE_ENTRIES, 0x40);
        assert_eq!(eresource_layout::SPIN_LOCK, 0x60);
        assert_eq!(eresource_layout::SIZE_OF, 0x68);
        assert_eq!(fast_mutex_layout::EVENT, 0x18);
        assert_eq!(fast_mutex_layout::SIZE_OF, 0x38);
    }

    #[test]
    fn exclusive_recursion_projects_and_unwinds() {
        let mut bytes = Aligned([0xaau8; eresource_layout::SIZE_OF]);
        let resource = bytes.0.as_mut_ptr();
        let mut store = ExecutiveResourceStore::new();
        unsafe {
            store.initialize(resource).unwrap();
            assert_eq!(
                store.acquire(resource, 0x1000, ResourceMode::Exclusive),
                Ok(AcquireResult::Acquired)
            );
            assert_eq!(
                store.acquire(resource, 0x1000, ResourceMode::Exclusive),
                Ok(AcquireResult::Acquired)
            );
            assert!(store
                .is_acquired_exclusive(resource as u64, 0x1000)
                .unwrap());
            assert_eq!(store.acquired_count(resource as u64, 0x1000), Ok(2));
            assert_eq!(read_i16(resource, eresource_layout::ACTIVE_COUNT), 1);
            assert_eq!(read_u32(resource, eresource_layout::ACTIVE_ENTRIES), 1);
            assert_eq!(read_u64(resource, eresource_layout::OWNER_ENTRY), 0x1000);
            assert_ne!(
                read_u32(resource, eresource_layout::FLAG) & RESOURCE_OWNED_EXCLUSIVE as u32,
                0
            );
            store.release(resource, 0x1000).unwrap();
            assert_eq!(store.acquired_count(resource as u64, 0x1000), Ok(1));
            store.release(resource, 0x1000).unwrap();
            assert_eq!(read_i16(resource, eresource_layout::ACTIVE_COUNT), 0);
            assert_eq!(read_u32(resource, eresource_layout::ACTIVE_ENTRIES), 0);
        }
    }

    #[test]
    fn multiple_readers_get_a_native_owner_table() {
        let mut bytes = Aligned([0u8; eresource_layout::SIZE_OF]);
        let resource = bytes.0.as_mut_ptr();
        let mut store = ExecutiveResourceStore::new();
        unsafe {
            store.initialize(resource).unwrap();
            store
                .acquire(resource, 0x1000, ResourceMode::Shared)
                .unwrap();
            store
                .acquire(resource, 0x2000, ResourceMode::Shared)
                .unwrap();
            assert_eq!(read_u32(resource, eresource_layout::ACTIVE_ENTRIES), 2);
            assert_eq!(read_u64(resource, eresource_layout::OWNER_ENTRY), 0x1000);
            let table = read_u64(resource, eresource_layout::OWNER_TABLE) as *const u8;
            assert!(!table.is_null());
            assert_eq!(
                read_u32(table, owner_entry_layout::OWNER_COUNT_OR_TABLE_SIZE),
                3
            );
            assert_eq!(read_u64(table, owner_entry_layout::SIZE_OF), 0x2000);
            store.release(resource, 0x2000).unwrap();
            assert_eq!(read_u32(resource, eresource_layout::ACTIVE_ENTRIES), 1);
        }
    }

    #[test]
    fn failed_owner_table_growth_does_not_commit_a_new_owner() {
        let mut bytes = Aligned([0u8; eresource_layout::SIZE_OF]);
        let resource = bytes.0.as_mut_ptr();
        let mut store = ExecutiveResourceStore::new();
        unsafe {
            store.initialize(resource).unwrap();
            for thread in [0x1000, 0x2000, 0x3000] {
                assert_eq!(
                    store.acquire(resource, thread, ResourceMode::Shared),
                    Ok(AcquireResult::Acquired)
                );
            }
            let before_owners = store.ownership_snapshot(resource as u64).unwrap();
            let before_native = bytes.0;
            store.resources[0].fail_next_owner_table_growth = true;
            assert_eq!(
                store.acquire(resource, 0x4000, ResourceMode::Shared),
                Err(ExecutiveSyncError::AllocationFailed)
            );
            assert_eq!(store.ownership_snapshot(resource as u64), Some(before_owners));
            assert_eq!(bytes.0, before_native);
            assert_eq!(store.acquired_count(resource as u64, 0x4000), Ok(0));
            assert_eq!(
                store.acquire(resource, 0x4000, ResourceMode::Shared),
                Ok(AcquireResult::Acquired)
            );
            assert_eq!(store.acquired_count(resource as u64, 0x4000), Ok(1));
            assert_eq!(read_u32(resource, eresource_layout::ACTIVE_ENTRIES), 4);
        }
    }

    #[test]
    fn contention_never_fabricates_ownership() {
        let mut bytes = Aligned([0u8; eresource_layout::SIZE_OF]);
        let resource = bytes.0.as_mut_ptr();
        let mut store = ExecutiveResourceStore::new();
        unsafe {
            store.initialize(resource).unwrap();
            store
                .acquire(resource, 0x1000, ResourceMode::Shared)
                .unwrap();
            assert_eq!(
                store.acquire(resource, 0x2000, ResourceMode::Exclusive),
                Ok(AcquireResult::WouldBlock)
            );
            assert_eq!(store.acquired_count(resource as u64, 0x2000), Ok(0));
            assert_eq!(read_u32(resource, eresource_layout::ACTIVE_ENTRIES), 1);
            assert_eq!(
                store.acquire(resource, 0x1000, ResourceMode::Exclusive),
                Ok(AcquireResult::WouldBlock)
            );
            assert_eq!(store.acquired_count(resource as u64, 0x1000), Ok(1));
        }
    }

    #[test]
    fn contended_resource_wait_hands_off_exact_owner_before_wake() {
        let mut bytes = Aligned([0u8; eresource_layout::SIZE_OF]);
        let resource = bytes.0.as_mut_ptr();
        let mut store = ExecutiveResourceStore::new();
        unsafe {
            store.initialize(resource).unwrap();
            assert_eq!(store.acquire(resource, 0x1000, ResourceMode::Exclusive), Ok(AcquireResult::Acquired));
            let first = match store.begin_wait(resource, 0x2000, ResourceMode::Exclusive, 0xabc0).unwrap() {
                ResourceWaitAdmission::Queued(ticket) => ticket,
                _ => panic!("contended waiter acquired early"),
            };
            let second = match store.begin_wait(resource, 0x3000, ResourceMode::Exclusive, 0xdef0).unwrap() {
                ResourceWaitAdmission::Queued(ticket) => ticket,
                _ => panic!("contended waiter acquired early"),
            };
            assert_eq!(store.release_with_handoff(resource, 0x1000).unwrap(), Some(0xabc0));
            assert_eq!(store.is_acquired_exclusive(resource as u64, 0x2000), Ok(true));
            assert_eq!(store.acquire(resource, 0x3000, ResourceMode::Exclusive), Ok(AcquireResult::WouldBlock));
            assert_eq!(store.complete_wait(resource, 0x2000, first), Ok(()));
            assert_eq!(store.release_with_handoff(resource, 0x2000).unwrap(), Some(0xdef0));
            assert_eq!(store.complete_wait(resource, 0x3000, second), Ok(()));
            assert_eq!(store.release_with_handoff(resource, 0x3000).unwrap(), None);
            assert_eq!(store.acquired_count(resource as u64, 0x3000), Ok(0));
        }
    }

    #[test]
    fn cancelled_resource_wait_releases_ticket_and_preserves_owner() {
        let mut bytes = Aligned([0u8; eresource_layout::SIZE_OF]);
        let resource = bytes.0.as_mut_ptr();
        let mut store = ExecutiveResourceStore::new();
        unsafe {
            store.initialize(resource).unwrap();
            store.acquire(resource, 0x1000, ResourceMode::Exclusive).unwrap();
            let ticket = match store.begin_wait(resource, 0x2000, ResourceMode::Exclusive, 0xabc0).unwrap() {
                ResourceWaitAdmission::Queued(ticket) => ticket,
                _ => panic!("expected contention"),
            };
            assert_eq!(store.delete(resource), Err(ExecutiveSyncError::ResourceBusy));
            assert_eq!(store.cancel_wait(resource, 0x2000, ticket), Ok(None));
            assert_eq!(store.release_with_handoff(resource, 0x1000), Ok(None));
            assert_eq!(store.complete_wait(resource, 0x2000, ticket), Err(ExecutiveSyncError::InvalidOwner));
            store.delete(resource).unwrap();
        }
    }

    #[test]
    fn refused_granted_cancel_preserves_the_resource_wait_ticket() {
        let mut bytes = Aligned([0u8; eresource_layout::SIZE_OF]);
        let resource = bytes.0.as_mut_ptr();
        let mut store = ExecutiveResourceStore::new();
        unsafe {
            store.initialize(resource).unwrap();
            store.acquire(resource, 0x1000, ResourceMode::Exclusive).unwrap();
            let ResourceWaitAdmission::Queued(ticket) =
                store.begin_wait(resource, 0x2000, ResourceMode::Exclusive, 0xabc0).unwrap()
            else { panic!("expected a queued waiter"); };
            assert_eq!(store.release_with_handoff(resource, 0x1000), Ok(Some(0xabc0)));

            // A prior owner release can invalidate a grant before cancellation arrives.
            store.resources[0].owners.clear();
            assert_eq!(store.cancel_wait(resource, 0x2000, ticket), Err(ExecutiveSyncError::NotOwned));
            assert_eq!(store.resources[0].waiters.len(), 1);
            assert_eq!(store.resources[0].waiters[0].ticket, ticket);

            store.resources[0].owners.push(ResourceOwner { thread: 0x2000, recursion: 1 });
            assert_eq!(store.cancel_wait(resource, 0x2000, ticket), Ok(None));
            assert!(store.resources[0].waiters.is_empty());
        }
    }

    #[test]
    fn resource_release_requires_completion_of_its_granted_ticket() {
        let mut bytes = Aligned([0u8; eresource_layout::SIZE_OF]);
        let resource = bytes.0.as_mut_ptr();
        let mut store = ExecutiveResourceStore::new();
        unsafe {
            store.initialize(resource).unwrap();
            store.acquire(resource, 0x1000, ResourceMode::Exclusive).unwrap();
            let ResourceWaitAdmission::Queued(first) =
                store.begin_wait(resource, 0x2000, ResourceMode::Exclusive, 0xabc0).unwrap()
            else { panic!("expected first waiter"); };
            let ResourceWaitAdmission::Queued(second) =
                store.begin_wait(resource, 0x3000, ResourceMode::Exclusive, 0xdef0).unwrap()
            else { panic!("expected second waiter"); };
            assert_eq!(store.release_with_handoff(resource, 0x1000), Ok(Some(0xabc0)));
            assert_eq!(store.release_with_handoff(resource, 0x2000),
                Err(ExecutiveSyncError::BlockingWaitRequired));
            assert_eq!(store.acquired_count(resource as u64, 0x2000), Ok(1));
            assert_eq!(store.resources[0].waiters.len(), 2);
            assert!(store.resources[0].waiters[0].granted);
            assert!(!store.resources[0].waiters[1].granted);
            store.complete_wait(resource, 0x2000, first).unwrap();
            assert_eq!(store.release_with_handoff(resource, 0x2000), Ok(Some(0xdef0)));
            store.complete_wait(resource, 0x3000, second).unwrap();
            assert_eq!(store.release_with_handoff(resource, 0x3000), Ok(None));
        }
    }

    #[test]
    fn release_and_delete_are_owner_checked() {
        let mut bytes = Aligned([0u8; eresource_layout::SIZE_OF]);
        let resource = bytes.0.as_mut_ptr();
        let mut store = ExecutiveResourceStore::new();
        unsafe {
            store.initialize(resource).unwrap();
            store
                .acquire(resource, 0x1000, ResourceMode::Exclusive)
                .unwrap();
            assert_eq!(
                store.release(resource, 0x2000),
                Err(ExecutiveSyncError::NotOwned)
            );
            assert_eq!(
                store.delete(resource),
                Err(ExecutiveSyncError::ResourceBusy)
            );
            store.release(resource, 0x1000).unwrap();
            store.delete(resource).unwrap();
            assert_eq!(
                store.acquire(resource, 0x1000, ResourceMode::Shared),
                Err(ExecutiveSyncError::NotInitialized)
            );
        }
    }

    #[test]
    fn critical_regions_balance_native_apc_disable() {
        let mut thread = Aligned([0u8; 0x280]);
        unsafe {
            assert_eq!(enter_critical_region(thread.0.as_mut_ptr()), Ok(-1));
            assert_eq!(enter_critical_region(thread.0.as_mut_ptr()), Ok(-2));
            assert_eq!(
                read_i16(thread.0.as_ptr(), kthread_layout::KERNEL_APC_DISABLE),
                -2
            );
            assert_eq!(leave_critical_region(thread.0.as_mut_ptr()), Ok(-1));
            assert_eq!(leave_critical_region(thread.0.as_mut_ptr()), Ok(0));
            assert_eq!(
                leave_critical_region(thread.0.as_mut_ptr()),
                Err(ExecutiveSyncError::ApcDisableUnderflow)
            );
            assert_eq!(enter_guarded_region(thread.0.as_mut_ptr()), Ok(-1));
            assert_eq!(
                read_i16(thread.0.as_ptr(), kthread_layout::SPECIAL_APC_DISABLE),
                -1
            );
            assert_eq!(leave_guarded_region(thread.0.as_mut_ptr()), Ok(0));
            assert_eq!(
                leave_guarded_region(thread.0.as_mut_ptr()),
                Err(ExecutiveSyncError::ApcDisableUnderflow)
            );
        }
    }

    #[test]
    fn all_apcs_are_disabled_by_a_guarded_region_or_apc_level_but_not_a_critical_region() {
        let mut thread = Aligned([0u8; 0x200]);
        let pointer = thread.0.as_mut_ptr();
        unsafe {
            assert_eq!(all_apcs_disabled(pointer, 0), Ok(false));
            assert_eq!(normal_apcs_disabled(pointer, 0), Ok(false));
            enter_critical_region(pointer).unwrap();
            assert_eq!(all_apcs_disabled(pointer, 0), Ok(false));
            assert_eq!(normal_apcs_disabled(pointer, 0), Ok(true));
            enter_guarded_region(pointer).unwrap();
            assert_eq!(all_apcs_disabled(pointer, 0), Ok(true));
            leave_critical_region(pointer).unwrap();
            assert_eq!(normal_apcs_disabled(pointer, 0), Ok(true));
            enter_critical_region(pointer).unwrap();
            leave_guarded_region(pointer).unwrap();
            assert_eq!(all_apcs_disabled(pointer, 0), Ok(false));
            assert_eq!(all_apcs_disabled(pointer, 1), Ok(true));
            assert_eq!(all_apcs_disabled(pointer, 2), Ok(true));
            assert_eq!(
                all_apcs_disabled(core::ptr::null(), 0),
                Err(ExecutiveSyncError::InvalidOwner)
            );
        }
    }

    #[test]
    fn fast_mutex_records_owner_and_rejects_recursion() {
        let mut bytes = Aligned([0xaau8; fast_mutex_layout::SIZE_OF]);
        let mutex = bytes.0.as_mut_ptr();
        unsafe {
            initialize_fast_mutex(mutex).unwrap();
            assert_eq!(read_u32(mutex, fast_mutex_layout::COUNT), 1);
            assert_eq!(
                acquire_fast_mutex_unsafe(mutex, 0x1000),
                Ok(AcquireResult::Acquired)
            );
            assert_eq!(read_u32(mutex, fast_mutex_layout::COUNT), 0);
            assert_eq!(read_u64(mutex, fast_mutex_layout::OWNER), 0x1000);
            assert_eq!(
                acquire_fast_mutex_unsafe(mutex, 0x1000),
                Err(ExecutiveSyncError::FastMutexRecursiveAcquire)
            );
            assert_eq!(
                acquire_fast_mutex_unsafe(mutex, 0x2000),
                Ok(AcquireResult::WouldBlock)
            );
            assert_eq!(
                release_fast_mutex_unsafe(mutex, 0x2000),
                Err(ExecutiveSyncError::NotOwned)
            );
            release_fast_mutex_unsafe(mutex, 0x1000).unwrap();
            assert_eq!(read_u32(mutex, fast_mutex_layout::COUNT), 1);
            assert_eq!(read_u64(mutex, fast_mutex_layout::OWNER), 0);
        }
    }
}
