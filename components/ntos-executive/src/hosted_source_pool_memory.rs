//! Lock-held reads from one live hosted driver's pool allocation.

use super::*;
use nt_security::ClientMemory;

pub(super) struct SourcePoolMemory {
    source: DriverInstance,
    used: u64,
    _lock: ExecutivePoolLockGuard,
}

pub(super) fn live_source(inst: DriverInstance) -> bool {
    inst.driver_id != 0
        && inst.pml4 != 0
        && inst.exec_pool_va != 0
        && inst.hosted_domain_id != 0
        && inst.hosted_domain_cookie != 0
        && instance_by_driver_id(inst.driver_id).is_some_and(|(_, current)| {
            current.pml4 == inst.pml4
                && current.exec_pool_va == inst.exec_pool_va
                && current.hosted_domain_id == inst.hosted_domain_id
                && current.hosted_domain_cookie == inst.hosted_domain_cookie
        })
}

impl SourcePoolMemory {
    pub(super) unsafe fn new(source: DriverInstance) -> Option<Self> {
        if !live_source(source) {
            return None;
        }
        let lock = hosted_instance_pool_lock(source.exec_pool_va)?;
        let used = hosted_pool_used(source.exec_pool_va);
        if used < POOL_DATA_OFF || used > FSD_POOL_FRAMES.checked_mul(0x1000)? {
            return None;
        }
        Some(Self {
            source,
            used,
            _lock: lock,
        })
    }

    pub(super) fn read_value<T: Copy>(&self, address: u64) -> Option<T> {
        let mut value = core::mem::MaybeUninit::<T>::uninit();
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(
                value.as_mut_ptr() as *mut u8,
                core::mem::size_of::<T>(),
            )
        };
        self.read(address, bytes)
            .then(|| unsafe { value.assume_init() })
    }

    fn allocation_exec(&self, address: u64, length: usize) -> Option<u64> {
        let offset = address.checked_sub(FSD_POOL_VADDR)?;
        let length = u64::try_from(length).ok()?;
        let allocation = nt_io_manager::hosted_pool_range::walk_hosted_pool_allocation(
            FSD_POOL_FRAMES * 0x1000,
            self.used,
            POOL_DATA_OFF,
            offset,
            length,
            |header| {
                let at = self.source.exec_pool_va.checked_add(header)?;
                Some(unsafe { read_volatile(at as *const u64) })
            },
        )?;
        let base = FSD_POOL_VADDR.checked_add(allocation.base)?;
        if unsafe { hosted_instance_pool_allocation_is_free_unlocked(self.source, base) }
            != Some(false)
        {
            return None;
        }
        self.source.exec_pool_va.checked_add(offset)
    }

    pub(super) fn contains(&self, address: u64, length: usize) -> bool {
        self.allocation_exec(address, length).is_some()
    }

    /// The generation of the live allocation that starts at `address`; no other allocation of
    /// this pool has or will have it.
    pub(super) fn allocation_generation(&self, address: u64) -> Option<u64> {
        if unsafe { hosted_instance_pool_allocation_is_free_unlocked(self.source, address) }
            != Some(false)
        {
            return None;
        }
        let exec = self.source.exec_pool_va.checked_add(address.checked_sub(FSD_POOL_VADDR)?)?;
        Some(unsafe { read_volatile((exec - 8) as *const u64) })
    }

    pub(super) fn write(&self, address: u64, src: &[u8]) -> bool {
        let Some(exec) = self.allocation_exec(address, src.len()) else {
            return false;
        };
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), exec as *mut u8, src.len());
        }
        true
    }
}

/// All the memory in which a driver may keep what a request points to: its pool, its image and
/// data, the stacks of its threads, and the pages of a caller that it has locked.
pub(super) struct SourceDriverMemory<'a> {
    pool: &'a SourcePoolMemory,
    instance_index: usize,
}

impl<'a> SourceDriverMemory<'a> {
    pub(super) fn new(pool: &'a SourcePoolMemory, instance_index: usize) -> Self {
        Self { pool, instance_index }
    }

    fn exec(&self, address: u64, length: usize) -> Option<u64> {
        let pool = FSD_POOL_VADDR..FSD_POOL_VADDR + FSD_POOL_FRAMES * 0x1000;
        if pool.contains(&address) {
            return self.pool.allocation_exec(address, length);
        }
        let length = u64::try_from(length).ok().filter(|length| *length != 0)?;
        hosted_driver_wait_array_exec_va(
            self.instance_index, self.pool.source, None, address, length,
        )
    }

    fn is_locked_page(address: u64) -> bool {
        use nt_executive_layout::component::LOCKED_PAGES;
        (LOCKED_PAGES.base..LOCKED_PAGES.end()).contains(&address)
    }

    fn domain(&self) -> HostedDomainIdentity {
        HostedDomainIdentity {
            domain_id: nt_io_manager::HostedDomainId(self.pool.source.hosted_domain_id),
            cookie: self.pool.source.hosted_domain_cookie,
        }
    }
}

impl nt_io_manager::tdi_request::SenderMemory for SourceDriverMemory<'_> {
    fn read(&self, address: u64, bytes: &mut [u8]) -> bool {
        if Self::is_locked_page(address) {
            let to = bytes.as_mut_ptr();
            return unsafe {
                locked_pages::transfer(self.domain(), address, bytes.len(), false, |exec, at, n| {
                    core::ptr::copy_nonoverlapping(exec as *const u8, to.add(at), n)
                })
            };
        }
        let Some(exec) = self.exec(address, bytes.len()) else {
            return false;
        };
        unsafe {
            core::ptr::copy_nonoverlapping(exec as *const u8, bytes.as_mut_ptr(), bytes.len());
        }
        true
    }
}

impl nt_io_manager::tdi_request::SenderMemoryMut for SourceDriverMemory<'_> {
    fn write(&self, address: u64, bytes: &[u8]) -> bool {
        if Self::is_locked_page(address) {
            let from = bytes.as_ptr();
            return unsafe {
                locked_pages::transfer(self.domain(), address, bytes.len(), true, |exec, at, n| {
                    core::ptr::copy_nonoverlapping(from.add(at), exec as *mut u8, n)
                })
            };
        }
        let Some(exec) = self.exec(address, bytes.len()) else {
            return false;
        };
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), exec as *mut u8, bytes.len());
        }
        true
    }
}

impl ClientMemory for SourcePoolMemory {
    fn read(&self, address: u64, dst: &mut [u8]) -> bool {
        let Some(exec) = self.allocation_exec(address, dst.len()) else {
            return false;
        };
        unsafe {
            core::ptr::copy_nonoverlapping(exec as *const u8, dst.as_mut_ptr(), dst.len());
        }
        true
    }
}
