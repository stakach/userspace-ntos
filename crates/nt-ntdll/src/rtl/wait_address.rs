//! Process-local address waits. The native thread-alert calls provide the blocking primitive;
//! this table owns the address comparison and FIFO waiter selection in user space.

use core::cell::UnsafeCell;
use core::ptr;

use super::section_lock::{SectionGuard, SectionLock};
use crate::{NtStatus, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};

const STATUS_ALERTED: NtStatus = 0x0000_0101;
const BUCKETS: usize = 256;

/// `RtlWaitOnAddress` and `RtlWakeAddress*`, for primitives built on them.
pub trait AddressWait {
    /// Sleep while the bytes at `address` equal `expected`. May return early.
    fn wait(&self, address: *const u8, expected: &[u8], timeout: *const i64) -> NtStatus;
    /// `address` is only a key: it may already have been freed.
    fn wake_one(&self, address: *const u8);
    fn wake_all(&self, address: *const u8);
}

struct Waiter {
    address: usize,
    thread_id: u64,
    sequence: u64,
    next: *mut Waiter,
}

struct Queue {
    head: *mut Waiter,
    tail: *mut Waiter,
    sequence: u64,
}

struct Bucket<L> {
    lock: L,
    queue: UnsafeCell<Queue>,
}

// SAFETY: the queue is reached only through `BucketGuard`. A waiter is on its caller's stack; it
// is linked from before its native wait until a wake or its own return unlinks it.
unsafe impl<L: SectionLock> Sync for Bucket<L> {}

impl<L: SectionLock> Bucket<L> {
    const NEW: Self = Self {
        lock: L::NEW,
        queue: UnsafeCell::new(Queue {
            head: ptr::null_mut(),
            tail: ptr::null_mut(),
            sequence: 0,
        }),
    };

    fn lock(&self) -> BucketGuard<'_, L> {
        BucketGuard {
            _held: self.lock.guard(),
            queue: self.queue.get(),
        }
    }
}

struct BucketGuard<'a, L: SectionLock> {
    _held: SectionGuard<'a, L>,
    queue: *mut Queue,
}

impl<L: SectionLock> BucketGuard<'_, L> {
    fn sequence(&self) -> u64 {
        // SAFETY: the bucket is locked.
        unsafe { (*self.queue).sequence }
    }

    /// # Safety
    /// `entry` stays valid until it is unlinked.
    unsafe fn push(&self, entry: *mut Waiter) {
        // SAFETY: the bucket is locked, and every linked entry is live.
        unsafe {
            let queue = &mut *self.queue;
            queue.sequence = queue.sequence.wrapping_add(1);
            (*entry).sequence = queue.sequence;
            if queue.tail.is_null() {
                queue.head = entry;
            } else {
                (*queue.tail).next = entry;
            }
            queue.tail = entry;
        }
    }

    /// Unlink and return the first waiter that `select` accepts.
    fn unlink(&self, select: impl Fn(*mut Waiter, &Waiter) -> bool) -> Option<*mut Waiter> {
        // SAFETY: the bucket is locked, and every linked entry is live.
        unsafe {
            let queue = &mut *self.queue;
            let mut previous: *mut Waiter = ptr::null_mut();
            let mut current = queue.head;
            while !current.is_null() {
                let next = (*current).next;
                if select(current, &*current) {
                    if previous.is_null() {
                        queue.head = next;
                    } else {
                        (*previous).next = next;
                    }
                    if queue.tail == current {
                        queue.tail = previous;
                    }
                    (*current).next = ptr::null_mut();
                    return Some(current);
                }
                previous = current;
                current = next;
            }
        }
        None
    }

    /// Unlink `entry`. False when a wake already did.
    fn remove(&self, entry: *mut Waiter) -> bool {
        self.unlink(|waiter, _| waiter == entry).is_some()
    }

    /// Choose the oldest waiter on `address` that arrived by `last`. It is unlinked, so its
    /// owner may return as soon as the bucket is unlocked; only its thread ID is safe to keep.
    fn choose(&self, address: usize, last: u64) -> Option<u64> {
        self.unlink(|_, waiter| waiter.address == address && waiter.sequence <= last)
            // SAFETY: the owner cannot return while the bucket is locked.
            .map(|waiter| unsafe { (*waiter).thread_id })
    }
}

pub struct AddressWaitTable<L> {
    buckets: [Bucket<L>; BUCKETS],
}

impl<L: SectionLock> AddressWaitTable<L> {
    pub const fn new() -> Self {
        Self {
            buckets: [const { Bucket::NEW }; BUCKETS],
        }
    }

    fn bucket(&self, address: usize) -> &Bucket<L> {
        &self.buckets[(address >> 4) % BUCKETS]
    }

    /// Wait only while 1, 2, 4, or 8 bytes at `address` equal `compare`. The transport must
    /// implement `NtWaitForAlertByThreadId(NULL, timeout)` and return a real native status.
    ///
    /// # Safety
    /// Non-null pointers must remain readable for `size` bytes during the comparison. `timeout`
    /// follows the native `LARGE_INTEGER` lifetime contract of the transport.
    pub unsafe fn wait(
        &self,
        address: *const u8,
        compare: *const u8,
        size: usize,
        thread_id: u64,
        timeout: *const i64,
        mut native_wait: impl FnMut(*const i64) -> NtStatus,
    ) -> NtStatus {
        if !matches!(size, 1 | 2 | 4 | 8)
            || address.is_null()
            || compare.is_null()
            || thread_id == 0
        {
            return STATUS_INVALID_PARAMETER;
        }
        let bucket = self.bucket(address as usize);
        let mut entry = Waiter {
            address: address as usize,
            thread_id,
            sequence: 0,
            next: ptr::null_mut(),
        };
        let entry = &raw mut entry;
        {
            let guard = bucket.lock();
            // SAFETY: the pointers are readable for size bytes, as required by the caller.
            for offset in 0..size {
                if unsafe { ptr::read_volatile(address.add(offset)) }
                    != unsafe { ptr::read_volatile(compare.add(offset)) }
                {
                    return STATUS_SUCCESS;
                }
            }
            // SAFETY: the entry stays on this stack until it is unlinked below.
            unsafe { guard.push(entry) };
        }

        let status = native_wait(timeout);
        if bucket.lock().remove(entry) {
            // Any alert ends the wait, as in Wine: this one was meant for an earlier wait or
            // sent by the program itself.
            return if status == STATUS_ALERTED { STATUS_SUCCESS } else { status };
        }
        // A wake chose this waiter, so it was woken whatever ended the native wait. Consume the
        // alert if it has arrived. One still on its way ends a later wait early, which callers
        // of an address wait allow for.
        if status != STATUS_ALERTED {
            let zero_timeout = 0i64;
            native_wait(&zero_timeout);
        }
        STATUS_SUCCESS
    }

    /// Wake the oldest waiter. If its thread is gone, the wake passes to the next.
    pub fn wake_one(&self, address: *const u8, mut alert: impl FnMut(u64) -> NtStatus) {
        self.wake(address, |thread_id| alert(thread_id) != STATUS_SUCCESS);
    }

    pub fn wake_all(&self, address: *const u8, mut alert: impl FnMut(u64) -> NtStatus) {
        self.wake(address, |thread_id| {
            alert(thread_id);
            true
        });
    }

    /// Offer the current waiters to `alert`, oldest first, until it returns false. No lock is
    /// held while it runs.
    fn wake(&self, address: *const u8, mut alert: impl FnMut(u64) -> bool) {
        if address.is_null() {
            return;
        }
        let bucket = self.bucket(address as usize);
        let (last, mut chosen) = {
            let guard = bucket.lock();
            let last = guard.sequence();
            (last, guard.choose(address as usize, last))
        };
        while chosen.is_some_and(&mut alert) {
            chosen = bucket.lock().choose(address as usize, last);
        }
    }
}

impl<L: SectionLock> Default for AddressWaitTable<L> {
    fn default() -> Self {
        Self::new()
    }
}

/// Address waits between host threads.
#[cfg(test)]
pub(crate) mod host {
    extern crate std;

    use super::*;
    use crate::rtl::section_lock::host::HostLock;
    use crate::sync::STATUS_TIMEOUT;
    use core::sync::atomic::{AtomicU64, Ordering};
    use std::collections::HashSet;
    use std::sync::{Condvar, LazyLock, Mutex};
    use std::time::{Duration, Instant};

    static TABLE: AddressWaitTable<HostLock> = AddressWaitTable::new();
    /// The threads that `NtAlertThreadByThreadId` has alerted.
    static ALERTS: LazyLock<Mutex<HashSet<u64>>> = LazyLock::new(Default::default);
    static ALERTED: Condvar = Condvar::new();

    fn thread_id() -> u64 {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        std::thread_local!(static ID: u64 = NEXT.fetch_add(1, Ordering::Relaxed));
        ID.with(|id| *id)
    }

    fn wait_for_alert(timeout: *const i64) -> NtStatus {
        // SAFETY: the callers pass null or a live relative timeout.
        let deadline = unsafe { timeout.as_ref() }
            .map(|timeout| Instant::now() + Duration::from_nanos(timeout.unsigned_abs() * 100));
        let mut alerts = ALERTS.lock().unwrap();
        while !alerts.remove(&thread_id()) {
            alerts = match deadline.map(|deadline| deadline.checked_duration_since(Instant::now()))
            {
                None => ALERTED.wait(alerts).unwrap(),
                Some(None) => return STATUS_TIMEOUT,
                Some(Some(left)) => ALERTED.wait_timeout(alerts, left).unwrap().0,
            };
        }
        super::STATUS_ALERTED
    }

    fn alert(thread_id: u64) -> NtStatus {
        ALERTS.lock().unwrap().insert(thread_id);
        ALERTED.notify_all();
        STATUS_SUCCESS
    }

    pub(crate) struct HostWaits;

    impl AddressWait for HostWaits {
        fn wait(&self, address: *const u8, expected: &[u8], timeout: *const i64) -> NtStatus {
            // SAFETY: tests wait on live values.
            unsafe {
                TABLE.wait(
                    address,
                    expected.as_ptr(),
                    expected.len(),
                    thread_id(),
                    timeout,
                    wait_for_alert,
                )
            }
        }

        fn wake_one(&self, address: *const u8) {
            TABLE.wake_one(address, alert);
        }

        fn wake_all(&self, address: *const u8) {
            TABLE.wake_all(address, alert);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use crate::rtl::section_lock::host::HostLock;

    type Table = AddressWaitTable<HostLock>;

    #[test]
    fn validates_size_and_skips_native_wait_when_bytes_differ() {
        let table = Table::new();
        let address = [0u8; 8];
        let different = [1u8; 8];
        assert_eq!(
            unsafe {
                table.wait(
                    address.as_ptr(),
                    different.as_ptr(),
                    8,
                    7,
                    ptr::null(),
                    |_| panic!("waited"),
                )
            },
            STATUS_SUCCESS
        );
        for size in [0, 3, 5, 16] {
            assert_eq!(
                unsafe {
                    table.wait(
                        address.as_ptr(),
                        address.as_ptr(),
                        size,
                        7,
                        ptr::null(),
                        |_| panic!("waited"),
                    )
                },
                STATUS_INVALID_PARAMETER
            );
        }
    }

    #[test]
    fn equal_bytes_park_and_timeout_removes_waiter() {
        let table = Table::new();
        let value = 0x1234u16;
        let timeout = -100i64;
        let status = unsafe {
            table.wait(
                (&value as *const u16).cast(),
                (&value as *const u16).cast(),
                2,
                27,
                &timeout,
                |seen| {
                    assert_eq!(seen, &timeout);
                    0x0000_0102
                },
            )
        };
        assert_eq!(status, 0x0000_0102);
        table.wake_one((&value as *const u16).cast(), |_| panic!("stale waiter"));
    }

    #[test]
    fn wake_single_selects_oldest_and_alert_maps_to_success() {
        let table = Table::new();
        let value = 0u64;
        let address = (&value as *const u64).cast();
        let status = unsafe {
            table.wait(address, address, 8, 41, ptr::null(), |_| {
                table.wake_one(address, |id| {
                    assert_eq!(id, 41);
                    STATUS_SUCCESS
                });
                STATUS_ALERTED
            })
        };
        assert_eq!(status, STATUS_SUCCESS);
        table.wake_one(address, |_| panic!("duplicate wake"));
    }

    #[test]
    fn unsupported_native_wait_status_is_preserved_and_unlinked() {
        let table = Table::new();
        let value = 0u8;
        let status = unsafe {
            table.wait(&value, &value, 1, 5, ptr::null(), |_| {
                crate::STATUS_INVALID_SYSTEM_SERVICE
            })
        };
        assert_eq!(status, crate::STATUS_INVALID_SYSTEM_SERVICE);
        table.wake_all(&value, |_| panic!("stale waiter"));
    }

    #[test]
    fn wake_single_is_fifo_per_address() {
        let table = Table::new();
        let value = 0u8;
        let address = &value as *const u8 as usize;
        let mut first = Waiter {
            address,
            thread_id: 11,
            sequence: 0,
            next: ptr::null_mut(),
        };
        let mut other_address = Waiter {
            address: address + 1,
            thread_id: 12,
            sequence: 0,
            next: ptr::null_mut(),
        };
        let mut second = Waiter {
            address,
            thread_id: 13,
            sequence: 0,
            next: ptr::null_mut(),
        };
        {
            let guard = table.bucket(address).lock();
            unsafe {
                guard.push(&mut first);
                guard.push(&mut other_address);
                guard.push(&mut second);
            }
        }
        let mut alerted = [0u64; 2];
        let mut count = 0;
        for _ in 0..2 {
            table.wake_one(&value, |id| {
                alerted[count] = id;
                count += 1;
                STATUS_SUCCESS
            });
        }
        assert_eq!(alerted, [11, 13]);
        let guard = table.bucket(address).lock();
        assert!(guard.remove(&mut other_address));
    }

    #[test]
    fn wake_all_does_not_include_later_waiters() {
        let table = Table::new();
        let value = 0u8;
        let address = &value as *const u8 as usize;
        let mut first = Waiter {
            address,
            thread_id: 21,
            sequence: 0,
            next: ptr::null_mut(),
        };
        let mut later = Waiter {
            address,
            thread_id: 22,
            sequence: 0,
            next: ptr::null_mut(),
        };
        unsafe { table.bucket(address).lock().push(&mut first) };
        let mut alerted = [0u64; 2];
        let mut count = 0;
        table.wake_all(&value, |id| {
            alerted[count] = id;
            count += 1;
            unsafe { table.bucket(address).lock().push(&mut later) };
            STATUS_SUCCESS
        });
        assert_eq!(count, 1);
        table.wake_one(&value, |id| {
            alerted[count] = id;
            count += 1;
            STATUS_SUCCESS
        });
        assert_eq!(alerted, [21, 22]);
    }

    #[test]
    fn timeout_after_selected_wake_consumes_alert_before_returning() {
        let table = Table::new();
        let value = 0u8;
        let mut calls = 0;
        let status = unsafe {
            table.wait(&value, &value, 1, 88, ptr::null(), |timeout| {
                calls += 1;
                if calls == 1 {
                    table.wake_one(&value, |id| {
                        assert_eq!(id, 88);
                        STATUS_SUCCESS
                    });
                    0x0000_0102 // The native wait timed out as the alert was delivered.
                } else {
                    assert_eq!(unsafe { *timeout }, 0);
                    STATUS_ALERTED // The zero-time poll consumes the pending alert.
                }
            })
        };
        assert_eq!(status, STATUS_SUCCESS);
        assert_eq!(calls, 2);
    }

    #[test]
    fn a_failed_alert_passes_the_wake_to_the_next_waiter() {
        let table = Table::new();
        let value = 0u8;
        let address = &value as *const u8 as usize;
        let mut waiters = [31, 32, 33].map(|thread_id| Waiter {
            address,
            thread_id,
            sequence: 0,
            next: ptr::null_mut(),
        });
        for waiter in &mut waiters {
            unsafe { table.bucket(address).lock().push(waiter) };
        }
        let mut offered = Vec::new();
        table.wake_one(&value, |id| {
            offered.push(id);
            if id == 31 { crate::STATUS_INVALID_PARAMETER } else { STATUS_SUCCESS }
        });
        assert_eq!(offered, [31, 32]);
        assert!(table.bucket(address).lock().remove(&mut waiters[2]));
    }

    #[test]
    fn an_unrelated_native_alert_ends_the_wait_early() {
        let table = Table::new();
        let value = 0u8;
        let status = unsafe { table.wait(&value, &value, 1, 90, ptr::null(), |_| STATUS_ALERTED) };
        assert_eq!(status, STATUS_SUCCESS);
    }

    /// The waking thread may be descheduled between choosing a waiter and alerting it. The
    /// waiter must not wait for it by spinning (#995).
    #[test]
    fn a_waiter_returns_while_its_alert_is_still_in_flight() {
        extern crate std;
        use std::sync::mpsc;
        use std::time::Duration;

        static TABLE: Table = Table::new();
        static VALUE: u8 = 0;
        let (parked, is_parked) = mpsc::channel();
        let (chosen, is_chosen) = mpsc::channel();
        let (returned, has_returned) = mpsc::channel();
        std::thread::spawn(move || {
            let mut calls = 0;
            // SAFETY: a static byte.
            let status = unsafe {
                TABLE.wait(&VALUE, &VALUE, 1, 91, ptr::null(), |_| {
                    calls += 1;
                    if calls == 1 {
                        parked.send(()).unwrap();
                        is_chosen.recv().unwrap();
                    }
                    0x0000_0102 // Timed out; the alert has not arrived.
                })
            };
            returned.send(status).unwrap();
        });
        is_parked.recv().unwrap();
        let mut status = None;
        TABLE.wake_one(&VALUE, |id| {
            assert_eq!(id, 91);
            chosen.send(()).unwrap();
            status = has_returned.recv_timeout(Duration::from_secs(5)).ok();
            STATUS_SUCCESS
        });
        assert_eq!(status, Some(STATUS_SUCCESS), "the waiter was chosen, so it was woken");
    }
}
