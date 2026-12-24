//! The lock that guards ntdll's process-wide tables.

/// A lock whose waiters sleep in the kernel, so that its holder can always run and release it.
/// The holder may take it again; it is free after as many releases.
pub trait SectionLock: Sync {
    /// A free lock, valid before the process heap exists.
    const NEW: Self;

    fn acquire(&self);

    /// # Safety
    /// This thread holds the lock.
    unsafe fn release(&self);

    fn guard(&self) -> SectionGuard<'_, Self>
    where
        Self: Sized,
    {
        self.acquire();
        SectionGuard(self)
    }
}

pub struct SectionGuard<'a, L: SectionLock>(&'a L);

impl<L: SectionLock> Drop for SectionGuard<'_, L> {
    fn drop(&mut self) {
        // SAFETY: acquired by this thread in `guard`.
        unsafe { self.0.release() };
    }
}

#[cfg(test)]
pub(crate) mod host {
    extern crate std;

    use super::SectionLock;
    use std::sync::{Condvar, Mutex};
    use std::thread::{current, ThreadId};

    /// The critical section's rules on host threads.
    pub(crate) struct HostLock {
        holder: Mutex<Option<(ThreadId, u32)>>,
        released: Condvar,
    }

    impl SectionLock for HostLock {
        const NEW: Self = Self {
            holder: Mutex::new(None),
            released: Condvar::new(),
        };

        fn acquire(&self) {
            let this = current().id();
            let mut holder = self.holder.lock().unwrap();
            loop {
                match &mut *holder {
                    None => break *holder = Some((this, 1)),
                    Some((thread, depth)) if *thread == this => break *depth += 1,
                    Some(_) => holder = self.released.wait(holder).unwrap(),
                }
            }
        }

        unsafe fn release(&self) {
            let mut holder = self.holder.lock().unwrap();
            let (thread, depth) = holder.as_mut().expect("released a free lock");
            assert_eq!(*thread, current().id());
            *depth -= 1;
            if *depth == 0 {
                *holder = None;
                self.released.notify_one();
            }
        }
    }
}
