//! Reserve objects: `NtAllocateReserveObject` and the APCs queued with one.
//!
//! A reserve lets its owner queue one user APC, or post completion packets, without allocating at
//! that moment. The only state a reserve has is whether its APC is still queued, and the queue
//! itself records that.

use super::*;
use crate::native_handle::STATUS_OBJECT_TYPE_MISMATCH;

const STATUS_INVALID_PARAMETER_2: u32 = 0xC000_00F0;
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
/// `STANDARD_RIGHTS_REQUIRED | 3`, for both types.
pub const RESERVE_ALL_ACCESS: u32 = 0x000F_0003;

/// `MEMORY_RESERVE_OBJECT_TYPE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReserveKind {
    UserApc,
    IoCompletion,
}

impl ReserveKind {
    pub fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::UserApc),
            1 => Some(Self::IoCompletion),
            _ => None,
        }
    }

    pub fn type_name(self) -> &'static [u8] {
        match self {
            Self::UserApc => b"UserApcReserve",
            Self::IoCompletion => b"IoCompletionReserve",
        }
    }
}

impl ProcessManager {
    pub fn new_reserve_object(kind: ReserveKind) -> Result<HandleObject, u32> {
        Ok(HandleObject::Reserve { kind, identity: user_apc::allocate_identity()? })
    }

    /// The identity of the caller's reserve object of `kind`.
    pub fn resolve_reserve(
        &self,
        caller_pid: ProcessId,
        handle: u64,
        kind: ReserveKind,
    ) -> Result<u64, u32> {
        if is_pseudo_handle(handle) {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        }
        match self.lookup_handle(caller_pid, handle as Handle) {
            Some(HandleObject::Reserve { kind: found, identity }) if found == kind => Ok(identity),
            Some(_) => Err(STATUS_OBJECT_TYPE_MISMATCH),
            None => Err(STATUS_INVALID_HANDLE),
        }
    }

    /// `NtQueueApcThreadEx2`. A nonzero `reserve_handle` names a `UserApcReserve` whose previous
    /// APC must have been delivered.
    ///
    /// A special APC is accepted only for the calling thread, whose current service can deliver
    /// it; interrupting another running thread is not supported.
    pub fn queue_user_apc_with_reserve(
        &mut self,
        caller_pid: ProcessId,
        current_tid: ThreadId,
        thread_handle: u64,
        reserve_handle: u64,
        apc: UserApc,
    ) -> Result<ThreadId, u32> {
        let source = if reserve_handle == 0 {
            None
        } else {
            let reserve = self.resolve_reserve(caller_pid, reserve_handle, ReserveKind::UserApc)?;
            let source = KernelUserApcSource::Reserve(reserve);
            if self.has_kernel_user_apc_source(source) {
                return Err(STATUS_INVALID_PARAMETER_2);
            }
            Some(source)
        };
        let tid =
            self.resolve_thread_handle(caller_pid, current_tid, thread_handle, THREAD_SET_CONTEXT)?;
        if apc.options.special && tid != current_tid {
            return Err(STATUS_NOT_SUPPORTED);
        }
        self.queue_user_apc_to_thread(tid, apc, source)?;
        Ok(tid)
    }
}

/// `NtCurrentProcess` to `NtCurrentThreadEffectiveToken`: real objects, but never a reserve.
pub fn is_pseudo_handle(handle: u64) -> bool {
    (-6..=-1).contains(&(handle as i64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nt_types::UserApcOptions;

    const CURRENT_THREAD: u64 = u64::MAX - 1;

    fn apc(routine: u64) -> UserApc {
        UserApc { routine, ..UserApc::default() }
    }

    fn setup() -> (ProcessManager, ProcessId, ThreadId) {
        let mut pm = ProcessManager::new();
        let pid = pm.create_process("reserve.exe", None, None);
        let tid = pm.create_thread(pid, 0x1000, 0, false).unwrap();
        (pm, pid, tid)
    }

    fn reserve(pm: &mut ProcessManager, pid: ProcessId, kind: ReserveKind) -> u64 {
        let object = ProcessManager::new_reserve_object(kind).unwrap();
        u64::from(pm.insert_handle(pid, object, RESERVE_ALL_ACCESS).unwrap())
    }

    // Wine `dlls/ntdll/tests/thread.c`, test_NtQueueApcThreadEx.
    #[test]
    fn a_reserve_holds_one_queued_apc_at_a_time() {
        let (mut pm, pid, tid) = setup();
        let handle = reserve(&mut pm, pid, ReserveKind::UserApc);
        let mut queue = |pm: &mut ProcessManager| {
            pm.queue_user_apc_with_reserve(pid, tid, CURRENT_THREAD, handle, apc(1))
        };
        assert_eq!(queue(&mut pm), Ok(tid));
        assert_eq!(queue(&mut pm), Err(STATUS_INVALID_PARAMETER_2));
        assert_eq!(pm.take_user_apc(tid), Some(apc(1)));
        assert_eq!(queue(&mut pm), Ok(tid));
    }

    #[test]
    fn only_an_apc_reserve_can_queue_an_apc() {
        let (mut pm, pid, tid) = setup();
        let completion = reserve(&mut pm, pid, ReserveKind::IoCompletion);
        for (handle, status) in [
            (0x10000, STATUS_INVALID_HANDLE),
            ((-4i64) as u64, STATUS_OBJECT_TYPE_MISMATCH),
            (completion, STATUS_OBJECT_TYPE_MISMATCH),
        ] {
            assert_eq!(
                pm.queue_user_apc_with_reserve(pid, tid, CURRENT_THREAD, handle, apc(1)),
                Err(status)
            );
        }
        assert!(!pm.has_user_apc(tid));
    }

    #[test]
    fn a_special_apc_goes_first_and_only_to_the_calling_thread() {
        let (mut pm, pid, tid) = setup();
        let other = pm.create_thread(pid, 0x2000, 0, false).unwrap();
        let special = UserApc {
            options: UserApcOptions { special: true, callback_data: false },
            ..apc(2)
        };
        pm.queue_user_apc(pid, tid, CURRENT_THREAD, apc(1)).unwrap();
        pm.queue_user_apc_with_reserve(pid, tid, CURRENT_THREAD, 0, special).unwrap();
        assert_eq!(pm.take_user_apc(tid), Some(special));
        assert_eq!(pm.take_user_apc(tid), Some(apc(1)));

        let access = THREAD_SET_CONTEXT;
        let handle = pm.insert_handle(pid, HandleObject::Thread(other), access).unwrap();
        assert_eq!(
            pm.queue_user_apc_with_reserve(pid, tid, u64::from(handle), 0, special),
            Err(STATUS_NOT_SUPPORTED)
        );
        assert!(!pm.has_user_apc(other));
    }
}
