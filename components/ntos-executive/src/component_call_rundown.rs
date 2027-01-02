//! Threads that are to end while their win32k call still runs.
//!
//! NT ends a thread when its system call returns. A call that a provider lane still works on
//! names its thread: to come back to the lane it needs the thread's runtime. So the thread is
//! neither stopped nor deleted before the call has ended, and the termination is tried again
//! then (#1569). A call that waits is not one of these; the termination cancels it.

use crate::*;
use nt_user_host::provider_logical_caller::ProviderLogicalCaller;

static mut HELD: Vec<ProviderLogicalCaller> = Vec::new();

unsafe fn has_running_call(tid: u64) -> bool {
    nested_restore_owner::has_client_call(tid)
        || win32k_glue::ordinary_gui_copyout_owner::has_client_call(tid)
        || service_sec_image::component_client_call_ends_by_itself(tid)
}

/// Whether thread `tid` must wait for its win32k call. It is ended later if so.
pub(crate) unsafe fn hold(handler: &ExecNtHandler, tid: u64) -> bool {
    if !has_running_call(tid) {
        return false;
    }
    let caller = handler.thread_runtime.get_by_tid(tid).and_then(|runtime| {
        let lifetime = handler.pm.thread_lifetime(u32::try_from(tid).ok()?)?;
        ProviderLogicalCaller::capture(runtime.binding(), lifetime).ok()
    });
    let held = &mut *core::ptr::addr_of_mut!(HELD);
    if let Some(caller) = caller.filter(|caller| !held.contains(caller)) {
        {
            let _durable = crate::allocator::enter_durable();
            held.push(caller);
        }
        print_str(b"[thread-term] waits for its win32k call tid=");
        print_u64(tid);
        print_str(b"\n");
    }
    true
}

/// End the threads whose call has ended. The call has answered its thread, so this comes before
/// the root can receive the thread's next one. What else a termination waits for has its own
/// owner, which tries again. Returns whether it ended any.
pub(crate) unsafe fn redrive_before_receive(handler: &mut ExecNtHandler) -> bool {
    let is_due = (&*core::ptr::addr_of!(HELD)).iter()
        .any(|caller| !has_running_call(u64::from(caller.thread().thread_id())));
    if !is_due || !executive_ingress::ordinary_autonomous_retirement_scope() {
        return false;
    }
    let mut index = 0;
    for _ in 0..(&*core::ptr::addr_of!(HELD)).len() {
        let caller = (&*core::ptr::addr_of!(HELD))[index];
        if has_running_call(u64::from(caller.thread().thread_id())) {
            index += 1;
            continue;
        }
        // The termination can hold threads too. They go to the end.
        (&mut *core::ptr::addr_of_mut!(HELD)).remove(index);
        let _message = ipc_message::SavedMessageBuffer::capture();
        if hosted_termination::reconcile(handler, caller) {
            let _ = handler.try_delete_hosted_process_object(caller.process().pid);
            handler.refresh_process_manager_gates();
        }
    }
    true
}
