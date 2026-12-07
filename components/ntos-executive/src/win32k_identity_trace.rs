//! #680: bounded, read-only evidence of which thread identity a win32k lane has installed.
//!
//! A lane's current thread (KPCR.CurrentThread) must always be the thread of the dispatch
//! running on that lane: the parked dispatch after a wait or nested return, and the nested
//! caller while a nested dispatch runs. Each line names the installed thread and the thread
//! the running dispatch belongs to. A line is printed whenever the two differ, and otherwise
//! only for the first `SAMPLES` events of each kind. Nothing here changes identity or state.

use super::*;

const SAMPLES: u64 = 64;
static RESOURCE_SAMPLES: AtomicU64 = AtomicU64::new(0);
static SWITCH_SAMPLES: AtomicU64 = AtomicU64::new(0);

/// The thread a dispatch belongs to, from its caller's thread id.
#[derive(Clone, Copy)]
struct ExpectedThread {
    tid: u64,
    ethread: u64,
}

unsafe fn expected_thread(tid: u64) -> ExpectedThread {
    let ethread = thread_context_index_for_tid(tid).map_or(0, |index| thread_ctx_ethread(index));
    ExpectedThread { tid, ethread }
}

/// The innermost dispatch active on this lane and its hosted caller, if it has one.
unsafe fn lane_dispatch() -> (u64, Option<ExpectedThread>) {
    let Some(activation) = active_provider_stack_event_activation() else {
        return (0, None);
    };
    let owner = {
        let _metadata = ProviderMetadataGuard::acquire();
        (&*core::ptr::addr_of!(WIN32K_STACK_EVENT_ACTIVATIONS))
            .as_ref()
            .and_then(|activations| activations.owner(activation).ok())
            .flatten()
    };
    let caller = owner.and_then(|owner| match owner.caller {
        nt_provider_wait::SuspensionCaller::Hosted(client) => {
            Some(expected_thread(client.client_tid))
        }
        _ => None,
    });
    (activation.dispatch_id, caller)
}

fn admit(samples: &AtomicU64, mismatch: bool) -> Option<u64> {
    let sample = samples.fetch_add(1, Ordering::Relaxed) + 1;
    (mismatch || sample <= SAMPLES).then_some(sample)
}

unsafe fn print_lane() {
    let kpcr = current_kpcr_va();
    print_str(b" lane=");
    print_u64(
        WIN32K_PHYSICAL_KPCR_LAYOUT
            .ordinal(kpcr)
            .map_or(u64::MAX, |ordinal| ordinal as u64),
    );
    print_str(b" lane-tid=");
    print_u64(current_lane_ids().thread_id.load(Ordering::Relaxed));
}

/// A shared ERESOURCE acquire, or a release of a resource held shared, by `thread`.
pub(super) unsafe fn trace_shared_resource(operation: &[u8], resource: u64, thread: u64) {
    let (dispatch, caller) = lane_dispatch();
    let mismatch = caller.is_some_and(|caller| caller.ethread != thread);
    let Some(sample) = admit(&RESOURCE_SAMPLES, mismatch) else {
        return;
    };
    print_str(b"[win32k-identity] resource op=");
    print_str(operation);
    print_str(b" sample=");
    print_u64(sample);
    print_str(b" resource=");
    print_win32k_hex64(resource);
    print_str(b" current-thread=");
    print_win32k_hex64(thread);
    print_lane();
    print_str(b" dispatch=");
    print_u64(dispatch);
    print_str(b" dispatch-tid/thread=");
    print_u64(caller.map_or(0, |caller| caller.tid));
    print_str(b"/");
    print_win32k_hex64(caller.map_or(0, |caller| caller.ethread));
    print_str(b" mismatch=");
    print_u64(mismatch as u64);
    print_str(b"\n");
}

/// An identity switch at `site` that must leave `expected_tid`'s thread installed. A nested
/// install names the parked dispatch it runs above; a restore names the dispatch it returns to.
pub(super) unsafe fn trace_identity_switch(site: &[u8], parked_dispatch: u64, expected_tid: u64) {
    let installed = current_ethread();
    let expected = expected_thread(expected_tid);
    let mismatch = expected.ethread != 0 && expected.ethread != installed;
    let Some(sample) = admit(&SWITCH_SAMPLES, mismatch) else {
        return;
    };
    let (dispatch, _) = lane_dispatch();
    print_str(b"[win32k-identity] switch site=");
    print_str(site);
    print_str(b" sample=");
    print_u64(sample);
    print_str(b" installed-thread=");
    print_win32k_hex64(installed);
    print_str(b" expected-tid/thread=");
    print_u64(expected.tid);
    print_str(b"/");
    print_win32k_hex64(expected.ethread);
    print_lane();
    print_str(b" dispatch=");
    print_u64(dispatch);
    print_str(b" parked-dispatch=");
    print_u64(parked_dispatch);
    print_str(b" mismatch=");
    print_u64(mismatch as u64);
    print_str(b"\n");
}
