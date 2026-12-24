// What the win32k provider pool lock needs from the executive, for fixtures that compile the
// production lock source. Included as text into the generated fixture.

/// Which side of the image takes the lock: a provider lane, or root.
static ON_LANE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
fn on_provider_lane_stack() -> bool { ON_LANE.load(std::sync::atomic::Ordering::Relaxed) }

/// A suspended holder refuses its dispatch. A runnable one runs and releases its own hold.
static HOLDER_RUNNABLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
unsafe fn hand_off_to_lane_stack(stack_pointer: u64) -> nt_hosted_runtime::HolderHandoff {
    if !HOLDER_RUNNABLE.load(std::sync::atomic::Ordering::Relaxed) {
        return nt_hosted_runtime::HolderHandoff::NotRunnable;
    }
    let lock = &*((WIN32K_POOL_VADDR + shared_pool::LOCK_OFFSET)
        as *const std::sync::atomic::AtomicU64);
    let holder = nt_hosted_runtime::HostedPoolLockHolder::Component { stack_pointer };
    nt_hosted_runtime::release_hosted_pool_lock(lock, holder).unwrap();
    nt_hosted_runtime::HolderHandoff::Dispatched
}

fn trace_root_busy(
    _: u64, _: nt_hosted_runtime::RootPoolRefusal, _: &'static std::panic::Location<'static>,
) {}
