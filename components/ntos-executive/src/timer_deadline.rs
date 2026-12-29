//! Value-only owner deadlines combined with canonical global sources at one clock snapshot.

use super::*;

/// Backstop for work queued after the root's last queue scan but before Receive. Only the
/// ordinary root Receive arms it; a due timer consumes it, so active service turns do not poll.
const QUEUED_WORK_RECEIVE_POLL_INTERVAL_100NS: u64 = 2_500_000;
static QUEUED_WORK_RECEIVE_POLL_DEADLINE: AtomicU64 = AtomicU64::new(u64::MAX);

pub(super) fn arm_queued_work_receive_poll(now_100ns: u64) {
    let deadline = now_100ns
        .saturating_add(QUEUED_WORK_RECEIVE_POLL_INTERVAL_100NS)
        .min(u64::MAX - 1);
    let _ = QUEUED_WORK_RECEIVE_POLL_DEADLINE.compare_exchange(
        u64::MAX, deadline, Ordering::AcqRel, Ordering::Acquire,
    );
}

/// The ordinary receive owner has found work for the next root maintenance pass.
/// Preserve an earlier shot; do not enter that work or publish a nested timer retry.
pub(super) fn expedite_queued_work_receive_poll(now_100ns: u64) {
    QUEUED_WORK_RECEIVE_POLL_DEADLINE.fetch_min(now_100ns.min(u64::MAX - 1), Ordering::AcqRel);
}

fn queued_work_receive_poll_deadline() -> Option<u64> {
    let deadline = QUEUED_WORK_RECEIVE_POLL_DEADLINE.load(Ordering::Acquire);
    (deadline != u64::MAX).then_some(deadline)
}

pub(super) fn queued_work_receive_poll_wake_due(now_100ns: u64) -> u64 {
    let Some(deadline) = queued_work_receive_poll_deadline() else { return 0 };
    if now_100ns < deadline { return 0; }
    u64::from(QUEUED_WORK_RECEIVE_POLL_DEADLINE.compare_exchange(
        deadline, u64::MAX, Ordering::AcqRel, Ordering::Acquire,
    ).is_ok())
}

pub(super) struct OwnerDeadlines {
    pub dispatcher: nt_user_host::dispatcher_deadlines::DispatcherDeadlines,
    pub hosted_zw_wait: Option<u64>,
    pub hosted_file_entry_zw_wait: Option<u64>,
    pub user_timer: Option<u64>,
    pub job_time: Option<u64>,
    pub component_resume: Option<u64>,
    pub root_receive_restore: Option<u64>,
    pub primary_alias: Option<u64>,
    pub hosted_spawn_abort: Option<u64>,
}

/// How many owners the registry holds.
pub(super) const OWNER_COUNT: usize = 78;

/// The one registry of root-polled owners (#656): each owner's next deadline at this snapshot
/// and the timer source it arms. The idle receive and every parked receive arm from it, so an
/// owner registered here is never stranded by a receive that does not know it.
/// Retry owners may reconcile retained demand at this snapshot. No notification acknowledgment,
/// wait selection, hardware rearm or provider execution occurs here.
/// Candidate order preserves the established equal-deadline source precedence.
pub(super) unsafe fn owners(
    now: nt_time::TimeSnapshot,
    owner: OwnerDeadlines,
) -> [(Option<u64>, u64); OWNER_COUNT] {
    // Only the validation profile compiles the retained source-probe owner.
    #[cfg(feature = "source-irp-integration")]
    let source_irp_probe = win32k_glue::source_irp_integration::next_deadline();
    #[cfg(not(feature = "source-irp-integration"))]
    let source_irp_probe = None;
    [
        (owner.dispatcher.delay, DELAY_TIMER_SOURCE_DELAY_QUEUE),
        (
            object_waiter_next_deadline(now),
            DELAY_TIMER_SOURCE_EVENT_WAIT,
        ),
        (
            (&*core::ptr::addr_of!(KEYED_WAITERS)).next_deadline(now),
            DELAY_TIMER_SOURCE_KEYED_WAIT,
        ),
        (
            (&*core::ptr::addr_of!(KEYED_RELEASE_WAITERS)).next_deadline(now),
            DELAY_TIMER_SOURCE_KEYED_RELEASE,
        ),
        (
            (&*core::ptr::addr_of!(IO_COMPLETION_WAITERS)).next_deadline(now),
            DELAY_TIMER_SOURCE_IO_COMPLETION,
        ),
        (owner.user_timer, DELAY_TIMER_SOURCE_USER_TIMER),
        (thread_alert::next_deadline(now), DELAY_TIMER_SOURCE_THREAD_ALERT),
        (wake_boost::next_deadline(), DELAY_TIMER_SOURCE_BOOST_SAMPLE),
        (service_sec_image::lpc_receive_wait_next_deadline(now), DELAY_TIMER_SOURCE_LPC_RECEIVE),
        (
            service_sec_image::provider_wait_next_deadline(now),
            DELAY_TIMER_SOURCE_PROVIDER_WAIT,
        ),
        (
            owner.dispatcher.provider_timer,
            DELAY_TIMER_SOURCE_PROVIDER_TIMER,
        ),
        (
            driver_launch::hosted_driver_timer_next_deadline(now),
            DELAY_TIMER_SOURCE_HOSTED_KERNEL_TIMER,
        ),
        (
            driver_launch::hosted_driver_wait_next_deadline(now),
            DELAY_TIMER_SOURCE_HOSTED_DRIVER,
        ),
        (owner.hosted_zw_wait, DELAY_TIMER_SOURCE_HOSTED_ZW_WAIT),
        (owner.hosted_file_entry_zw_wait, DELAY_TIMER_SOURCE_HOSTED_FILE_ENTRY_ZW_WAIT),
        (
            driver_launch::hosted_driver_dynamic_delete::next_deadline(),
            DELAY_TIMER_SOURCE_HOSTED_DYNAMIC_DELETE,
        ),
        (
            driver_launch::hosted_provider_export_lane::next_deadline(),
            DELAY_TIMER_SOURCE_HOSTED_PROVIDER_STARTUP_RESTORE,
        ),
        (
            spawn_hosts::shared_ingress::owner::runtime::nested::next_abort_deadline(),
            DELAY_TIMER_SOURCE_NESTED_ACQUIRE_ABORT,
        ),
        (
            spawn_hosts::shared_ingress::owner::runtime::autonomous_retirement_next_deadline(),
            DELAY_TIMER_SOURCE_AUTONOMOUS_RETIREMENT,
        ),
        (
            spawn_hosts::autonomous_continuation_next_deadline(),
            DELAY_TIMER_SOURCE_AUTONOMOUS_CONTINUATION,
        ),
        (
            win32k_glue::win32k_startup_restore_next_deadline(),
            DELAY_TIMER_SOURCE_WIN32K_STARTUP_RESTORE,
        ),
        (
            service_sec_image::kernel_provider_activation::yield_retry::next_deadline(),
            DELAY_TIMER_SOURCE_KERNEL_YIELD_RETRY,
        ),
        (
            service_sec_image::kernel_provider_activation::resumed_next_deadline(),
            DELAY_TIMER_SOURCE_KERNEL_RESUMED_SOURCE,
        ),
        (
            driver_launch::hosted_acpi_pci_route_recovery_next_deadline(now.monotonic_100ns),
            DELAY_TIMER_SOURCE_ACPI_PCI_ROUTE_RECOVERY,
        ),
        (owner.job_time, DELAY_TIMER_SOURCE_JOB_TIME),
        (
            driver_launch::system_shutdown::next_deadline(),
            DELAY_TIMER_SOURCE_SYSTEM_SHUTDOWN,
        ),
        (
            cm_key_ownership::next_deadline(),
            DELAY_TIMER_SOURCE_CM_KEY_CLEANUP,
        ),
        (
            cm_snapshot_ownership::next_deadline(),
            DELAY_TIMER_SOURCE_CM_SNAPSHOT_CLEANUP,
        ),
        (
            registry_mutation_work::next_deadline(),
            DELAY_TIMER_SOURCE_REGISTRY_MUTATION,
        ),
        (mutable_hive_mutation_work::next_deadline(now.monotonic_100ns),
            DELAY_TIMER_SOURCE_MUTABLE_HIVE_WORK),
        (section_metadata_work::next_deadline(), DELAY_TIMER_SOURCE_SECTION_METADATA),
        (process_image_snapshot_work::next_deadline(),
            DELAY_TIMER_SOURCE_PROCESS_IMAGE_SNAPSHOT),
        (section_pagein_work::next_deadline(), DELAY_TIMER_SOURCE_SECTION_PAGEIN),
        (completion_retry::next_deadline(), DELAY_TIMER_SOURCE_COMPLETION_RETRY),
        (provider_section_map_work::next_deadline(), DELAY_TIMER_SOURCE_PROVIDER_SECTION_MAP),
        (provider_section_map_broker::next_deadline(), DELAY_TIMER_SOURCE_WIN32K_SECTION_MAP_CAPTURE),
        (native_image_pagein_work::next_deadline(), DELAY_TIMER_SOURCE_NATIVE_IMAGE_PAGEIN),
        (vm_lock_pagein_work::next_deadline(), DELAY_TIMER_SOURCE_VM_LOCK_PAGEIN),
        (vm_copy_work::next_deadline(), DELAY_TIMER_SOURCE_VM_COPY),
        (native_alpc_send_receive_work::next_deadline(), DELAY_TIMER_SOURCE_ALPC_TIMEOUT),
        (service_sec_image::section_writeback_work::next_deadline(),
            DELAY_TIMER_SOURCE_SECTION_WRITEBACK),
        (service_sec_image::section_extend_work::next_deadline(),
            DELAY_TIMER_SOURCE_SECTION_EXTEND),
        (service_sec_image::pagefile_work::next_deadline(now.monotonic_100ns), DELAY_TIMER_SOURCE_PAGEFILE),
        (service_sec_image::pagefile_create_work::next_deadline(),
            DELAY_TIMER_SOURCE_PAGEFILE_CREATE),
        (driver_launch::hosted_driver_image_fetch::next_deadline(),
            DELAY_TIMER_SOURCE_DRIVER_IMAGE),
        (native_directory_open_work::next_deadline(), DELAY_TIMER_SOURCE_NATIVE_DIRECTORY_OPEN),
        (native_file_target_open_work::next_deadline(),
            DELAY_TIMER_SOURCE_NATIVE_FILE_TARGET_OPEN),
        (native_directory_effect_work::next_deadline(),
            DELAY_TIMER_SOURCE_NATIVE_DIRECTORY_EFFECT),
        (provider_section_broker::metadata_next_deadline(), DELAY_TIMER_SOURCE_PROVIDER_SECTION),
        (provider_section_broker::nested_next_deadline(), DELAY_TIMER_SOURCE_PROVIDER_SECTION),
        (gdi_routed_image_work::next_deadline(), DELAY_TIMER_SOURCE_GDI_ROUTED_IMAGE),
        (hosted_kernel_win32k_source_armed::next_deadline(), DELAY_TIMER_SOURCE_SOURCE_ARMED),
        (provider_win32k_subject::next_assign_deadline(), DELAY_TIMER_SOURCE_SUBJECT_ASSIGN),
        (service_sec_image::win32k_file_object_device_name_next_deadline(),
            DELAY_TIMER_SOURCE_WIN32K_FILE_OBJECT_DEVICE_NAME),
        (driver_launch::source_pnp_capture_next_deadline(),
            DELAY_TIMER_SOURCE_SOURCE_PNP_CAPTURE),
        (driver_launch::source_ioctl_capture_next_deadline(),
            DELAY_TIMER_SOURCE_SOURCE_IOCTL_CAPTURE),
        (driver_launch::source_fsd_capture_next_deadline(),
            DELAY_TIMER_SOURCE_SOURCE_FSD_CAPTURE),
        (driver_launch::win32k_buffered_ioctl_capture_next_deadline(), DELAY_TIMER_SOURCE_WIN32K_IOCTL_CAPTURE),
        (driver_launch::win32k_async_read_capture_next_deadline(), DELAY_TIMER_SOURCE_WIN32K_READ_CAPTURE),
        (driver_launch::win32k_file_query_capture_next_deadline(), DELAY_TIMER_SOURCE_WIN32K_QUERY_CAPTURE),
        (driver_launch::hosted_win32k_create_capture_next_deadline(),
            DELAY_TIMER_SOURCE_WIN32K_CREATE_CAPTURE),
        (service_sec_image::win32k_process_query_next_deadline(),
            DELAY_TIMER_SOURCE_WIN32K_PROCESS_QUERY),
        (source_irp_probe, DELAY_TIMER_SOURCE_SOURCE_IRP_PROBE),
        (
            provider_directory_broker::next_deadline(),
            DELAY_TIMER_SOURCE_PROVIDER_DIRECTORY,
        ),
        (
            driver_launch::hosted_file_retry_deadline(now.monotonic_100ns),
            DELAY_TIMER_SOURCE_HOSTED_FILE_RETRY,
        ),
        (
            driver_launch::mounted_native_block_timer_deadline(now.monotonic_100ns),
            DELAY_TIMER_SOURCE_MOUNTED_NATIVE_BLOCK,
        ),
        (
            driver_launch::system_wal_batch_timer_deadline(now.monotonic_100ns),
            DELAY_TIMER_SOURCE_SYSTEM_WAL_BATCH,
        ),
        (owner.component_resume, DELAY_TIMER_SOURCE_COMPONENT_RESUME),
        (owner.root_receive_restore, DELAY_TIMER_SOURCE_ROOT_RECEIVE_RESTORE_RETRY),
        (queued_work_receive_poll_deadline(), DELAY_TIMER_SOURCE_QUEUED_WORK_RECEIVE_POLL),
        (installer_child_span_census::next_gap_deadline(),
            DELAY_TIMER_SOURCE_INSTALLER_CLOSE_GAP),
        (owner.primary_alias, DELAY_TIMER_SOURCE_PRIMARY_ALIAS_RETRY),
        (owner.hosted_spawn_abort, DELAY_TIMER_SOURCE_HOSTED_SPAWN_ABORT),
        (
            service_sec_image::system_wal_fold_next_deadline(),
            DELAY_TIMER_SOURCE_SYSTEM_WAL_FOLD,
        ),
        (
            service_sec_image::volume_lazy_flush_deadline(),
            DELAY_TIMER_SOURCE_VOLUME_LAZY_FLUSH,
        ),
        (watchdog_deadline(), DELAY_TIMER_SOURCE_WATCHDOG),
        (
            driver_launch::hosted_dpc_next_deadline(now.monotonic_100ns),
            DELAY_TIMER_SOURCE_HOSTED_DPC,
        ),
        (
            driver_launch::hosted_irq_retry_next_deadline(),
            DELAY_TIMER_SOURCE_HOSTED_IRQ_RETRY,
        ),
    ]
}
