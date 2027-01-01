//! Work that still needs a hosted thread's runtime: a saved Reply, an address space or a
//! continuation. Its TCB is deleted only when nothing here is left, because the deletion recycles
//! the capability slot the runtime names. Each owner retries the termination when it is done.

use super::*;
use crate::driver_launch::hosted_driver_image_fetch;
use crate::service_sec_image::{
    pagefile_create_work, pagefile_work, section_extend_work, section_writeback_work,
};
use crate::spawn_hosts::shared_ingress::owner::runtime as ingress;

pub(crate) unsafe fn of_thread(tid: u64) -> bool {
    (&*core::ptr::addr_of!(SYNCHRONOUS_FILE_WAITERS)).has_runtime_dependency_for_thread(tid)
        || object_wait_apc::has_thread(tid)
        || object_wait_reply::has_thread(tid)
        || pending_file_apc::has_thread(tid)
        || current_apc::has_thread(tid)
        || registry_mutation_work::has_thread(tid)
        || mutable_hive_mutation_work::has_thread(tid)
        || ingress::has_deferred_processor_thread(tid)
        || ingress::has_deferred_timer_thread(tid)
        || section_metadata_work::has_thread(tid)
        || process_image_snapshot_work::has_thread(tid)
        || hosted_spawn_uncertainty::has_thread(tid)
        || section_pagein_work::has_thread(tid)
        || native_image_pagein_work::has_thread(tid)
        || vm_lock_pagein_work::has_thread(tid)
        || vm_copy_work::has_thread(tid)
        || section_writeback_work::has_thread(tid)
        || section_extend_work::has_thread(tid)
        || pagefile_work::has_thread(tid)
        || pagefile_create_work::has_thread(tid)
        || hosted_driver_image_fetch::has_thread(tid)
}

/// The same for every thread of process `pi` but `preserve_tid`.
pub(crate) unsafe fn of_process(pi: usize, preserve_tid: Option<u64>) -> bool {
    (&*core::ptr::addr_of!(SYNCHRONOUS_FILE_WAITERS)).has_runtime_dependency_matching(|waiter| {
        waiter.pi as usize == pi && preserve_tid != Some(waiter.tid)
    })
        || object_wait_apc::has_process(pi, preserve_tid)
        || object_wait_reply::has_process(pi, preserve_tid)
        || pending_file_apc::has_process(pi, preserve_tid)
        || current_apc::has_process(pi, preserve_tid)
        || registry_mutation_work::has_process(pi, preserve_tid)
        || mutable_hive_mutation_work::has_process(pi, preserve_tid)
        || ingress::has_deferred_processor_process(pi, preserve_tid)
        || ingress::has_deferred_timer_process(pi, preserve_tid)
        || section_metadata_work::has_process(pi, preserve_tid)
        || process_image_snapshot_work::has_process(pi, preserve_tid)
        || hosted_spawn_uncertainty::has_process(pi, preserve_tid)
        || section_pagein_work::has_process(pi, preserve_tid)
        || native_image_pagein_work::has_process(pi, preserve_tid)
        || vm_lock_pagein_work::has_process(pi, preserve_tid)
        || vm_copy_work::has_process(pi, preserve_tid)
        || section_writeback_work::has_process(pi, preserve_tid)
        || section_extend_work::has_process(pi, preserve_tid)
        || pagefile_work::has_process(pi, preserve_tid)
        || pagefile_create_work::has_process(pi, preserve_tid)
        || hosted_driver_image_fetch::has_process(pi, preserve_tid)
}
