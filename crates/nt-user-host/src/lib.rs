//! # `nt-user-host` — User Process Host + official ntdll bootstrap
//!
//! The seL4-hosted user-mode side (spec: NT User Process Host + Official ntdll Bootstrap): the
//! [`WindowsProfile`], PEB/TEB/`KUSER_SHARED_DATA` byte-layout builders, a [`UserProcessHost`] that
//! owns a process ([`nt_process`]) + its PEB/TEB/KUSER user VAs, and [`KernelServices`] — the
//! [`nt_syscall::NativeSyscallHandler`] that wires the native syscall dispatcher to the real
//! subsystems (registry / filesystem / address space / process manager / KUSER time). `no_std` + `alloc`.

#![no_std]

extern crate alloc;

pub mod commit_release;
pub mod named_token;
pub mod object_wait;
pub mod slot_hint;
pub mod startup_wait_observation;
pub mod service_wait_trace;
#[cfg(test)]
mod service_wait_trace_tests;
pub mod startup_thread_sample;
#[cfg(test)]
#[path = "startup_thread_sample_tests.rs"]
mod startup_thread_sample_tests;
pub mod thread_alert;
pub mod current_apc;
pub mod dispatcher_state;
pub mod bootstrap_store;
pub mod bootstrap_receive;
pub mod dispatcher_deadlines;
pub mod provider_dispatcher_backend;
pub mod provider_wait_selection;
pub mod pending_caller;
pub mod fenced_reply;
pub mod delivered_call_witness;
pub mod hosted_return_target;
pub mod receive_child_barrier;
pub mod receive_settlement_state;
pub mod receive_boundary_refusal;
pub mod receive_page_progress;
pub mod receive_child_fault;
pub mod receive_stop_receipt;
pub mod receive_page_claim_owner;
#[cfg(test)]
mod receive_page_progress_tests;
pub mod pending_receive_child;
pub mod receive_child_pagein;
pub mod retained_owner_table;
pub mod durable_context_lease;
#[cfg(test)]
mod durable_context_lease_tests;
pub mod returned_pump_owner;
pub mod callback_resume_owner;
pub mod win32k_dispatch_outcome;
pub mod pump_exclusive_stop;
#[cfg(test)]
mod win32k_dispatch_outcome_tests;
#[cfg(test)]
mod returned_pump_owner_tests;
#[cfg(test)]
mod retained_owner_table_tests;
pub mod root_handoff_readmission;
pub mod hosted_reply_owner_classification;
pub mod hosted_thread_park;
#[cfg(test)]
#[path = "hosted_reply_owner_classification_tests.rs"]
mod hosted_reply_owner_classification_tests;
pub mod root_executor_turn;
#[cfg(test)]
#[path = "root_executor_turn_tests.rs"]
mod root_executor_turn_tests;

mod mechanism;
mod ntdll;
mod profile;
pub mod process_identity;
pub mod keyed_event;
pub mod named_object_admission;
pub mod keyed_wait;
pub mod entered_spawn_abort;
pub mod initial_creation_progress;
pub mod process_observation;
pub mod native_io_attribution;
#[cfg(test)]
mod native_io_attribution_tests;
pub mod desktop_launch;
pub mod provider_alias_bank;
pub mod provider_finalization;
pub mod process_create_callout;
pub mod provider_file_close;
pub mod native_call_owner;
pub mod gui_exit;
pub mod gui_client_info_snapshot;
pub mod win32k_teb;
pub mod win32k_process_heap;
pub mod win32k_threadinfo;
pub mod loaded_module_lookup;
#[cfg(test)]
#[path = "loaded_module_lookup_tests.rs"]
mod loaded_module_lookup_tests;
#[cfg(test)]
#[path = "win32k_threadinfo_tests.rs"]
mod win32k_threadinfo_tests;
#[cfg(test)]
mod win32k_teb_tests;
pub mod provider_kernel_activation;
pub mod provider_ps_retirement;
pub mod provider_ps_callout;
pub mod provider_ps_exit_retry;
pub mod provider_kernel_pump;
pub mod provider_kernel_wait;
pub mod provider_kernel_yield;
pub mod provider_local_event_request;
pub mod component_pump;
pub mod pump_pause;
pub mod terminal_delivery;
pub mod yield_handoff;
#[cfg(test)]
#[path = "yield_handoff_tests.rs"]
mod yield_handoff_tests;
pub mod native_caller_subject;
pub mod keyed_event_security;
#[cfg(test)]
mod permanent_object_creation_tests;
pub mod ps_object_security;
pub mod token_object_security;
pub mod win32k_subject_lease;
pub mod win32k_object_security;
pub mod user_object_handles;
pub mod user_object_handle_wire;
pub mod routed_section_owner;
pub mod section_view_retirement;
pub mod provider_section_unmap;
pub mod provider_logical_caller;
pub mod vm_lock_owner;
pub mod provider_irp_requestor;
pub mod provider_subject;
pub mod ps_bootstrap;
pub mod registry_bootstrap;
pub mod registry_subject;
pub mod provider_directory_name;
pub mod canonical_directory_backing;
pub mod canonical_directory_cleanup;
pub mod provider_directory_query;
pub mod provider_named_event;
pub mod provider_registry_callers;
pub mod provider_thread_projection;
pub mod physical_execution_restore;
pub mod provider_dispatch_clients;
mod services;
pub mod sched_context;
pub mod slot_recycle;
pub mod frame_recycle;
pub mod syscall_caller;
pub mod thread_binding;
pub mod win32k_busy_handback;
pub mod hosted_priority;
pub mod thread_priority_transition;
pub mod thread_physical_placement;
pub mod processor_route;
pub mod processor_deferred_query;
pub mod timer_worker_protocol;
pub mod deferred_timer_call;
#[cfg(test)]
mod processor_route_tests;
pub mod main_spawn_publication;
pub mod one_shot_thread_retirement;
pub mod thread_alias_journal;
pub mod client_alias_window;
pub mod client_alias_registry;
pub mod thread_prefetch_journal;
pub mod thread_construction;
pub mod thread_endpoint;
pub mod thread_publication;
pub mod thread_pending;
pub mod thread_memory_access;
pub mod thread_memory_retirement_access;
pub mod thread_charge_retirement;
pub mod thread_stack_release;
pub mod thread_resources;
pub mod worker_lane_layout;
pub mod thread_registry;
pub mod thread_reconciliation;
pub mod thread_retirement;
pub mod thread_rollback;
pub mod thread_slot;
pub mod thread_suspend;
pub mod thread_exit_dispatch;

use alloc::vec::Vec;

pub use mechanism::{
    MechanismError, ProcessDeletionCandidate, ProcessDeletionCandidateTable, ProcessDeletionPhase,
    ProcessMechanism, ProcessMechanismTable, ThreadMechanism, ThreadMechanismKind,
    ThreadMechanismTable,
};
pub use ntdll::{NtdllExport, NtdllImage};
pub use profile::{
    build_kuser_shared_data, build_kuser_shared_data_with_cookie, build_peb, build_teb, kuser_off,
    peb_off, read_u32, read_u64, teb_off, WindowsProfile, KUSER_SHARED_DATA_VA,
};
pub use services::KernelServices;

// A deterministic user-VA layout for the first hosted process (spec §14).
const PEB_VA: u64 = 0x0000_0001_0000_0000;
const TEB_VA: u64 = 0x0000_0001_0001_0000;
const IMAGE_BASE_VA: u64 = 0x0000_0001_4000_0000;
const STACK_BASE: u64 = 0x0000_0001_0010_0000;
const STACK_LIMIT: u64 = 0x0000_0001_000F_0000; // 64 KiB stack

/// A hosted user process: the [`nt_process`] process + its PEB/TEB/KUSER user-mode structures
/// (spec §8.2). v0.1 builds the structures eagerly at fixed VAs.
pub struct UserProcessHost {
    profile: WindowsProfile,
    process_id: u32,
    main_thread_id: u32,
    peb: Vec<u8>,
    teb: Vec<u8>,
    kuser: Vec<u8>,
}

impl UserProcessHost {
    /// Launch a hosted process from a [`KernelServices`] (spec §8.1, §14): create the process +
    /// its main thread, and build the PEB/TEB/`KUSER_SHARED_DATA` for the profile.
    pub fn launch(services: &mut KernelServices, image_file_name: &str, entry_point: u64) -> Self {
        let profile = services.profile;
        let pid = services.pm.create_process(image_file_name, None, None);
        let tid = services
            .pm
            .create_thread(pid, entry_point, 0, false)
            .unwrap();

        let peb = build_peb(&profile, IMAGE_BASE_VA, 0, 0, 0);
        let teb = build_teb(TEB_VA, PEB_VA, STACK_BASE, STACK_LIMIT, pid, tid);
        let kuser = build_kuser_shared_data(&profile, services.system_time_100ns, 1);

        UserProcessHost {
            profile,
            process_id: pid,
            main_thread_id: tid,
            peb,
            teb,
            kuser,
        }
    }

    pub fn process_id(&self) -> u32 {
        self.process_id
    }
    pub fn main_thread_id(&self) -> u32 {
        self.main_thread_id
    }
    pub fn profile(&self) -> WindowsProfile {
        self.profile
    }
    pub fn peb(&self) -> &[u8] {
        &self.peb
    }
    pub fn teb(&self) -> &[u8] {
        &self.teb
    }
    pub fn kuser_shared_data(&self) -> &[u8] {
        &self.kuser
    }
    pub fn peb_va(&self) -> u64 {
        PEB_VA
    }
    pub fn teb_va(&self) -> u64 {
        TEB_VA
    }
}

#[cfg(test)]
mod tests;
