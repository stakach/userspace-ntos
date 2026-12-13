//! Bounded read-only component wait and Event state evidence for desktop startup.

use super::component_continuation::PendingComponentDispatch;
use super::*;

/// The initial process callout parks before its execution role commits. Follow
/// the retained InitialThread destination from the exact live source instead of
/// requiring the child role to be published already.
pub(crate) unsafe fn sample_precommit_initial_wait(
    handler: &ExecNtHandler,
    source: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
    ordinal: u64,
) {
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let mut matched = 0u64;
    for (_, frame) in lanes.frames() {
        let ComponentNativeContinuation::Hosted(hosted) = &frame.continuation else {
            continue;
        };
        let HostedContinuationDestination::InitialThread(origin) = hosted.destination else {
            continue;
        };
        if origin.source() != source {
            continue;
        }
        let child = origin.target();
        let Some(image) = handler.hosted_process_image(child.pi) else {
            continue;
        };
        let target = nt_exe_image::SpawnTarget::from_image(image);
        if target.role != nt_exe_image::HostedProcessRole::InteractiveShellBootstrap
            || handler.capture_process_identity(child.pi) != Some(child.process)
            || handler.hosted_process_generation(child.pi) != Some(target.generation)
        {
            continue;
        }
        matched += 1;
        if matched > 4 {
            continue;
        }
        let lifetime = u32::try_from(child.tid)
            .ok()
            .and_then(|tid| handler.pm.thread_lifetime(tid));
        sample_initial_component_wait(
            handler,
            target,
            child,
            lifetime,
            ordinal,
            b"userinit-precommit",
        );
    }
    if matched > 4 {
        print_str(b"[initial-component-wait] extra-precommit-targets=");
        print_u64(matched - 4);
        print_str(b"\n");
    }
}

/// Read only the current generation's retained Winlogon or Userinit main-thread
/// continuation. A wait ID or Event slot alone is not authority after reuse.
pub(crate) unsafe fn sample_initial_component_wait(
    handler: &ExecNtHandler,
    target: nt_exe_image::SpawnTarget,
    binding: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
    lifetime: Option<nt_process::ThreadLifetime>,
    ordinal: u64,
    label: &[u8],
) {
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let mut matched = 0u64;
    for (lane, frame) in lanes.frames() {
        let Some(client) = frame.owner.hosted_client() else {
            continue;
        };
        if client.client_pi as usize != target.pi
            || client.client_generation != target.generation
            || client.client_tid != binding.tid
            || client.client_badge != binding.badge
        {
            continue;
        }
        let ComponentNativeContinuation::Hosted(hosted) = &frame.continuation else {
            continue;
        };
        matched += 1;
        if matched > 4 {
            continue;
        }
        let (wait_id, object_type, event_id, event_generation) = match &hosted.pending {
            PendingComponentDispatch::Provider(pending)
                if pending.request.header.object_count != 0 =>
            {
                let first = pending.request.objects[0];
                (
                    pending.request.header.wait_id,
                    first.object_type,
                    first.object_id,
                    first.object_generation,
                )
            }
            _ => (0, 0, 0, 0),
        };
        let event = (object_type == nt_provider_wait::ProviderWaitObjectType::Event as u32)
            .then(|| nt_kernel_exec::EventObjectId::from_wire_parts(event_id, event_generation))
            .flatten()
            .and_then(|id| handler.event_objects.snapshot(id).ok());
        let signal = event.and_then(|snapshot| {
            handler
                .events
                .query_existing(snapshot.native_identity)
                .map(|(_, state)| state)
        });
        let source = match hosted.destination {
            HostedContinuationDestination::InitialThread(origin) => Some(origin.source()),
            HostedContinuationDestination::Win32k => None,
        };
        let event_owner = event.map(|snapshot| match snapshot.owner {
            nt_kernel_exec::EventObjectOwner::Process {
                process_id,
                process_generation,
            } => (1, process_id, process_generation),
            nt_kernel_exec::EventObjectOwner::Provider { domain, generation } => {
                (2, domain, generation)
            }
        });
        let phase = match &frame.phase {
            nt_component_suspension::SuspensionPhase::Waiting => 1,
            nt_component_suspension::SuspensionPhase::Selected { .. } => 2,
            nt_component_suspension::SuspensionPhase::Resuming { .. } => 3,
            nt_component_suspension::SuspensionPhase::ResumingChildParked { .. } => 4,
            nt_component_suspension::SuspensionPhase::ResumingChildQuarantined { .. } => 5,
            nt_component_suspension::SuspensionPhase::ResumeRefused { .. } => 6,
            nt_component_suspension::SuspensionPhase::Cancelled { .. } => 7,
            nt_component_suspension::SuspensionPhase::MaintenanceWaiting { .. } => 8,
            nt_component_suspension::SuspensionPhase::MaintenanceReady { .. } => 9,
            nt_component_suspension::SuspensionPhase::MaintenanceResuming { .. } => 10,
            nt_component_suspension::SuspensionPhase::NestedTerminal => 11,
        };
        print_str(b"[initial-component-wait] role=");
        print_str(label);
        print_str(b" sample/pi/pgen/tid/tgen/lane/lane-gen/dispatch/sequence/phase/reply/wait/arbiter/object-type/event/event-gen/event-live/signal-known/signaled/owner-type/owner-id/owner-gen/native/body/wait-leases/signal-leases/source-pi/source-pgen/source-tid/source-badge/source-live/return-reply/return-ready=");
        for (position, value) in [
            ordinal,
            target.pi as u64,
            target.generation,
            binding.tid,
            lifetime.map_or(0, |lifetime| lifetime.generation()),
            lane.index as u64,
            lane.generation as u64,
            frame.owner.dispatch_id,
            frame.admission_sequence,
            phase,
            lanes
                .binding(lane)
                .ok()
                .map_or(0, |binding| binding.reply_object),
            wait_id,
            u64::from(
                wait_id != 0 && (&*core::ptr::addr_of!(PROVIDER_WAIT_ARBITER)).contains(wait_id),
            ),
            object_type as u64,
            event_id,
            event_generation,
            u64::from(event.is_some()),
            u64::from(signal.is_some()),
            u64::from(signal.unwrap_or(false)),
            event_owner.map_or(0, |owner| owner.0),
            event_owner.map_or(0, |owner| owner.1),
            event_owner.map_or(0, |owner| owner.2),
            event.map_or(0, |snapshot| snapshot.native_identity),
            event
                .and_then(|snapshot| snapshot.provider_body)
                .unwrap_or(0),
            event.map_or(0, |snapshot| snapshot.provider_wait_leases as u64),
            event.map_or(0, |snapshot| snapshot.signal_leases as u64),
            source.map_or(0, |source| source.pi as u64),
            source.map_or(0, |source| match source.process.generation {
                nt_types::ProcessGeneration::Hosted(generation)
                | nt_types::ProcessGeneration::Temporary(generation) => generation,
            }),
            source.map_or(0, |source| source.tid),
            source.map_or(0, |source| source.badge),
            u64::from(source.is_some_and(|source| {
                handler
                    .hosted_main_thread_sample_owner(source.pi)
                    .is_some_and(|(current, _)| current == source)
            })),
            hosted
                .return_target
                .delivery()
                .map_or(0, |reply| reply.reply_cap()),
            u64::from(hosted.return_target.can_resume()),
        ]
        .into_iter()
        .enumerate()
        {
            if position != 0 {
                print_str(b"/");
            }
            print_u64(value);
        }
        print_str(b"\n");
    }
    if matched == 0 {
        print_str(b"[initial-component-wait] role=");
        print_str(label);
        print_str(b" sample=");
        print_u64(ordinal);
        print_str(b" exact-frame=none\n");
    } else if matched > 4 {
        print_str(b"[initial-component-wait] additional-exact-frames=");
        print_u64(matched - 4);
        print_str(b"\n");
    }
}
