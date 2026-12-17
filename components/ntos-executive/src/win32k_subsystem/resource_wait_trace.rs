//! Sample the lifetime of one contended ERESOURCE ticket for frame correlation.

use super::{
    executive_resources_mut, process_context_index_for_pid, process_ctx_generation,
    process_ctx_pi, thread_context_index_for_ethread, thread_ctx_generation, thread_ctx_pi,
    thread_ctx_pid, thread_ctx_tid, TemporaryWaitEvent, WIN32K_CODE_VA, WIN32K_KUSER_SHARED_DATA_VA,
};
use core::{
    fmt::Write,
    sync::atomic::{AtomicU64, Ordering},
};
use nt_kernel_exec::executive_sync::{ResourceMode, ResourceWaitTicket};
use nt_printf::record::RecordBuffer;
use nt_provider_wait::{ProviderWaitOwner, SuspensionCaller};

static SAMPLES: AtomicU64 = AtomicU64::new(0);
type Record = RecordBuffer<768>;

pub(super) struct Observation {
    sample: u64,
    ticket: ResourceWaitTicket,
    resource: u64,
    waiter: u64,
    event_body: u64,
    event_id: u64,
}

impl Observation {
    /// Take one admission sample and keep its identity on the waiting stack.
    #[cold]
    #[inline(never)]
    pub(super) unsafe fn queued(
        resource: u64,
        waiter: u64,
        mode: ResourceMode,
        event: &TemporaryWaitEvent,
        ticket: ResourceWaitTicket,
    ) -> Option<Self> {
        let sample = SAMPLES.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        if sample == 0 || (sample > 32 && !sample.is_power_of_two()) {
            return None;
        }
        let observation = Self {
            sample,
            ticket,
            resource,
            waiter,
            event_body: event.body,
            event_id: event.id.raw(),
        };
        let mut record = observation.record("queued");
        let rva = resource.checked_sub(WIN32K_CODE_VA).filter(|rva| *rva < 1 << 28);
        match rva {
            Some(rva) => { let _ = write!(record, " image-rva={rva:#x}"); }
            None => { let _ = write!(record, " image-rva=unknown"); }
        }
        let _ = write!(
            record,
            " request-exclusive={} waiter-pi/pgen/tid=",
            u8::from(mode == ResourceMode::Exclusive)
        );
        append_thread(&mut record, waiter);
        if let Some(snapshot) = executive_resources_mut().ownership_snapshot(resource) {
            let _ = write!(
                record,
                " held-exclusive={} owner-count={}",
                u8::from(snapshot.exclusive),
                snapshot.owner_count
            );
            for (thread, recursion) in snapshot.owners.into_iter().take(snapshot.owner_count) {
                let _ = write!(record, " holder-ethread/recursion/pi/pgen/tid={thread:#x}/{recursion}/");
                append_thread(&mut record, thread);
            }
        } else {
            let _ = write!(record, " holders=unknown");
        }
        emit(record);
        Some(observation)
    }

    #[cold]
    #[inline(never)]
    pub(super) fn submitted(&self, wait_id: u64, owner: ProviderWaitOwner) {
        let mut record = self.record("submitted");
        let _ = write!(
            record,
            " provider-domain/gen/dispatch/wait-id={}/{}/{}/{wait_id}",
            owner.provider_domain, owner.provider_generation, owner.dispatch_id
        );
        match owner.caller {
            SuspensionCaller::Hosted(client) => {
                let _ = write!(
                    record,
                    " caller-pi/pgen/tid/badge={}/{}/{}/{}",
                    client.client_pi, client.client_generation, client.client_tid, client.client_badge
                );
            }
            SuspensionCaller::Kernel { lane } => {
                let _ = write!(record, " caller-lane/gen={}/{}", lane.index, lane.generation);
            }
        }
        emit(record);
    }

    #[cold]
    #[inline(never)]
    pub(super) fn settled(self, status: i32) {
        let mut record = self.record(if status == 0 { "completed" } else { "cancelled" });
        let _ = write!(record, " status={:#010x}", status as u32);
        emit(record);
    }

    fn record(&self, phase: &str) -> Record {
        let mut record = Record::new();
        let _ = write!(
            record,
            "[win32k-resource-observation] phase={phase} sample/ticket/resource/ethread/event/event-id={}/{}/{:#x}/{:#x}/{:#x}/{:#x} shared-interrupt-100ns=",
            self.sample, self.ticket.raw(), self.resource, self.waiter, self.event_body, self.event_id
        );
        // The provider can read published KUSER time without waiting on the root writer.
        match unsafe {
            nt_ntdll_layout::kuser::try_read_ksystem_time(
                WIN32K_KUSER_SHARED_DATA_VA as *const u8, nt_ntdll_layout::kuser::INTERRUPT_TIME,
            )
        } {
            Some(ticks) if ticks != 0 => { let _ = write!(record, "{ticks}"); }
            _ => { let _ = write!(record, "unknown"); }
        }
        record
    }
}

fn emit(mut record: Record) {
    let _ = writeln!(record);
    sel4_rt::print_record(if record.overflowed() {
        b"[win32k-resource-observation] record-overflow\n"
    } else {
        record.bytes()
    });
}

unsafe fn append_thread(record: &mut Record, ethread: u64) {
    let identity = thread_context_index_for_ethread(ethread).and_then(|thread| {
        let pi = thread_ctx_pi(thread);
        let pid = thread_ctx_pid(thread);
        let tid = thread_ctx_tid(thread);
        let generation = thread_ctx_generation(thread);
        let process = process_context_index_for_pid(pid)?;
        (tid != 0 && generation != 0
            && process_ctx_pi(process) == pi
            && process_ctx_generation(process) == generation)
            .then_some((pi, generation, tid))
    });
    if let Some((pi, generation, tid)) = identity {
        let _ = write!(record, "{pi}/{generation}/{tid}");
    } else {
        let _ = write!(record, "unknown");
    }
}
