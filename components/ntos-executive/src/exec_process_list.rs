//! The process classes of `NtQuerySystemInformation`, and the memory counters of a process.

use super::*;
use nt_syscall::system_information::{
    ProcessListEncoder, SystemProcess, SystemProcessIdReply, SystemProcessIdRequest, SystemThread,
    VmCounters, SYSTEM_PROCESS_ID_INFORMATION_SIZE,
};
use nt_syscall::STATUS_INFO_LENGTH_MISMATCH;

const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
const STATUS_INVALID_CID: u32 = 0xC000_000B;
const PAGE_BYTES: u64 = 0x1000;

fn system_thread(thread: nt_process::ListedThread) -> SystemThread {
    SystemThread {
        process_id: thread.process_id.into(),
        thread_id: thread.thread_id.into(),
        create_time_100ns: thread.create_time_100ns,
        user_time_100ns: thread.user_time_100ns,
        kernel_time_100ns: thread.kernel_time_100ns,
        start_address: thread.start_address,
        win32_start_address: thread.win32_start_address,
        teb_base: thread.teb_base,
        priority: thread.priority,
        base_priority: thread.base_priority,
        state: thread.state,
        wait_reason: thread.wait_reason,
    }
}

/// Visit the owner slot of every page that is resident in a process.
unsafe fn for_each_resident_page(mut visit: impl FnMut(u64)) {
    for record in (*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY)).records() {
        visit(record.pi);
    }
    for mapping in shared_image_mappings().iter() {
        visit(mapping.identity.pi);
    }
}

impl ExecNtHandler {
    /// `ProcessVmCounters`.
    pub(super) unsafe fn process_vm_counters(&self, pid: nt_process::ProcessId) -> VmCounters {
        let mut resident_pages = 0;
        if let Some(pi) = self.pi_for_pid(pid) {
            for_each_resident_page(|owner| resident_pages += u64::from(owner == pi as u64));
        }
        self.vm_counters(pid, resident_pages)
    }

    unsafe fn vm_counters(&self, pid: nt_process::ProcessId, resident_pages: u64) -> VmCounters {
        let commit = self.process_commit.accounting(pid).unwrap_or_default();
        VmCounters {
            virtual_bytes: self
                .pi_for_pid(pid)
                .and_then(|pi| process_vm_region_map(pi))
                .map_or(0, |regions| regions.virtual_bytes()),
            working_set_bytes: resident_pages * PAGE_BYTES,
            private_bytes: commit.current_bytes,
            peak_private_bytes: commit.peak_bytes,
        }
    }

    /// `SystemProcessInformation` and `SystemExtendedProcessInformation`.
    pub(super) unsafe fn query_process_list(
        &mut self,
        class: u32,
        buffer: u64,
        length: usize,
        return_length: u64,
    ) -> u32 {
        self.sample_scheduler_times_where(|_| true);
        let _transient = crate::allocator::enter_transient();
        let mut resident_pages = alloc::vec![0u64; MAX_PI];
        for_each_resident_page(|owner| {
            if let Some(pages) = resident_pages.get_mut(owner as usize) {
                *pages += 1;
            }
        });

        let mut list = ProcessListEncoder::new(class, buffer);
        if let Some(idle) = self.pm.idle_process() {
            let record = SystemProcess { session_id: idle.session_id(), ..Default::default() };
            let idle_time = |processor: usize| {
                processor_information::processor_time(processor as u8)
                    .map_or(0, |time| time.idle_100ns() as i64)
            };
            list.push(record, &[], idle.listed_threads(idle_time).map(system_thread));
        }
        for listed in self.pm.listed_processes() {
            let process = listed.process;
            let pid = process.process_id;
            let resident = self.pi_for_pid(pid)
                .and_then(|pi| resident_pages.get(pi).copied())
                .unwrap_or(0);
            let record = SystemProcess {
                process_id: pid.into(),
                parent_process_id: process.parent.unwrap_or(0).into(),
                session_id: process.session_id,
                handle_count: listed.handle_count,
                base_priority: process.base_priority(),
                create_time_100ns: listed.times.create_time,
                user_time_100ns: listed.times.user_time,
                kernel_time_100ns: listed.times.kernel_time,
                memory: self.vm_counters(pid, resident),
            };
            let name: Vec<u16> = process.image_file_name.encode_utf16().collect();
            list.push(record, &name, self.pm.listed_threads(process).map(system_thread));
        }
        let output = list.finish();
        if return_length != 0 {
            self.xas_write_u32(return_length, output.len() as u32);
        }
        if output.len() > length {
            STATUS_INFO_LENGTH_MISMATCH
        } else if self.xas_try_write_buf(buffer, &output) {
            0
        } else {
            STATUS_ACCESS_VIOLATION
        }
    }

    /// `SystemProcessIdInformation`: the NT path of a process's image. A process that was not
    /// made from a file has an empty name.
    pub(super) unsafe fn query_process_id_name(
        &mut self,
        record: u64,
        length: usize,
        return_length: u64,
    ) -> u32 {
        if return_length != 0 {
            self.xas_write_u32(return_length, SYSTEM_PROCESS_ID_INFORMATION_SIZE as u32);
        }
        if length < SYSTEM_PROCESS_ID_INFORMATION_SIZE {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        let request = match self.capture_user(record)
            .and_then(|record| SystemProcessIdRequest::decode(&record))
        {
            Ok(request) => request,
            Err(status) => return status,
        };
        let Some(pid) = nt_process::ProcessId::try_from(request.process_id).ok()
            .filter(|&pid| self.pm.process(pid).is_some())
        else {
            return STATUS_INVALID_CID;
        };
        let reply = request.answer(&self.process_image_path(pid).unwrap_or_default());
        let named = reply.name.is_empty() || self.xas_try_write_buf(request.buffer, &reply.name);
        if named
            && self.xas_try_write_buf(record + SystemProcessIdReply::LENGTHS_OFFSET, &reply.lengths)
        {
            reply.status
        } else {
            STATUS_ACCESS_VIOLATION
        }
    }
}
