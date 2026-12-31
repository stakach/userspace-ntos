//! The processor topology classes of `NtQuerySystemInformation` and `NtQuerySystemInformationEx`.

use super::*;
use nt_kernel_exec::logical_processors::LogicalProcessors;
use nt_syscall::supported_architectures as architectures;
use nt_syscall::system_information::processor_times::{performance_records, ProcessorTime};
use nt_syscall::system_information::{
    SYSTEM_CPU_SET_INFORMATION_CLASS, SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX_CLASS,
    SYSTEM_PROCESSOR_IDLE_CYCLE_TIME_INFORMATION_CLASS,
};
use nt_syscall::{STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_INFO_CLASS};

const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
const STATUS_NOT_FOUND: u32 = 0xC000_0225;

/// User time of the threads that ran on each processor, as far as it was sampled. A sample goes
/// to the processor the thread is on when it is taken.
static USER_TIME_100NS: [AtomicU64; SYSTEM_PROCESSOR_CAPACITY] =
    [const { AtomicU64::new(0) }; SYSTEM_PROCESSOR_CAPACITY];

pub(crate) fn processor_time(processor: u8) -> Option<ProcessorTime> {
    if u64::from(processor) >= SYSTEM_PROCESSOR_COUNT.load(Ordering::Acquire) {
        return None;
    }
    let time = sel4_rt::sched_control_read_processor_time(
        SLOT_SCHED_CONTROL + u64::from(processor),
    ).ok()?;
    Some(ProcessorTime {
        idle_us: time.idle_us,
        total_us: time.total_us,
        user_100ns: USER_TIME_100NS.get(usize::from(processor))?.load(Ordering::Relaxed),
    })
}

fn processor_times() -> impl Iterator<Item = ProcessorTime> {
    (0..).map_while(processor_time)
}

pub(super) fn total_idle_time_100ns() -> u64 {
    processor_times().map(ProcessorTime::idle_100ns).sum()
}

/// Where a query writes its records and their length.
#[derive(Clone, Copy)]
struct Output {
    buffer: u64,
    length: usize,
    return_length: u64,
}

impl ExecNtHandler {
    /// Kernel and user time of a thread from its scheduler context. What is new of the user time
    /// is its processor's too.
    pub(super) fn sampled_thread_times(
        &self,
        runtime: HostedThreadRuntime,
        tid: nt_process::ThreadId,
    ) -> Option<(i64, i64)> {
        let (kernel, user) = match Self::scheduler_runtime_100ns(runtime) {
            Ok(times) => times,
            Err(error) => {
                Self::log_scheduler_runtime_read_failure(runtime, error);
                return None;
            }
        };
        let new = user - self.pm.thread(tid)?.user_time_100ns;
        if let Ok(processor) = self.known_hosted_thread_physical_core(runtime) {
            if let Some(total) = USER_TIME_100NS.get(usize::from(processor)) {
                total.fetch_add(new.max(0) as u64, Ordering::Relaxed);
            }
        }
        Some((kernel, user))
    }

    /// `SystemProcessorPerformanceInformation`.
    pub(super) unsafe fn query_processor_performance(
        &mut self,
        buffer: u64,
        length: usize,
        return_length: u64,
    ) -> u32 {
        self.sample_scheduler_times_where(|_| true);
        let count = performance_records(length, processor_times().count());
        let _transient = crate::allocator::enter_transient();
        let mut records = Vec::new();
        for time in processor_times().take(count.unwrap_or(0)) {
            records.extend_from_slice(&time.encode());
        }
        if return_length != 0 && !self.xas_write_u32(return_length, records.len() as u32) {
            STATUS_ACCESS_VIOLATION
        } else if count.is_none() {
            STATUS_INFO_LENGTH_MISMATCH
        } else if self.xas_try_write_buf(buffer, &records) {
            0
        } else {
            STATUS_ACCESS_VIOLATION
        }
    }

    /// `SystemProcessorIdleCycleTimeInformation` of the only group.
    pub(super) unsafe fn query_idle_cycles(
        &mut self,
        buffer: u64,
        length: usize,
        return_length: u64,
    ) -> u32 {
        let frequency = platform_tsc_frequency_hz();
        let _transient = crate::allocator::enter_transient();
        let mut cycles = Vec::new();
        for time in processor_times() {
            cycles.extend_from_slice(&time.idle_cycles(frequency).to_le_bytes());
        }
        if return_length != 0 && !self.xas_write_u32(return_length, cycles.len() as u32) {
            STATUS_ACCESS_VIOLATION
        } else if length < cycles.len() {
            STATUS_BUFFER_TOO_SMALL
        } else if self.xas_try_write_buf(buffer, &cycles) {
            0
        } else {
            STATUS_ACCESS_VIOLATION
        }
    }

    /// Copy all the records that `write` produces, or say how much they need.
    unsafe fn write_processor_records(
        &mut self,
        output: Output,
        too_small: u32,
        write: impl Fn(&LogicalProcessors, &mut [u8]) -> usize,
    ) -> u32 {
        let Some(processors) = logical_processor_topology::current() else {
            return STATUS_NOT_FOUND;
        };
        let needed = write(&processors, &mut []);
        if output.return_length != 0 && !self.xas_write_u32(output.return_length, needed as u32) {
            return STATUS_ACCESS_VIOLATION;
        }
        if output.length < needed {
            return too_small;
        }
        let _transient = crate::allocator::enter_transient();
        let mut records = alloc::vec![0; needed];
        write(&processors, &mut records);
        if self.xas_try_write_buf(output.buffer, &records) {
            0
        } else {
            STATUS_ACCESS_VIOLATION
        }
    }

    /// `SystemLogicalProcessorInformation`.
    pub(super) unsafe fn query_logical_processors(
        &mut self,
        buffer: u64,
        length: usize,
        return_length: u64,
    ) -> u32 {
        self.write_processor_records(
            Output { buffer, length, return_length },
            STATUS_INFO_LENGTH_MISMATCH,
            |processors, records| processors.write_legacy(records),
        )
    }

    /// `SystemNumaProcessorMap`. A caller with room for less than the first node's entry gets the
    /// number of the highest node alone.
    pub(super) unsafe fn query_numa_processor_map(
        &mut self,
        buffer: u64,
        length: usize,
        return_length: u64,
    ) -> u32 {
        const HIGHEST_NODE_BYTES: usize = 4;
        let Some(processors) = logical_processor_topology::current() else {
            return STATUS_NOT_FOUND;
        };
        let map = processors.numa_map();
        let copied = if length < map.len() { HIGHEST_NODE_BYTES } else { map.len() };
        if return_length != 0 && !self.xas_write_u32(return_length, copied as u32) {
            return STATUS_ACCESS_VIOLATION;
        }
        if length < copied {
            STATUS_INFO_LENGTH_MISMATCH
        } else if self.xas_try_write_buf(buffer, &map[..copied]) {
            0
        } else {
            STATUS_ACCESS_VIOLATION
        }
    }

    /// NtQuerySystemInformationEx(Class, Input, InputLength, Output, OutputLength, *ReturnLength).
    pub(super) unsafe fn nt_query_system_information_ex(&mut self, args: &[u64]) -> u32 {
        let (input, input_length) = (args[1], nt_ulong_arg(args[2]) as usize);
        let output = Output {
            buffer: args[3],
            length: nt_ulong_arg(args[4]) as usize,
            return_length: args[5],
        };
        match nt_ulong_arg(args[0]) {
            architectures::SYSTEM_SUPPORTED_PROCESSOR_ARCHITECTURES => {
                self.query_supported_architectures(input, input_length, output)
            }
            SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX_CLASS => {
                if input == 0 || input_length < 4 {
                    return STATUS_INVALID_PARAMETER;
                }
                let relationship = match self.capture_user_u32(input) {
                    Ok(relationship) => relationship,
                    Err(status) => return status,
                };
                self.write_processor_records(
                    output,
                    STATUS_INFO_LENGTH_MISMATCH,
                    |processors, records| processors.write_relationships(relationship, None, records),
                )
            }
            SYSTEM_PROCESSOR_IDLE_CYCLE_TIME_INFORMATION_CLASS => {
                if input == 0 || input_length < 2 {
                    return STATUS_INVALID_PARAMETER;
                }
                match self.capture_user::<2>(input) {
                    Ok([0, 0]) => {}
                    Ok(_) => return STATUS_INVALID_PARAMETER,
                    Err(status) => return status,
                }
                self.query_idle_cycles(output.buffer, output.length, output.return_length)
            }
            SYSTEM_CPU_SET_INFORMATION_CLASS => {
                if input == 0 || input_length < 8 {
                    return STATUS_INVALID_PARAMETER;
                }
                // The process only matters for sets that are reserved for one, and none is.
                match self.capture_user_u64(input) {
                    Ok(0) => {}
                    Ok(handle) if self.resolve_process_handle(handle).is_some() => {}
                    Ok(_) => return nt_process::STATUS_INVALID_HANDLE,
                    Err(status) => return status,
                }
                self.write_processor_records(
                    output,
                    STATUS_BUFFER_TOO_SMALL,
                    |processors, records| processors.write_cpu_sets(records),
                )
            }
            _ => STATUS_INVALID_INFO_CLASS,
        }
    }

    unsafe fn query_supported_architectures(
        &mut self,
        input: u64,
        input_length: usize,
        output: Output,
    ) -> u32 {
        let handle = if input_length == 8 {
            match self.capture_user_u64(input) {
                Ok(handle) => handle,
                Err(status) => return status,
            }
        } else {
            0
        };
        let process_machine = if handle == 0 {
            None
        } else {
            let machine = self
                .resolve_process_handle(handle)
                .ok_or(nt_process::STATUS_INVALID_HANDLE)
                .and_then(|pid| self.pm.process_machine(pid));
            match machine {
                Ok(machine) => Some(machine),
                Err(status) => return status,
            }
        };
        let (status, bytes, length) =
            match architectures::encode(input_length, output.length, process_machine) {
                Ok((bytes, length)) => (0, Some(bytes), length),
                Err((status, length)) => (status, None, length),
            };
        if let Some(bytes) = bytes {
            if !self.xas_try_write_buf(output.buffer, &bytes) {
                return STATUS_ACCESS_VIOLATION;
            }
        }
        if output.return_length != 0
            && length != 0
            && !self.xas_write_u32(output.return_length, length)
        {
            return STATUS_ACCESS_VIOLATION;
        }
        status
    }
}
