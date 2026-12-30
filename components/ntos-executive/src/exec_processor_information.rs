//! The processor topology classes of `NtQuerySystemInformation` and `NtQuerySystemInformationEx`.

use super::*;
use nt_kernel_exec::logical_processors::LogicalProcessors;
use nt_syscall::supported_architectures as architectures;
use nt_syscall::system_information::{
    SYSTEM_CPU_SET_INFORMATION_CLASS, SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX_CLASS,
};
use nt_syscall::{STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_INFO_CLASS};

const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
const STATUS_NOT_FOUND: u32 = 0xC000_0225;

/// Where a query writes its records and their length.
#[derive(Clone, Copy)]
struct Output {
    buffer: u64,
    length: usize,
    return_length: u64,
}

impl ExecNtHandler {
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
        } else if self.resolve_process_handle(handle).is_some() {
            // Every process this kernel runs is an AMD64 image.
            Some(architectures::IMAGE_FILE_MACHINE_AMD64)
        } else {
            return nt_process::STATUS_INVALID_HANDLE;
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
