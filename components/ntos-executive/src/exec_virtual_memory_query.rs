//! Native memory queries project private backing without changing fault-handler view policy.

use super::*;
use super::virtual_memory_copy::ProcessWriteProbe;
use nt_address_space::memory_information::{
    working_set_attributes, AllocationInformation, IMAGE_BYTES, REGION_BYTES, REGION_MINIMUM_BYTES,
    WORKING_SET_EX_BYTES,
};
use nt_address_space::native_output::VmBasicQueryOutput;

pub(super) unsafe fn native_page_protection(
    pi: usize,
    info: nt_address_space::VmBasicInformation,
) -> u32 {
    let page = info.base_address;
    let private = csrss_frame_get_exact_record(pi as u64, page)
        .is_some_and(|record| record.owns_frame)
        || (&*core::ptr::addr_of!(PROCESS_PAGEFILE)).contains(pi as u64, page);
    nt_address_space::query::page_protection(info.type_, info.protect, private)
}

const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;

/// The arguments every information class shares.
#[derive(Clone, Copy)]
struct MemoryQuery {
    process: u64,
    base: u64,
    buffer: u64,
    length: u64,
    return_length: u64,
}

impl ExecNtHandler {
    unsafe fn query_native_memory_basic_information(
        &self,
        target_pi: usize,
        address: u64,
    ) -> Result<nt_address_space::VmBasicInformation, u32> {
        let information = self.query_memory_basic_information(target_pi, address)?;
        if !matches!(
            information.type_,
            nt_address_space::MEM_IMAGE | nt_address_space::MEM_MAPPED
        ) {
            return Ok(information);
        }
        let table = process_committed_mapping_table(target_pi)
            .ok_or(nt_address_space::STATUS_NOT_COMMITTED)?;
        table
            .query_basic_with_private_pages(
                address,
                process_private_backing_pages(target_pi as u64),
            )?
            .ok_or(nt_address_space::STATUS_NOT_COMMITTED)
    }

    pub(crate) unsafe fn nt_query_virtual_memory_with_user_memory(
        &mut self,
        args: &[u64],
        memory: SyscallUserMemory,
    ) -> u32 {
        const STATUS_INVALID_INFO_CLASS: u32 = 0xC000_0003;
        const MEMORY_MAPPED_FILENAME_INFORMATION: u32 = 2;
        const MEMORY_REGION_INFORMATION: u32 = 3;
        const MEMORY_WORKING_SET_EX_INFORMATION: u32 = 4;
        const MEMORY_IMAGE_INFORMATION: u32 = 6;
        let process_handle = args.first().copied().unwrap_or(0);
        let base = args.get(1).copied().unwrap_or(0);
        let info_class = nt_ulong_arg(args.get(2).copied().unwrap_or(u64::MAX));
        let buffer = args.get(3).copied().unwrap_or(0);
        let length = args.get(4).copied().unwrap_or(0);
        let return_length = args.get(5).copied().unwrap_or(0);

        let query = MemoryQuery { process: process_handle, base, buffer, length, return_length };
        let result = match info_class {
            0 => return self.query_basic_information(query, memory),
            MEMORY_MAPPED_FILENAME_INFORMATION => self.query_mapped_filename(query),
            MEMORY_REGION_INFORMATION => self.query_region_information(query),
            MEMORY_WORKING_SET_EX_INFORMATION => self.query_working_set_ex(query),
            MEMORY_IMAGE_INFORMATION => self.query_image_information(query),
            _ => return STATUS_INVALID_INFO_CLASS,
        };
        result.map_or_else(|status| status, |_| 0)
    }

    unsafe fn query_basic_information(
        &mut self,
        query: MemoryQuery,
        memory: SyscallUserMemory,
    ) -> u32 {
        let MemoryQuery { process, base, buffer, length, return_length } = query;
        let output = VmBasicQueryOutput {
            information: buffer,
            length,
            return_length,
        };
        let SyscallUserMemory::CurrentProcess = memory;
        if let Err(status) = output.probe(&mut ProcessWriteProbe::current(self), USER_ADDRESS_LIMIT) {
            return status;
        }
        let target_pi = match self.memory_query_target(process, base) {
            Ok(target_pi) => target_pi,
            Err(status) => return status,
        };
        let info = match self.query_native_memory_basic_information(target_pi, base) {
            Ok(info) => info,
            Err(status) => return status,
        };
        output.publish(&mut ProcessWriteProbe::current(self), &info.encode_x64())
            .map_or_else(|status| status, |_| 0)
    }

    /// The live process a query names, once the address is known to be one it could use.
    unsafe fn memory_query_target(&mut self, process: u64, base: u64) -> Result<usize, u32> {
        const HIGHEST_USER_ADDRESS: u64 = 0x0000_07ff_fffe_ffff;
        if base > HIGHEST_USER_ADDRESS {
            return Err(nt_address_space::STATUS_INVALID_PARAMETER);
        }
        let (target_pid, target_pi) =
            self.resolve_process_for_access(process, nt_process::PROCESS_QUERY_INFORMATION)?;
        if self.pm.process(target_pid).is_some_and(|process| {
            matches!(
                process.state,
                nt_process::ProcessState::Exiting | nt_process::ProcessState::Terminated
            )
        }) {
            return Err(nt_process::STATUS_PROCESS_IS_TERMINATING);
        }
        Ok(target_pi)
    }

    /// `MemoryMappedFilenameInformation`: the record a File name query answers with. An address
    /// outside a file view is reported before a buffer that is too short.
    unsafe fn query_mapped_filename(&mut self, query: MemoryQuery) -> Result<(), u32> {
        use nt_io_manager::file_object_name::{
            answer_mapped_file_name, OBJECT_NAME_INFORMATION_HEADER_BYTES,
        };
        let target_pi = self.memory_query_target(query.process, query.base)?;
        let name = self.mapped_file_name(target_pi, query.base)?;
        let capacity = query.length.min(OBJECT_NAME_INFORMATION_HEADER_BYTES as u64 + 0x1_0000);
        let mut record = try_zeroed_transfer_buffer(capacity as usize)?;
        let answer = answer_mapped_file_name(
            &name.device, &name.path, query.buffer, query.length, &mut record,
        );
        if answer.copy != 0 {
            self.process_memory_write_status(self.pi, query.buffer, &record[..answer.copy])?;
        }
        if let Some(length) = answer.return_length {
            self.publish_information_length(&query, u64::from(length))?;
        }
        if answer.status == 0 { Ok(()) } else { Err(answer.status) }
    }

    /// `MemoryRegionInformation`. A caller built for an older Windows gets the fields it has.
    unsafe fn query_region_information(&mut self, query: MemoryQuery) -> Result<(), u32> {
        if query.length < REGION_MINIMUM_BYTES {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        let region = self.query_allocation(&query)?.encode_region();
        let fields = (query.length as usize).min(REGION_BYTES) & !7;
        self.publish_memory_information(&query, &region[..fields])
    }

    /// `MemoryImageInformation`.
    unsafe fn query_image_information(&mut self, query: MemoryQuery) -> Result<(), u32> {
        if query.length < IMAGE_BYTES as u64 {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        let image = self.query_allocation(&query)?.encode_image();
        self.publish_memory_information(&query, &image)
    }

    unsafe fn query_allocation(&mut self, query: &MemoryQuery) -> Result<AllocationInformation, u32> {
        let target_pi = self.memory_query_target(query.process, query.base)?;
        AllocationInformation::walk(query.base, |address| unsafe {
            self.query_memory_basic_information(target_pi, address)
        })
    }

    /// `MemoryWorkingSetExInformation`: the buffer names the pages and receives their attributes.
    unsafe fn query_working_set_ex(&mut self, query: MemoryQuery) -> Result<(), u32> {
        if query.length < WORKING_SET_EX_BYTES as u64 {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        let target_pi = self.memory_query_target(query.process, 0)?;
        let count = query.length / WORKING_SET_EX_BYTES as u64;
        for index in 0..count {
            let entry = query
                .buffer
                .checked_add(index * WORKING_SET_EX_BYTES as u64)
                .ok_or(nt_address_space::STATUS_ACCESS_VIOLATION)?;
            let page = self.capture_user_u64(entry)? & !0xfff;
            let attributes = match self.query_native_memory_basic_information(target_pi, page) {
                Ok(info) if page < USER_ADDRESS_LIMIT => {
                    let resident = csrss_frame_get_exact_record(target_pi as u64, page);
                    let view = info.type_ != nt_address_space::MEM_PRIVATE;
                    let private = resident.map(|record| record.owns_frame || !view);
                    working_set_attributes(&info, private)
                }
                _ => 0,
            };
            self.process_memory_write_status(self.pi, entry + 8, &attributes.to_le_bytes())?;
        }
        self.publish_information_length(&query, query.length)
    }

    unsafe fn publish_memory_information(
        &mut self,
        query: &MemoryQuery,
        information: &[u8],
    ) -> Result<(), u32> {
        if query.buffer & 7 != 0 {
            return Err(STATUS_DATATYPE_MISALIGNMENT);
        }
        self.process_memory_write_status(self.pi, query.buffer, information)?;
        self.publish_information_length(query, information.len() as u64)
    }

    unsafe fn publish_information_length(
        &mut self,
        query: &MemoryQuery,
        length: u64,
    ) -> Result<(), u32> {
        if query.return_length == 0 {
            return Ok(());
        }
        self.process_memory_write_status(self.pi, query.return_length, &length.to_le_bytes())
    }
}
