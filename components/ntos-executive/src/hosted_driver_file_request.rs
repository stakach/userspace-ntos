//! Requests the kernel itself sends to a file system for one of its file objects, and waits for:
//! paging transfers of the cache and the end of a stream file object.

use super::*;

const IRP_FILE_OBJECT: u64 = 0xC0; // Tail.Overlay.OriginalFileObject
const SET_FILE_ADVANCE_ONLY: u64 = 0x21;

pub(super) struct FileRequest {
    pub file: u64,
    pub major: u8,
    pub irp_flags: u32,
    pub parameters: WdmIoStackParameters,
    /// Nonpaged memory the request moves.
    pub transfer: Option<(u64, u32)>,
    /// Stays with the caller.
    pub system_buffer: u64,
    pub advance_only: bool,
}

impl FileRequest {
    pub fn new(file: u64, major: u8, irp_flags: u32) -> Self {
        Self {
            file,
            major,
            irp_flags,
            parameters: WdmIoStackParameters::None,
            transfer: None,
            system_buffer: 0,
            advance_only: false,
        }
    }

    /// The request's `IoStatus`, or why it never reached the file system.
    pub unsafe fn send(self) -> Result<(i32, u64), i32> {
        let device = hosted_driver_device_stack::base_file_system(self.file);
        let (stack_count, _) = hosted_synchronous_fsd_request::device_contract(device)
            .ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
        let irp = s_io_allocate_irp(stack_count, 0);
        if irp == 0 {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let mut mdl = 0;
        if let Some((buffer, length)) = self.transfer {
            mdl = s_io_allocate_mdl(buffer, length, 0, 0, irp);
            if mdl == 0 {
                s_io_free_irp(irp);
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            s_mm_build_mdl_for_nonpaged_pool(mdl);
            write_unaligned((irp + 0x70) as *mut u64, buffer);
        }
        write_unaligned((irp + 0x10) as *mut u32, self.irp_flags);
        write_unaligned((irp + 0x18) as *mut u64, self.system_buffer);
        write_unaligned((irp + 0x98) as *mut u64, s_current_thread());
        write_unaligned((irp + IRP_FILE_OBJECT) as *mut u64, self.file);
        let next = irp_next_stack_location(irp);
        let location = WdmIoStackLocationInit {
            major: self.major,
            device_object: device,
            file_object: self.file,
            parameters: self.parameters,
            ..Default::default()
        };
        let bytes = core::slice::from_raw_parts_mut(next as *mut u8, WDM_X64_IO_STACK_LOCATION_SIZE);
        write_wdm_io_stack_location(bytes, location).expect("the slice is one stack location");
        write_unaligned((next + SET_FILE_ADVANCE_ONLY) as *mut u8, {
            let present = read_unaligned((next + SET_FILE_ADVANCE_ONLY) as *const u8);
            present | u8::from(self.advance_only)
        });
        let sent = send_irp_and_wait(device, irp);
        let status = read_unaligned((irp + WDM_X64_IRP_IO_STATUS_STATUS_OFFSET) as *const i32);
        let information =
            read_unaligned((irp + WDM_X64_IRP_IO_STATUS_INFORMATION_OFFSET) as *const u64);
        // The file system may have taken the MDL off the request, but it is still the kernel's.
        write_unaligned((irp + 0x08) as *mut u64, 0);
        s_io_free_mdl(mdl);
        s_io_free_irp(irp);
        sent.map(|()| (status, information))
    }
}
