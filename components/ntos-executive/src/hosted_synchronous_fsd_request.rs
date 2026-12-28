//! Native `IoBuildSynchronousFsdRequest` and `IoBuildAsynchronousFsdRequest` materialization for
//! hosted drivers.
//!
//! The shared planner owns WDM layout policy. This adapter owns component-pool
//! allocations and transfers them to the registered source IRP only after the
//! complete request is ready for dispatch.

use super::*;
use nt_io_manager::kernel_irp_builder::{
    plan_device_io_control_request, plan_disk_metadata_read, plan_disk_metadata_write,
    plan_synchronous_fsd_request,
    plan_wmi_reginfo_request,
    KernelBuiltIrpPlan, MdlAccess,
};

/// Children remain unpublished until `publish`. Dropping an incomplete build
/// releases them in reverse ownership order, then retires the exact source IRP.
struct UnpublishedRequest {
    irp: u64,
    system_buffer: u64,
    mdl: u64,
    mdl_locked: bool,
}

impl UnpublishedRequest {
    unsafe fn allocate(stack_count: u8) -> Option<Self> {
        let irp = s_io_allocate_irp(stack_count, 0);
        (irp != 0).then_some(Self {
            irp,
            system_buffer: 0,
            mdl: 0,
            mdl_locked: false,
        })
    }

    unsafe fn allocate_system_buffer(&mut self, length: u32) -> bool {
        debug_assert_ne!(length, 0);
        self.system_buffer = pool_alloc_zeroed(u64::from(length));
        self.system_buffer != 0
    }

    unsafe fn allocate_mdl(&mut self, buffer: u64, length: u32, access: MdlAccess) -> bool {
        debug_assert_ne!(buffer, 0);
        debug_assert_ne!(length, 0);
        self.mdl = s_io_allocate_mdl(buffer, length, 0, 0, self.irp);
        if self.mdl == 0 {
            return false;
        }
        let operation = match access {
            MdlAccess::Read => 0,  // IoReadAccess
            MdlAccess::Write => 1, // IoWriteAccess
        };
        // An exception cannot pass this frame, so a buffer that cannot be locked ends the build.
        self.mdl_locked = s_mm_lock_pages_step(self.mdl, 0, operation, 0) == STATUS_SUCCESS;
        self.mdl_locked
    }

    unsafe fn write_header(&self, plan: &KernelBuiltIrpPlan, event: u64, iosb: u64) {
        write_unaligned((self.irp + 0x08) as *mut u64, self.mdl);
        write_unaligned((self.irp + 0x10) as *mut u32, plan.irp_flags);
        write_unaligned((self.irp + 0x18) as *mut u64, self.system_buffer);
        write_unaligned((self.irp + 0x48) as *mut u64, iosb);
        write_unaligned((self.irp + 0x50) as *mut u64, event);
        write_unaligned((self.irp + 0x70) as *mut u64, plan.user_buffer);
        write_unaligned((self.irp + 0x98) as *mut u64, s_current_thread());
    }

    /// Hand the request and its buffers to the driver, which frees them when it completes.
    fn release(mut self) -> u64 {
        self.system_buffer = 0;
        self.mdl = 0;
        core::mem::take(&mut self.irp)
    }

    unsafe fn publish(mut self, plan: KernelBuiltIrpPlan, event: u64, iosb: u64) -> u64 {
        self.write_header(&plan, event, iosb);

        let (label, status, ticket, generation, _) = call_on4(
            (FSD_SERVICE_SOURCE_IRP_LABEL << 12) | 4,
            4,
            self.irp,
            0,
            0,
        );
        if label != 0 {
            crate::provider_bugcheck::report(
                0xc4,
                [FSD_SERVICE_SOURCE_IRP_LABEL, 4, self.irp, label],
            );
        }
        if status as u32 as i32 == STATUS_SUCCESS && (ticket == 0 || generation == 0) {
            // A success reply means the root may already own every child. A malformed
            // acknowledgement is therefore uncertain and must not enter guard rollback.
            crate::provider_bugcheck::report(
                0xc4,
                [FSD_SERVICE_SOURCE_IRP_LABEL, 4, self.irp, status],
            );
        }
        if status as u32 as i32 != STATUS_SUCCESS {
            return 0;
        }

        // Normal terminal completion now owns all three allocations.
        let irp = self.irp;
        self.irp = 0;
        self.system_buffer = 0;
        self.mdl = 0;
        self.mdl_locked = false;
        irp
    }
}

impl Drop for UnpublishedRequest {
    fn drop(&mut self) {
        unsafe {
            if self.mdl != 0 {
                if self.mdl_locked {
                    s_mm_unlock_pages(self.mdl);
                    self.mdl_locked = false;
                }
                s_io_free_mdl(self.mdl);
                self.mdl = 0;
            }
            if self.system_buffer != 0 {
                pool_free(self.system_buffer);
                self.system_buffer = 0;
            }
            if self.irp != 0 {
                s_io_free_irp(self.irp);
                self.irp = 0;
            }
        }
    }
}

pub(super) unsafe fn device_contract(device: u64) -> Option<(u8, u32)> {
    let capacity = component_pool_allocation_capacity(device)?;
    if capacity < WDM_X64_DEVICE_OBJECT_SIZE as u64
        || read_unaligned(device as *const i16) != WDM_X64_IO_TYPE_DEVICE
    {
        return None;
    }
    let size = u64::from(read_unaligned((device + 2) as *const u16));
    if size < WDM_X64_DEVICE_OBJECT_SIZE as u64 || size > capacity {
        return None;
    }
    let stack_count = read_unaligned((device + 0x4c) as *const u8);
    if !(1..=32).contains(&stack_count) {
        return None;
    }
    let flags = read_unaligned((device + 0x30) as *const u32);
    Some((stack_count, flags))
}

/// Build a caller-owned synchronous FSD request. Dispatch and waiting remain
/// explicit; this routine materializes the packet and registers its lifetime.
pub(super) extern "win64" fn build(
    major: u32,
    device: u64,
    buffer: u64,
    length: u32,
    starting_offset: u64,
    event: u64,
    iosb: u64,
) -> u64 {
    unsafe {
        if event == 0 || iosb == 0 {
            return 0;
        }
        plan_fsd_request(major, device, buffer, length, starting_offset)
            .map_or(0, |plan| materialize_fsd_plan(plan, event, iosb))
    }
}

/// `PIRP IoBuildAsynchronousFsdRequest(ULONG MajorFunction, PDEVICE_OBJECT, PVOID Buffer, ULONG
/// Length, PLARGE_INTEGER StartingOffset, PIO_STATUS_BLOCK)`. The I/O manager does not track the
/// request: the driver's completion routine frees it and its buffers.
pub(super) extern "win64" fn build_asynchronous(
    major: u32,
    device: u64,
    buffer: u64,
    length: u32,
    starting_offset: u64,
    iosb: u64,
) -> u64 {
    unsafe {
        let Some(plan) = plan_fsd_request(major, device, buffer, length, starting_offset) else {
            return 0;
        };
        let Some(request) = fill_fsd_request(&plan) else { return 0; };
        request.write_header(&plan, 0, iosb);
        request.release()
    }
}

unsafe fn plan_fsd_request(
    major: u32,
    device: u64,
    buffer: u64,
    length: u32,
    starting_offset: u64,
) -> Option<KernelBuiltIrpPlan> {
    let major = u8::try_from(major).ok()?;
    let transfer = matches!(major, major::IRP_MJ_READ | major::IRP_MJ_WRITE);
    if device == 0
        || (transfer
            && (starting_offset == 0
                || (length != 0
                    && (buffer == 0 || buffer.checked_add(u64::from(length)).is_none()))))
    {
        return None;
    }
    let (stack_count, device_flags) = device_contract(device)?;
    let byte_offset = transfer.then(|| read_unaligned(starting_offset as *const u64));
    plan_synchronous_fsd_request(
        major,
        stack_count,
        device_flags,
        device,
        buffer,
        length,
        byte_offset,
    )
    .ok()
}

/// Build a sector read for disk identity/partition inspection. The distinct
/// planner marks the next stack with `SL_OVERRIDE_VERIFY_VOLUME` before the
/// source IRP is published or dispatched.
pub(super) unsafe fn build_disk_metadata_read(
    device: u64,
    buffer: u64,
    length: u32,
    byte_offset: u64,
    event: u64,
    iosb: u64,
) -> u64 {
    if device == 0 || buffer == 0 || length == 0 || event == 0 || iosb == 0 {
        return 0;
    }
    let Some((stack_count, device_flags)) = device_contract(device) else { return 0; };
    let Ok(plan) = plan_disk_metadata_read(
        stack_count, device_flags, device, buffer, length, byte_offset,
    ) else { return 0; };
    materialize_fsd_plan(plan, event, iosb)
}

/// Build one retained sector write for a checked partition-table mutation.
/// `materialize_fsd_plan` captures buffered input or pins direct input before
/// source registration, and the caller keeps its buffer until terminal IOSB.
pub(super) unsafe fn build_disk_metadata_write(
    device: u64,
    buffer: u64,
    length: u32,
    byte_offset: u64,
    event: u64,
    iosb: u64,
) -> u64 {
    if device == 0 || event == 0 || iosb == 0 { return 0; }
    let Some((stack_count, device_flags)) = device_contract(device) else { return 0; };
    let Ok(plan) = plan_disk_metadata_write(
        stack_count, device_flags, device, buffer, length, byte_offset,
    ) else { return 0; };
    materialize_fsd_plan(plan, event, iosb)
}

unsafe fn materialize_fsd_plan(plan: KernelBuiltIrpPlan, event: u64, iosb: u64) -> u64 {
    fill_fsd_request(&plan).map_or(0, |request| request.publish(plan, event, iosb))
}

/// Allocate a planned request with its buffer or locked MDL and its first stack location.
unsafe fn fill_fsd_request(plan: &KernelBuiltIrpPlan) -> Option<UnpublishedRequest> {
    let mut request = UnpublishedRequest::allocate(plan.stack_count)?;
    if plan.system_buffer_len != 0 {
        if !request.allocate_system_buffer(plan.system_buffer_len) { return None; }
        if plan.system_buffer_input_len != 0 {
            core::ptr::copy_nonoverlapping(
                plan.system_buffer_input as *const u8,
                request.system_buffer as *mut u8,
                plan.system_buffer_input_len as usize,
            );
        }
    }
    if let Some(mdl) = plan.mdl {
        if !request.allocate_mdl(mdl.buffer, mdl.length, mdl.access) { return None; }
    }
    let stack = request.irp + plan.next_stack_offset as u64;
    let stack_bytes = core::slice::from_raw_parts_mut(
        stack as *mut u8, WDM_X64_IO_STACK_LOCATION_SIZE,
    );
    write_wdm_io_stack_location(stack_bytes, plan.stack).ok()?;
    Some(request)
}

/// Build a driver-local device-control IRP with the same source-ledger publication
/// as the synchronous FSD builder. The caller owns the event and IOSB until terminal.
pub(super) unsafe fn build_control(
    code: u32,
    device: u64,
    output: u64,
    output_length: u32,
    event: u64,
    iosb: u64,
) -> u64 {
    if device == 0 || output == 0 || output_length == 0 || event == 0 || iosb == 0 {
        return 0;
    }
    let Some((stack_count, _)) = device_contract(device) else { return 0; };
    let Ok(plan) = plan_device_io_control_request(
        code, false, stack_count, device, 0, 0, output, output_length,
    ) else { return 0; };
    let Some(mut request) = UnpublishedRequest::allocate(plan.stack_count) else { return 0; };
    if plan.system_buffer_len != 0 && !request.allocate_system_buffer(plan.system_buffer_len) {
        return 0;
    }
    if let Some(mdl) = plan.mdl {
        if !request.allocate_mdl(mdl.buffer, mdl.length, mdl.access) { return 0; }
    }
    let stack = request.irp + plan.next_stack_offset as u64;
    let stack_bytes = core::slice::from_raw_parts_mut(
        stack as *mut u8, WDM_X64_IO_STACK_LOCATION_SIZE,
    );
    if write_wdm_io_stack_location(stack_bytes, plan.stack).is_err() { return 0; }
    request.publish(plan, event, iosb)
}

/// Materialize a REGINFO packet and publish its IRP/output-buffer graph to the
/// source ledger before any driver can observe it. Dispatch, terminal waiting,
/// parsing and publication are separate steps owned by the WMI broker.
pub(super) unsafe fn build_wmi_reginfo(
    device: u64,
    capacity: u32,
    event: u64,
    iosb: u64,
) -> u64 {
    if event == 0 || iosb == 0 { return 0; }
    let Some((stack_count, _)) = device_contract(device) else { return 0; };
    let Ok(mut plan) = plan_wmi_reginfo_request(stack_count, device, capacity) else { return 0; };
    let Some(mut request) = UnpublishedRequest::allocate(plan.stack_count) else { return 0; };
    if !request.allocate_system_buffer(capacity) { return 0; }
    plan.stack.parameters = WdmIoStackParameters::Wmi {
        provider_id: device,
        data_path: 0,
        buffer_size: capacity,
        buffer: request.system_buffer,
    };
    let stack = request.irp + plan.next_stack_offset as u64;
    let stack_bytes = core::slice::from_raw_parts_mut(
        stack as *mut u8,
        WDM_X64_IO_STACK_LOCATION_SIZE,
    );
    if write_wdm_io_stack_location(stack_bytes, plan.stack).is_err() { return 0; }
    request.publish(plan, event, iosb)
}
