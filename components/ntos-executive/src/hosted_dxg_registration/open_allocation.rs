//! `DxgkDdiOpenAllocation` and `DxgkDdiCloseAllocation`: a device of the miniport starts and stops
//! using allocations of the adapter (#1447).
//!
//! The miniport returns a handle of its own for each allocation. dxgkrnl only stores it and gives
//! it back, so root keeps which handles a device has and lets no other one through.

use super::*;
use nt_hosted_runtime::{DxgCloseAllocationRequest, DxgMarshalRoom, DxgOpenAllocationInfo,
    DxgOpenAllocationRequest};

const INFO_BYTES: u64 = DxgOpenAllocationInfo::BYTES as u64;

/// Memory of dxgkrnl and its copy in the marshal window.
struct Part {
    bytes: u64,
    offset: u64,
}

/// The memory that one call names.
struct Call {
    provider_inst: DriverInstance,
    record: HostedProviderCallbackRecord,
    window: HostedProviderMarshalWindow,
    room: DxgMarshalRoom,
    held: Vec<DxgQueryOutputGuard>,
}

impl Call {
    fn new(provider_inst: DriverInstance, record: HostedProviderCallbackRecord,
        window: HostedProviderMarshalWindow) -> Self {
        Self { provider_inst, record, window, room: DxgMarshalRoom::new(window.capacity),
            held: Vec::new() }
    }

    /// Hold the memory at `provider` for the call and copy it into the window. The guard of a part
    /// is `held[n]` for the n-th part taken.
    unsafe fn take(&mut self, provider: u64, bytes: u64) -> Result<Part, i32> {
        let offset = self.room.place(bytes).ok_or(STATUS_NOT_SUPPORTED)?;
        self.held.try_reserve(1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        self.held.push(DxgQueryOutputGuard::capture(self.record.provider_instance,
            self.provider_inst, self.record.provider_domain, provider, bytes)?);
        let source = hosted_driver_component_object_exec_va(self.record.provider_instance,
            self.provider_inst, provider, bytes).ok_or(STATUS_INVALID_PARAMETER)?;
        copy_bytes(self.window.exec_base + offset, source, bytes);
        Ok(Part { bytes, offset })
    }

    unsafe fn copy<const N: usize>(&self, offset: u64) -> [u8; N] {
        read_unaligned((self.window.exec_base + offset) as *const [u8; N])
    }

    /// Put the miniport's own address of a part, 0 for none, where the arguments name it.
    unsafe fn point(&self, field: u64, part: Option<&Part>) {
        let address = part.map_or(0, |part| self.window.component_base + part.offset);
        write_unaligned((self.window.exec_base + field) as *mut u64, address);
    }

    /// Private data, which a request may be without.
    unsafe fn take_private(&mut self, (address, bytes): (u64, u64), field: u64)
        -> Result<Option<Part>, i32> {
        let part = if bytes == 0 { None } else { Some(self.take(address, bytes)?) };
        self.point(field, part.as_ref());
        Ok(part)
    }
}

unsafe fn device_mut((alias, device): (usize, usize)) -> &'static mut device::DxgDeviceAlias {
    &mut pdo_aliases_mut()[alias].devices[device]
}

/// The call has ended: dxgkrnl may use its memory again, and the adapter takes the next call.
unsafe fn end((alias, device): (usize, usize)) -> Result<(), i32> {
    let held = &mut device_mut((alias, device)).held;
    for guard in held.iter_mut() { guard.release()?; }
    held.clear();
    pdo_aliases_mut()[alias].blocked = false;
    Ok(())
}

/// Nobody knows what the miniport did or may still do, so everything stays as it is.
unsafe fn keep(place: (usize, usize)) {
    for guard in &device_mut(place).held { guard.retain_uncertain(); }
}

pub(in super::super) unsafe fn open(
    dispatch: &mut HostedProviderCallbackDispatcher<'_>,
    marshal_window: HostedProviderMarshalWindow,
    provider_inst: DriverInstance,
    record: HostedProviderCallbackRecord,
    dependent_inst: DriverInstance,
    exec_code_va: u64,
    kmd_device: u64,
    provider_request: u64,
) -> Result<u64, i32> {
    let place = device::admit(provider_inst, record, dependent_inst, kmd_device)?;
    let mut call = Call::new(provider_inst, record, marshal_window);
    call.take(provider_request, DxgOpenAllocationRequest::BYTES as u64)?;
    let request = DxgOpenAllocationRequest::parse(&call.copy(0)).ok_or(STATUS_INVALID_PARAMETER)?;
    let infos = call.take(request.infos, u64::from(request.count) * INFO_BYTES)?;
    let count = request.count as usize;
    // What dxgkrnl gets back: its own array with the handles filled in.
    let mut answer = Vec::new();
    answer.try_reserve_exact(infos.bytes as usize).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    answer.extend_from_slice(core::slice::from_raw_parts(
        (marshal_window.exec_base + infos.offset) as *const u8, infos.bytes as usize));
    let mut private = Vec::new();
    private.try_reserve_exact(count + 1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    call.point(DxgOpenAllocationRequest::INFOS, Some(&infos));
    let mut take_private = |data, field| -> Result<(), i32> {
        if let Some(part) = call.take_private(data, field)? {
            private.push((call.held.len() - 1, part));
        }
        Ok(())
    };
    take_private(request.private, DxgOpenAllocationRequest::PRIVATE)?;
    for index in 0..count {
        let info = infos.offset + index as u64 * INFO_BYTES;
        let data = DxgOpenAllocationInfo::parse(&read_unaligned(
            (marshal_window.exec_base + info) as *const [u8; DxgOpenAllocationInfo::BYTES]))
            .ok_or(STATUS_INVALID_PARAMETER)?.private;
        take_private(data, info + DxgOpenAllocationInfo::PRIVATE)?;
    }
    provider_callback_marshal_window(marshal_window, call.room.used(), 0)?;
    device_mut(place).opened.try_reserve(count).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    device_mut(place).held = call.held;
    pdo_aliases_mut()[place.0].blocked = true;
    with_tail(dispatch, |dispatch| dispatch_dependent_provider_callback(
        dispatch, record, dependent_inst, exec_code_va,
        [kmd_device, marshal_window.component_base, 0, 0],
        [0; PROVIDER_CALLBACK_STACK_QWORDS],
    ), move |_dispatch, result| {
        let opened = result.and_then(|status| {
            if (status as u32 as i32) < 0 { return Ok(status); }
            let returned = |offset, bytes: u64| core::slice::from_raw_parts(
                (marshal_window.exec_base + offset) as *const u8, bytes as usize);
            let device = device_mut(place);
            for index in 0..count {
                let field = index * DxgOpenAllocationInfo::BYTES
                    + DxgOpenAllocationInfo::DEVICE_HANDLE as usize;
                let handle: [u8; 8] = returned(infos.offset + field as u64, 8).try_into().unwrap();
                answer[field..field + 8].copy_from_slice(&handle);
                // dxgkrnl refuses an open that returned no handle.
                let handle = u64::from_le_bytes(handle);
                if handle != 0 { device.opened.push(handle); }
            }
            for (guard, part) in &private {
                device.held[*guard].write_bytes(record.provider_instance, provider_inst,
                    record.provider_domain, returned(part.offset, part.bytes))?;
            }
            device.held[1].write_bytes(record.provider_instance, provider_inst,
                record.provider_domain, &answer)?;
            Ok(status)
        });
        if opened.is_err() { keep(place); return opened; }
        end(place)?;
        opened
    })
}

pub(in super::super) unsafe fn close(
    dispatch: &mut HostedProviderCallbackDispatcher<'_>,
    marshal_window: HostedProviderMarshalWindow,
    provider_inst: DriverInstance,
    record: HostedProviderCallbackRecord,
    dependent_inst: DriverInstance,
    exec_code_va: u64,
    kmd_device: u64,
    provider_request: u64,
) -> Result<u64, i32> {
    let place = device::admit(provider_inst, record, dependent_inst, kmd_device)?;
    let mut call = Call::new(provider_inst, record, marshal_window);
    call.take(provider_request, DxgCloseAllocationRequest::BYTES as u64)?;
    let request = DxgCloseAllocationRequest::parse(&call.copy(0)).ok_or(STATUS_INVALID_PARAMETER)?;
    let list = call.take(request.handles, u64::from(request.count) * 8)?;
    call.point(DxgCloseAllocationRequest::HANDLES, Some(&list));
    // The handles that stay open when this call has succeeded.
    let mut left = Vec::new();
    left.try_reserve_exact(device_mut(place).opened.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    left.extend_from_slice(&device_mut(place).opened);
    for index in 0..u64::from(request.count) {
        let handle = u64::from_le_bytes(call.copy(list.offset + index * 8));
        let open = left.iter().position(|open| *open == handle).ok_or(STATUS_INVALID_PARAMETER)?;
        left.swap_remove(open);
    }
    provider_callback_marshal_window(marshal_window, call.room.used(), 0)?;
    device_mut(place).held = call.held;
    pdo_aliases_mut()[place.0].blocked = true;
    with_tail(dispatch, |dispatch| dispatch_dependent_provider_callback(
        dispatch, record, dependent_inst, exec_code_va,
        [kmd_device, marshal_window.component_base, 0, 0],
        [0; PROVIDER_CALLBACK_STACK_QWORDS],
    ), move |_dispatch, result| {
        let Ok(status) = result else { keep(place); return result; };
        if (status as u32 as i32) >= 0 { device_mut(place).opened = left; }
        end(place)?;
        result
    })
}
