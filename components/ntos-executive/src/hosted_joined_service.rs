//! A driver service whose image another driver already brought along as a DLL (#1162).
//!
//! In NT an image is in the kernel once: a driver that imports it loads it, and when its service
//! starts, `IopLoadDriver` finds it there and runs its `DriverEntry`. So such a service starts in
//! the address space that has the image, with a driver object of its own, as a framework library
//! does ([`hosted_framework_library`]). What the driver object's code keeps in its image is then
//! what the importing driver sees.
//!
//! A driver with devices of its own is not joined: the PnP manager needs a domain for each.

use super::*;
use hosted_private_images::PrivateImage;

const STATUS_NAME_TOO_LONG: nt_status::NtStatus = nt_status::NtStatus(0xC000_0106_u32 as i32);

/// Where the image is: the driver's instance and the image's place in its table.
#[derive(Clone, Copy)]
pub(super) struct Host {
    instance: usize,
    image: usize,
}

/// The first driver that has the image at `path` as a DLL whose service has not run.
unsafe fn find(path: &[u8]) -> Option<Host> {
    let path = hosted_private_images::module_path(path)?;
    let instances = driver_instances_mut();
    (0..instances.len()).find_map(|instance| {
        let inst = instances[instance];
        if !inst.used || inst.faulted || inst.driver_object == 0 {
            return None;
        }
        let mut images = hosted_private_images::images(inst.exec_shared_va);
        let image = images.position(|image| {
            image.service.as_str().is_empty()
                && image.path.as_str().eq_ignore_ascii_case(path.as_str())
        })?;
        Some(Host { instance, image })
    })
}

pub(super) unsafe fn host(path: &[u8], service: &str) -> Option<Host> {
    let host = find(path)?;
    let binding = crate::config_manager_query_driver_service(service).ok()?;
    binding.devnodes.is_empty().then_some(host)
}

/// Whether a start of this service has to wait for the driver that has its image.
pub(crate) unsafe fn host_busy(path: &[u8], service: &str) -> bool {
    host(path, service).is_some_and(|host| driver_primary_busy(host.instance))
}

/// A `DriverEntry` that runs in another driver's address space.
pub(crate) struct JoinedEntry {
    host: Host,
    driver_id: u64,
}

pub(super) unsafe fn begin(
    host: Host,
    service: &str,
    object_name: &str,
    caller: nt_process::native_handle::NativeHandleCaller,
) -> LoadProgress {
    let driver_object = match instance(host.instance) {
        Some(inst) if device_projection_control_admissible(host.instance) => inst.driver_object,
        _ => return LoadProgress::Done(Err(nt_status::NtStatus::DEVICE_BUSY)),
    };
    let driver_id = match register_io_driver(object_name, host.instance) {
        Ok(driver_id) => driver_id,
        Err(status) => return LoadProgress::Done(Err(status)),
    };
    let entry = JoinedEntry { host, driver_id };
    if !entry.name(service, object_name) {
        return LoadProgress::Done(entry.end(Err(STATUS_NAME_TOO_LONG)));
    }
    match begin_device_projection_control(
        host.instance, driver_object, FSD_DISPATCH_JOINED_ENTRY, host.image as u64, 0, caller,
    ) {
        ProjectionDispatch::Done(result) => LoadProgress::Done(entry.end(result)),
        ProjectionDispatch::Kept(kept, finish) =>
            LoadProgress::Kept(kept, LoadStage::Joined(entry, finish)),
        ProjectionDispatch::Pending(pending) => match pending.into_parts() {
            (PendingProjectionPump::Root(turn), finish) =>
                LoadProgress::RootTurn(turn, LoadStage::Joined(entry, finish)),
            (PendingProjectionPump::Wall(kept), finish) =>
                LoadProgress::Kept(kept, LoadStage::Joined(entry, finish)),
        },
    }
}

impl JoinedEntry {
    /// The image has a service from now on, whether its `DriverEntry` succeeds or not.
    unsafe fn name(&self, service: &str, object_name: &str) -> bool {
        let Some(inst) = instance(self.host.instance) else { return false };
        let (mut service_name, mut name) = (HostedAscii::empty(), HostedAscii::empty());
        service_name.set_str(service)
            && name.set_str(object_name)
            && hosted_private_images::make_guest(
                inst.exec_shared_va, self.host.image, service_name, name,
            )
    }

    /// `DriverEntry` returned. A failed one leaves no driver object.
    pub(super) unsafe fn end(
        self, result: Result<u64, nt_status::NtStatus>,
    ) -> Result<DriverComponent, nt_status::NtStatus> {
        let loaded = result.and_then(|driver_object| {
            component(self.host.instance, self.driver_id, driver_object)
                .ok_or(nt_status::NtStatus::DEVICE_NOT_CONNECTED)
        });
        if loaded.is_err() {
            if let Err(status) = io_manager_mut().destroy_driver(DriverId(self.driver_id)) {
                print_str(b"[joined-service] driver object retained status=0x");
                print_hex(status.raw() as u32);
                print_str(b"\n");
            }
        }
        loaded
    }
}

/// The address space of the driver that has the image, under the identity of the service.
unsafe fn component(index: usize, driver_id: u64, drvobj: u64) -> Option<DriverComponent> {
    let inst = instance(index)?;
    Some(DriverComponent {
        pml4: inst.pml4,
        fault_ep: inst.fault_ep,
        drvobj,
        add_device: 0,
        driver_unload: 0,
        verdict: V_ENTERED | V_RETURNED | V_SUCCESS,
        finished: true,
        exec_shared_va: inst.exec_shared_va,
        exec_pool_va: inst.exec_pool_va,
        exec_stack_va: inst.exec_stack_va,
        exec_arg_va: inst.exec_arg_va,
        image_frames: inst.image_frames,
        image_frame_base: inst.image_frame_base,
        exception_snapshot_frame_base: inst.exception_snapshot_frame_base,
        exception_snapshot_frames: inst.exception_snapshot_frames,
        exception_snapshot_bytes: inst.exception_snapshot_bytes,
        seh_linkage: inst.seh_linkage?,
        pool_frame_base: inst.pool_frame_base,
        data_frame_base: inst.data_frame_base,
        shared_frame_base: inst.shared_frame_base,
        arg_frame_base: inst.arg_frame_base,
        stack_frame_base: inst.stack_frame_base,
        stack_frame_count: inst.stack_frame_count,
        exec_thunk_va: inst.exec_thunk_va,
        run_thunk_va: inst.run_thunk_va,
        thunk_len: inst.thunk_len,
        thunk_next: inst.thunk_next,
        instance: index,
        hosted_domain_id: inst.hosted_domain_id,
        hosted_domain_cookie: inst.hosted_domain_cookie,
        driver_id,
        tcb: inst.tcb,
        main_thread_id: inst.main_thread_id,
        cnode: inst.cnode,
        raw_cnode: inst.raw_cnode,
        sched_context: inst.sched_context,
        map_cap_bank: inst.map_cap_bank,
        reply_cap: inst.reply_cap,
    })
}

// --- in the driver that has the image ---

/// Run the `DriverEntry` of the image that the root names. The answer is its driver object.
pub(super) unsafe fn component_dispatch() -> (i32, u64) {
    let index = read_volatile((FSD_SHARED_VADDR + SH_REQ_FILEID) as *const u64);
    let Some(image) = hosted_private_images::images(FSD_SHARED_VADDR).nth(index as usize) else {
        return (STATUS_INVALID_PARAMETER, 0);
    };
    let path = nt_hosted_runtime::driver_registry_path(image.service.as_str());
    let name = hosted_dependency_initialize::pool_unicode_string(path);
    if name == 0 {
        return (STATUS_INSUFFICIENT_RESOURCES, 0);
    }
    let status = hosted_framework_library::start(image, name);
    pool_free(name);
    (status, if status < 0 { 0 } else { driver_object(image) })
}

fn driver_object(image: &PrivateImage) -> u64 {
    image.driver_object.load(Ordering::Acquire)
}
