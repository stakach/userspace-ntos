//! `IRP_MN_MOUNT_VOLUME`: a volume is offered to the registered file systems when a name on it
//! is opened (`IopMountVolume`). `IRP_MN_LOAD_FILE_SYSTEM`: a recognizer that knows the volume
//! loads its driver (`IopLoadFileSystemDriver`).
//!
//! An open that needs a mounted volume keeps a [`VolumeNameWait`]. Root asks one file system at
//! a time, in a dispatch to that driver. The driver's side makes its copy of the volume device,
//! sends the request, and reports the device the driver left in the volume's VPB.
//!
//! The request goes to the file system's own device: a filter attached above it lives in another
//! address space and does not see the mount.

use super::*;
use super::component_scheduler::service_continuation::RootRow;
use super::hosted_foreign_device::ForeignDevice;
use nt_io_manager::volume_mount_search::{MountQuestion, MountRequest, MountWaiter, VolumeMounts};
use nt_io_manager::DeviceId;
use nt_io_abi::file_system_minor::{IRP_MN_LOAD_FILE_SYSTEM, IRP_MN_MOUNT_VOLUME};
use nt_status::NtStatus;

const OP_QUESTION: u64 = 1;
const OP_BIND: u64 = 2;
const OP_ANSWER: u64 = 3;
const OP_FORGET: u64 = 4;

const IRP_MOUNT_COMPLETION: u32 = 0x02;
const IRP_SYNCHRONOUS_PAGING_IO: u32 = 0x40;
const DEVICE_VPB: u64 = 0x38;
const VPB_FLAGS: u64 = 0x04;
const VPB_MOUNTED: u16 = 1;
const VPB_MOUNTED_DEVICE: u64 = 0x08;
const VPB_REFERENCE_COUNT: u64 = 0x1C;

#[repr(C)]
#[derive(Clone, Copy)]
struct Question {
    file_system: u64,
    /// [`MountRequest::LoadFileSystem`]; then `volume` is not used.
    load: u64,
    volume: ForeignDevice,
}

const _: () = assert!(core::mem::size_of::<Question>() as u64 <= FSD_ARG_BYTES);

// --- in the file system driver ---

/// An answer without the right shape may have changed root's records: neither repeating nor
/// ignoring the request is safe.
unsafe fn call(operation: u64, a1: u64, a2: u64) -> i32 {
    let (info, status, _, _, _) = call_on4_raw(
        (FSD_SERVICE_VOLUME_MOUNT_LABEL << 12) | 4, operation, a1, a2, 0);
    if info != 2 {
        crate::provider_bugcheck::report(
            0xc4, [FSD_SERVICE_VOLUME_MOUNT_LABEL, operation, a1, info]);
    }
    status as u32 as i32
}

pub(super) unsafe fn component_dispatch() -> (i32, u64) {
    let question = {
        let _guard = component_device_reply_lock();
        let status = call(OP_QUESTION, 0, 0);
        if status != STATUS_SUCCESS {
            return (status, 0);
        }
        core::ptr::read_volatile(hosted_lane_window::component_arg() as *const Question)
    };
    if question.load != 0 {
        let status = send(question.file_system, IRP_MN_LOAD_FILE_SYSTEM, None, 0);
        return (call(OP_ANSWER, status as u32 as u64, 0), 0);
    }
    let volume = question.volume.address_or_copy(|copy| call(OP_BIND, copy, 0) == STATUS_SUCCESS);
    let (status, mounted) = if volume == 0 {
        (STATUS_INSUFFICIENT_RESOURCES, 0)
    } else {
        mount(question.file_system, volume)
    };
    (call(OP_ANSWER, status as u32 as u64, mounted), 0)
}

/// What the file system answered, and the device it mounted on the volume.
unsafe fn mount(file_system: u64, volume: u64) -> (i32, u64) {
    let vpb = read_unaligned((volume + DEVICE_VPB) as *const u64);
    if vpb == 0 {
        return (STATUS_INVALID_DEVICE_REQUEST, 0);
    }
    let status = send(file_system, IRP_MN_MOUNT_VOLUME, Some((vpb, volume)), 0);
    let mounted = if status >= 0 {
        // The file system may have put another block into the device.
        let vpb = read_unaligned((volume + DEVICE_VPB) as *const u64);
        *((vpb + VPB_FLAGS) as *mut u16) |= VPB_MOUNTED;
        *((vpb + VPB_REFERENCE_COUNT) as *mut u32) += 1;
        read_unaligned((vpb + VPB_MOUNTED_DEVICE) as *const u64)
    } else {
        0
    };
    (status, mounted)
}

/// `file_system` no longer has its volume on `volume`; both are this driver's pointers.
pub(super) unsafe fn forget(volume: u64, file_system: u64) -> i32 {
    call(OP_FORGET, volume, file_system)
}

/// Send a file system control request about `volume`, which is a VPB and a device.
pub(super) unsafe fn send(
    file_system: u64, minor: u8, volume: Option<(u64, u64)>, stack_flags: u8,
) -> i32 {
    let stack = |device| hosted_synchronous_fsd_request::device_contract(device)
        .map(|(stack_count, _)| stack_count);
    let stack_count = match (stack(file_system), volume.map(|(_, device)| stack(device))) {
        (Some(file_system), None) => Some(file_system),
        (Some(file_system), Some(Some(volume))) => file_system.checked_add(volume),
        _ => return STATUS_INVALID_DEVICE_REQUEST,
    };
    let irp = stack_count.map_or(0, |stack_count| s_io_allocate_irp(stack_count, 0));
    if irp == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if volume.is_some() {
        let flags = IRP_MOUNT_COMPLETION | IRP_SYNCHRONOUS_PAGING_IO;
        write_unaligned((irp + 0x10) as *mut u32, flags);
    }
    write_unaligned((irp + 0x98) as *mut u64, s_current_thread());
    let next = irp_next_stack_location(irp);
    let bytes = core::slice::from_raw_parts_mut(next as *mut u8, WDM_X64_IO_STACK_LOCATION_SIZE);
    write_wdm_io_stack_location(bytes, WdmIoStackLocationInit {
        major: major::IRP_MJ_FILE_SYSTEM_CONTROL,
        minor,
        device_object: file_system,
        ..Default::default()
    }).expect("the slice is one stack location");
    *((next + 2) as *mut u8) = stack_flags;
    if let Some((vpb, device)) = volume {
        // Parameters.MountVolume and Parameters.VerifyVolume
        write_unaligned((next + 0x08) as *mut u64, vpb);
        write_unaligned((next + 0x10) as *mut u64, device);
    }
    let status = match send_irp_and_wait(file_system, irp) {
        Ok(()) => read_unaligned((irp + WDM_X64_IRP_IO_STATUS_STATUS_OFFSET) as *const i32),
        Err(status) => status,
    };
    s_io_free_irp(irp);
    status
}

// --- in the executive ---

static mut MOUNTS: Option<VolumeMounts> = None;

unsafe fn mounts() -> &'static mut VolumeMounts {
    (*core::ptr::addr_of_mut!(MOUNTS)).get_or_insert_with(VolumeMounts::default)
}

/// The file system that has the question now.
struct Running {
    question: MountQuestion,
    answer: Option<NtStatus>,
}

static mut RUNNING: Option<Running> = None;
/// Its dispatch, where that was still running when root went on.
static mut PENDING: Option<PendingProjectionControl> = None;

/// A name that led to a volume without a file system, waiting until one is mounted.
pub(crate) struct VolumeNameWait {
    volume: DeviceId,
    remaining: alloc::vec::Vec<u16>,
    name_use: DeviceNameUse,
    waiter: Option<MountWaiter>,
}

impl VolumeNameWait {
    pub(super) unsafe fn begin(
        volume: DeviceId,
        remaining: alloc::vec::Vec<u16>,
        name_use: DeviceNameUse,
    ) -> Result<Self, u32> {
        let _durable = crate::allocator::enter_durable();
        let waiter = mounts().join(volume).map_err(|status| status.raw() as u32)?;
        Ok(Self { volume, remaining, name_use, waiter: Some(waiter) })
    }

    pub(crate) unsafe fn answered(&self) -> bool {
        self.waiter.as_ref().is_some_and(|waiter| mounts().answer(waiter).is_some())
    }

    /// Where the name leads, once the search for a file system has ended. The volume stands for
    /// itself when it is opened as a whole and no file system knows it.
    pub(crate) unsafe fn resolve(&self) -> Option<Result<(u64, alloc::vec::Vec<u16>), u32>> {
        let answer = mounts().answer(self.waiter.as_ref()?)?;
        Some(match answer {
            Err(status) if !self.remaining.is_empty() => Err(status.raw() as u32),
            _ => {
                let device = io_manager_mut()
                    .named_device_target(self.volume, &self.remaining, self.name_use);
                let mut remaining = alloc::vec::Vec::new();
                match remaining.try_reserve_exact(self.remaining.len()) {
                    Ok(()) => {
                        remaining.extend_from_slice(&self.remaining);
                        Ok((device.raw(), remaining))
                    }
                    Err(_) => Err(STATUS_INSUFFICIENT_RESOURCES as u32),
                }
            }
        })
    }

    pub(crate) fn volume(&self) -> u64 {
        self.volume.raw()
    }
}

impl Drop for VolumeNameWait {
    fn drop(&mut self) {
        if let Some(waiter) = self.waiter.take() {
            unsafe { mounts().leave(waiter) };
        }
    }
}

unsafe fn instance_of(domain: HostedDomainIdentity) -> Option<usize> {
    driver_instances()?.iter().position(|inst|
        inst.used && inst.ready && inst.exec_arg_va != 0
            && instance_domain_identity(*inst) == Some(domain))
}

unsafe fn next_question() -> Option<(MountQuestion, usize)> {
    if (*core::ptr::addr_of!(RUNNING)).is_some() || (*core::ptr::addr_of!(MOUNTS)).is_none() {
        return None;
    }
    let _durable = crate::allocator::enter_durable();
    let question = mounts().next_question(io_manager_mut(), |file_system| unsafe {
        instance_of(file_system.domain()).is_some_and(|at| device_projection_control_admissible(at))
    })?;
    Some((question, instance_of(question.file_system.domain())?))
}

/// Root boundary: continue the unfinished dispatch, or ask one file system.
pub(super) unsafe fn redrive() -> usize {
    let Some(row) = RootRow::current() else { return 0 };
    let dispatched = if let Some(pending) = (*core::ptr::addr_of_mut!(PENDING)).take() {
        pending.poll()
    } else if let Some((question, index)) = next_question() {
        mounts().asked(&question);
        *core::ptr::addr_of_mut!(RUNNING) = Some(Running { question, answer: None });
        let driver_object = instance(index).map_or(0, |inst| inst.driver_object);
        dispatch_device_projection_control_kept_at_root(
            &row, index, driver_object, FSD_DISPATCH_VOLUME_MOUNT, 0, 0,
            crate::initial_system_driver_caller(),
        )
    } else {
        return 0;
    };
    let result = match dispatched {
        ProjectionControl::Pending(pending) => {
            *core::ptr::addr_of_mut!(PENDING) = Some(pending);
            return 0;
        }
        ProjectionControl::Done(result) => result,
    };
    let running = (*core::ptr::addr_of_mut!(RUNNING)).take()
        .expect("a mount dispatch has its question");
    // A driver that never answered may have mounted the volume for itself: nobody else is asked.
    let status = running.answer.unwrap_or(match result {
        Err(status) if status.is_error() => status,
        _ => NtStatus::UNSUCCESSFUL,
    });
    let _durable = crate::allocator::enter_durable();
    mounts().answered(&running.question, status);
    print_str(b"[volume-mount] volume=");
    print_u64(running.question.volume.raw());
    print_str(match running.question.request {
        MountRequest::Mount => b" asked file-system=",
        MountRequest::LoadFileSystem => b" driver wanted by file-system=",
    });
    print_u64(running.question.file_system.device_id().raw());
    print_str(b" status=0x");
    print_hex(status.raw() as u32);
    print_str(b"\n");
    crate::native_file_target_open_work::object_answered(crate::monotonic_time_100ns());
    1
}

/// What [`redrive`] would do now; it changes with progress, never with a refusal.
pub(super) unsafe fn ready_identity() -> Option<u64> {
    match &*core::ptr::addr_of!(PENDING) {
        Some(pending) => pending.ready_identity(),
        None => next_question().map(|(question, _)| question.ticket),
    }
}

pub(crate) unsafe fn service(
    channel: &PumpChannel,
    reply_cap: u64,
    badge: u64,
    words: [u64; 4],
) -> (i32, u64) {
    (serve(channel, reply_cap, badge, words).err().map_or(STATUS_SUCCESS, NtStatus::raw), 0)
}

unsafe fn serve(
    channel: &PumpChannel,
    reply_cap: u64,
    badge: u64,
    [operation, a1, a2, a3]: [u64; 4],
) -> Result<(), NtStatus> {
    let _durable = crate::allocator::enter_durable();
    let (index, inst) = instance_for_pump_channel(channel, reply_cap)
        .ok_or(NtStatus::ACCESS_DENIED)?;
    let domain = instance_domain_identity(inst).ok_or(NtStatus::ACCESS_DENIED)?;
    if operation == OP_FORGET && a3 == 0 {
        hosted_driver_caller(index, inst, badge).ok_or(NtStatus::ACCESS_DENIED)?;
        let io = io_manager_mut();
        let device = |address| io.hosted_device_by_identity(domain, address)
            .ok_or(NtStatus::INVALID_PARAMETER);
        let (volume, file_system) = (device(a1)?, device(a2)?);
        io.forget_file_system(volume, file_system)?;
        crate::mounted_volume::retire_section_mount(file_system);
        return Ok(());
    }
    let running = (*core::ptr::addr_of_mut!(RUNNING)).as_mut()
        .filter(|running| running.question.file_system.domain() == domain
            && running.answer.is_none())
        .ok_or(NtStatus::ACCESS_DENIED)?;
    if hosted_driver_caller(index, inst, badge).is_none() {
        return Err(NtStatus::ACCESS_DENIED);
    }
    if a3 != 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let question = running.question;
    match operation {
        OP_QUESTION => {
            let arguments = hosted_lane_window::executive_arg(channel.shared_va, inst.exec_arg_va);
            if arguments == 0 {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            core::ptr::write_volatile(arguments as *mut Question, Question {
                file_system: question.file_system.address(),
                load: u64::from(question.request == MountRequest::LoadFileSystem),
                volume: ForeignDevice::describe(domain, question.volume)?,
            });
            Ok(())
        }
        OP_BIND if question.request == MountRequest::Mount => hosted_device_publication::register_foreign_hosted_device_projection(
            inst, domain, a1, question.volume,
        ).map(|_| ()).map_err(|error| error.status),
        OP_ANSWER => {
            let status = NtStatus(a1 as u32 as i32);
            let mounted = status.is_success() && question.request == MountRequest::Mount;
            running.answer = Some(if mounted {
                match record_mount(domain, question, a2) {
                    Ok(()) => NtStatus::SUCCESS,
                    Err(status) => status,
                }
            } else {
                status
            });
            Ok(())
        }
        _ => Err(NtStatus::INVALID_PARAMETER),
    }
}

/// The device in the volume's VPB has to be one of the driver that was asked.
unsafe fn record_mount(
    domain: HostedDomainIdentity,
    question: MountQuestion,
    address: u64,
) -> Result<(), NtStatus> {
    let io = io_manager_mut();
    let mounted = io.hosted_device_by_identity(domain, address)
        .ok_or(NtStatus::INVALID_DEVICE_REQUEST)?;
    let owner = |device: DeviceId| io.device(device).map(|record| record.driver_id);
    if owner(mounted).is_none() || owner(mounted) != owner(question.file_system.device_id()) {
        return Err(NtStatus::INVALID_DEVICE_REQUEST);
    }
    io.mount_file_system(question.volume, mounted)?;
    crate::mounted_volume::publish_section_mount(mounted)
        .inspect_err(|_| io.forget_file_system(question.volume, mounted)
            .expect("the volume was mounted just now"))
}
