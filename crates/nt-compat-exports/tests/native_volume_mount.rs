//! #1169: the root asks each volume that arrives which partition it is, and binds the one that
//! holds the mounted boot volume. Runs the real request owner and the real arrival list with a
//! scripted driver.
#![allow(static_mut_refs)]

extern crate alloc;

use nt_io_manager::{DeviceId, IrpId};
mod major { pub const IRP_MJ_DEVICE_CONTROL: u8 = 0x0e; }
use nt_status::NtStatus;
use nt_types::{ClientId, NtPath};
use std::sync::Mutex;

#[path = "../../../components/ntos-executive/src/root_device_control.rs"]
#[allow(dead_code)]
mod root_device_control;
#[path = "../../../components/ntos-executive/src/hosted_volume_mount.rs"]
mod hosted_volume_mount;
#[path = "../../../components/ntos-executive/src/hosted_drive_letter.rs"]
mod hosted_drive_letter;

const MOUNT_MANAGER: DeviceId = DeviceId(4);
const IO_MANAGER_COMPONENT_ID: u64 = 3;
const FILE_SYSTEM: DeviceId = DeviceId(90);
const BOOT_PARTITION: [u8; 16] = [7; 16];
const VOLUME: [u64; 2] = [0x11d0_b6bf_53f5_630d, 0x8bfb_1ec9_a000_f294];

/// What the driver does with each send, in order.
#[derive(Clone)]
enum Send {
    Refuse(NtStatus),
    Return(Vec<u8>),
    Keep,
}

#[derive(Default)]
struct World {
    sends: Vec<Send>,
    sent_to: Vec<DeviceId>,
    inputs: Vec<Vec<u8>>,
    codes: Vec<u32>,
    no_mount_manager: bool,
    arrival_undelivered: bool,
    completed: Option<(DeviceId, Vec<u8>)>,
    refused_acks: usize,
    acks: usize,
    copies: usize,
    gone: Vec<DeviceId>,
    at_root: bool,
    mounted: Option<(DeviceId, DeviceId)>,
    followed: usize,
}

static WORLD: Mutex<Option<World>> = Mutex::new(None);
static SERIAL: Mutex<()> = Mutex::new(());

fn world<R>(use_it: impl FnOnce(&mut World) -> R) -> R {
    use_it(WORLD.lock().unwrap().as_mut().unwrap())
}

fn start(sends: Vec<Send>) -> std::sync::MutexGuard<'static, ()> {
    let serial = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    *WORLD.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) =
        Some(World { sends, at_root: true, ..World::default() });
    unsafe { hosted_drive_letter::forget() };
    serial
}

fn gpt(partition: [u8; 16]) -> Vec<u8> {
    [&[24, 0][..], b"DMIO:ID:", &partition].concat()
}

/// What the driver answers on a disk whose MBR names more than the GPT (the live image).
fn mbr(starting_offset: u64) -> Vec<u8> {
    [&[12, 0, 0x0f, 0x16, 0x78, 0x35][..], &starting_offset.to_le_bytes()].concat()
}

// The names the two modules take from their parent.
fn print_str(_: &[u8]) {}
fn print_u64(_: u64) {}
fn print_hex(_: u32) {}
mod component_scheduler {
    pub mod service_continuation {
        pub struct RootRow;
        impl RootRow {
            pub unsafe fn current() -> Option<Self> {
                crate::world(|world| world.at_root).then_some(Self)
            }
        }
    }
}
struct Device { name: Option<NtPath> }
fn parse_nt_path(name: &str) -> Option<NtPath> { NtPath::parse_str(name).ok() }
mod img_spawn {
    pub struct Paths;
    impl Paths { pub fn drive(&self) -> &[u8] { b"C:" } }
    pub fn boot_paths() -> Paths { Paths }
}
mod hosted_driver_pnp_notification {
    pub unsafe fn arrival_undelivered(class: [u64; 2]) -> bool {
        assert_eq!(class, crate::VOLUME);
        crate::world(|world| world.arrival_undelivered)
    }
}
struct Manager;
fn io_manager_mut() -> Manager { Manager }
impl Manager {
    fn device(&self, device: DeviceId) -> Option<Device> {
        world(|world| !world.gone.contains(&device)).then(|| Device {
            name: NtPath::parse_str(&format!(r"\Device\HarddiskVolume{}", device.0)).ok(),
        })
    }
    fn device_id_by_name(&self, name: &NtPath) -> Option<DeviceId> {
        assert_eq!(name, &NtPath::parse_str(r"\Device\MountPointManager").unwrap());
        world(|world| !world.no_mount_manager).then_some(MOUNT_MANAGER)
    }
    fn mounted_file_system(&self, volume: DeviceId) -> Option<DeviceId> {
        world(|world| world.mounted).filter(|pair| pair.0 == volume).map(|pair| pair.1)
    }
    fn mount_file_system(&self, volume: DeviceId, fs: DeviceId) -> Result<(), NtStatus> {
        world(|world| world.mounted = Some((volume, fs)));
        Ok(())
    }
}
mod mounted_volume {
    pub fn exec_volume_device() -> Option<u64> { Some(crate::FILE_SYSTEM.0) }
}
mod boot_namespace {
    pub unsafe fn follow_volume(device: u64) -> Result<(), nt_status::NtStatus> {
        assert_eq!(device, crate::FILE_SYSTEM.0);
        crate::world(|world| {
            assert!(world.mounted.is_some(), "the links follow a finished mount");
            world.followed += 1;
        });
        Ok(())
    }
}
struct BootFs { partition_guid: [u8; 16], disk_signature: u32, volume_start_lba: u64 }
unsafe fn exec_fs() -> Option<BootFs> {
    Some(BootFs { partition_guid: BOOT_PARTITION, disk_signature: 0x3578_160f, volume_start_lba: 2048 })
}
struct Caller;
impl Caller {
    fn original_thread(&self) -> Self { Self }
    fn thread_id(&self) -> u32 { 24 }
}
fn initial_system_driver_caller() -> Caller { Caller }
mod hosted_file_owners {
    use nt_io_manager::detached_file_irp::{ExternalFileIrpDispatchPolicy, ExternalFileIrpRequest};
    pub struct Buffers(Vec<u8>);
    impl Buffers {
        pub fn into_parts(self) -> (Vec<u8>, Vec<u8>) { (Vec::new(), self.0) }
    }
    #[allow(dead_code)]
    pub enum DispatchResult {
        Returned { status: nt_status::NtStatus, information: u64, buffers: Buffers, more: () },
        Outstanding { irp_id: nt_io_manager::IrpId },
    }
    pub fn dispatch_deferring(_: crate::Caller, request: ExternalFileIrpRequest, input: &[u8],
        output: &[u8], policy: ExternalFileIrpDispatchPolicy)
        -> Result<DispatchResult, nt_status::NtStatus>
    {
        // The policy that returns a whole buffer needs one.
        assert_eq!(policy == ExternalFileIrpDispatchPolicy::BufferedDeviceControlAtDevice,
            !output.is_empty());
        match crate::world(|world| {
            world.sent_to.push(request.device_id);
            world.inputs.push(input.to_vec());
            let nt_io_manager::IoParameters::DeviceControl(control) = &request.parameters else {
                panic!("only device controls are sent")
            };
            world.codes.push(control.ioctl_code);
            world.sends.remove(0)
        }) {
            crate::Send::Refuse(status) => Err(status),
            crate::Send::Return(answer) => Ok(DispatchResult::Returned {
                status: nt_status::NtStatus::SUCCESS, information: answer.len() as u64,
                buffers: Buffers(answer), more: () }),
            crate::Send::Keep => Ok(DispatchResult::Outstanding { irp_id: nt_io_manager::IrpId(5) }),
        }
    }
}
struct Completion {
    client_id: u64, device_id: u64, requestor_tid: u64, major: u8, status: u32, information: u64,
}
fn completed_device_control_irp_exact(irp: u64) -> Option<Completion> {
    assert_eq!(irp, 5);
    world(|world| world.completed.clone()).map(|(device, answer)| Completion {
        client_id: IO_MANAGER_COMPONENT_ID, device_id: device.0, requestor_tid: 24,
        major: major::IRP_MJ_DEVICE_CONTROL, status: 0, information: answer.len() as u64,
    })
}
fn copy_completed_irp_output_exact(_: u64, _: usize, output: &mut [u8]) -> Result<usize, NtStatus> {
    world(|world| {
        world.copies += 1;
        output.copy_from_slice(&world.completed.as_ref().unwrap().1[..output.len()]);
    });
    Ok(output.len())
}
fn acknowledge_completed_irp_strict(_: u64) -> Result<(), NtStatus> {
    world(|world| {
        world.acks += 1;
        if world.refused_acks == 0 { return Ok(()); }
        world.refused_acks -= 1;
        Err(NtStatus::DEVICE_BUSY)
    })
}
mod completion_retry {
    pub fn retried<T, E>(result: Result<T, E>) -> Result<T, E> { result }
}

unsafe fn arrive(device: u64) {
    hosted_volume_mount::interface_enabled(VOLUME, DeviceId(device)).unwrap();
}

#[test]
fn only_the_boot_partition_becomes_the_boot_volume() {
    let _serial = start(vec![Send::Return(gpt([1; 16])), Send::Return(gpt(BOOT_PARTITION))]);
    unsafe {
        hosted_volume_mount::interface_enabled([1, 2], DeviceId(10)).unwrap();
        assert_eq!(hosted_volume_mount::redrive(), 0, "another interface class is no volume");
        arrive(11);
        arrive(12);
        arrive(12);
        assert_eq!(hosted_volume_mount::redrive(), 2);
        arrive(12);
        assert_eq!(hosted_volume_mount::redrive(), 0, "a bound volume is not asked again");
    }
    world(|world| {
        assert_eq!(world.sent_to, [DeviceId(11), DeviceId(12)]);
        assert_eq!((world.mounted, world.followed), (Some((DeviceId(12), FILE_SYSTEM)), 1));
    });
}

#[test]
fn the_boot_partition_is_also_known_by_its_place_on_an_mbr_disk() {
    let _serial = start(vec![Send::Return(mbr(512)), Send::Return(mbr(2048 * 512))]);
    unsafe {
        arrive(11);
        arrive(12);
        assert_eq!(hosted_volume_mount::redrive(), 2);
    }
    world(|world| assert_eq!((world.mounted, world.followed), (Some((DeviceId(12), FILE_SYSTEM)), 1)));
}

#[test]
fn a_busy_driver_is_asked_later_and_an_entered_one_once() {
    let _serial = start(vec![Send::Refuse(NtStatus::DEVICE_BUSY), Send::Keep]);
    unsafe {
        arrive(12);
        world(|world| world.at_root = false);
        assert_eq!(hosted_volume_mount::redrive(), 0, "nothing is sent below the root");
        world(|world| { assert!(world.sent_to.is_empty()); world.at_root = true; });
        assert_eq!(hosted_volume_mount::redrive(), 0);
        assert_eq!(hosted_volume_mount::redrive(), 1);
        assert_eq!(hosted_volume_mount::redrive(), 0, "the driver still has it");
        world(|world| {
            world.completed = Some((DeviceId(12), gpt(BOOT_PARTITION)));
            world.refused_acks = 1;
            // The request is followed to its end even when the device is going away.
            world.gone.push(DeviceId(12));
        });
        assert_eq!(hosted_volume_mount::redrive(), 1, "the answer is copied");
        world(|world| assert_eq!(world.mounted, None));
        assert_eq!(hosted_volume_mount::redrive(), 1);
    }
    world(|world| {
        assert_eq!((world.sent_to.len(), world.copies, world.acks), (2, 1, 2));
        assert_eq!(world.followed, 1);
    });
}

#[test]
fn a_refused_or_unknown_volume_is_left_alone() {
    let _serial = start(vec![
        Send::Refuse(NtStatus::INVALID_DEVICE_REQUEST),
        Send::Return(vec![4, 0, 1, 2, 3, 4]),
    ]);
    unsafe {
        arrive(11);
        arrive(12);
        arrive(13);
        world(|world| world.gone.push(DeviceId(13)));
        assert_eq!(hosted_volume_mount::redrive(), 3);
        assert_eq!(hosted_volume_mount::redrive(), 0);
    }
    world(|world| assert_eq!((world.mounted, world.sent_to.len()), (None, 2)));
}

/// Bind volume 12 and leave its letter to the scripted mount manager.
unsafe fn bind_boot_volume() {
    arrive(12);
    assert_eq!(hosted_volume_mount::redrive(), 1);
    assert_eq!(world(|world| world.followed), 1);
}

#[test]
fn the_mount_manager_is_told_the_boot_volumes_letter_once_it_knows_the_volume() {
    let _serial = start(vec![Send::Return(gpt(BOOT_PARTITION)),
        Send::Refuse(NtStatus::DEVICE_BUSY), Send::Return(Vec::new()),
        Send::Refuse(NtStatus::DEVICE_BUSY), Send::Return(Vec::new())]);
    unsafe {
        assert_eq!(hosted_drive_letter::redrive(), 0, "no volume, no letter");
        world(|world| world.arrival_undelivered = true);
        bind_boot_volume();
        assert_eq!(hosted_drive_letter::redrive(), 0, "it has not met the volume yet");
        world(|world| { world.arrival_undelivered = false; world.at_root = false; });
        assert_eq!(hosted_drive_letter::redrive(), 0, "nothing is sent below the root");
        world(|world| world.at_root = true);
        assert_eq!(hosted_drive_letter::redrive(), 0, "a busy driver is asked again");
        assert_eq!(hosted_drive_letter::redrive(), 1);
        assert_eq!(hosted_drive_letter::redrive(), 0, "busy with the letter it was given");
        assert_eq!(hosted_drive_letter::redrive(), 1);
        assert_eq!(hosted_drive_letter::redrive(), 0, "told once");
    }
    world(|world| {
        assert_eq!(world.sent_to, [DeviceId(12), MOUNT_MANAGER, MOUNT_MANAGER, MOUNT_MANAGER, MOUNT_MANAGER]);
        let volume = NtPath::parse_str(r"\Device\HarddiskVolume12").unwrap();
        let request = nt_io_manager::mount_points::drive_letter_request(b'C', &volume).unwrap();
        assert_eq!(world.inputs[1..], [request.clone(), request, Vec::new(), Vec::new()]);
        // The other volumes get their letters only after the boot volume has its own.
        assert_eq!(world.codes[1..], [0x006D_C000, 0x006D_C000, 0x006D_C014, 0x006D_C014]);
    });
}

#[test]
fn a_letter_request_that_the_driver_keeps_is_followed_to_its_end() {
    let _serial = start(vec![Send::Return(gpt(BOOT_PARTITION)), Send::Keep, Send::Return(Vec::new())]);
    unsafe {
        bind_boot_volume();
        assert_eq!(hosted_drive_letter::redrive(), 1);
        assert_eq!(hosted_drive_letter::redrive(), 0, "the driver still has it");
        assert!(!hosted_volume_mount::letters_assigned(true), "the first process waits for it");
        world(|world| world.completed = Some((MOUNT_MANAGER, Vec::new())));
        assert_eq!(hosted_drive_letter::redrive(), 1);
        assert!(!hosted_volume_mount::letters_assigned(true), "the other volumes have none yet");
        assert_eq!(hosted_drive_letter::redrive(), 1);
        assert!(hosted_volume_mount::letters_assigned(false), "whatever other drivers still do");
        assert_eq!(hosted_drive_letter::redrive(), 0);
    }
    world(|world| assert_eq!((world.sent_to.len(), world.acks), (3, 1)));
}

#[test]
fn a_system_without_the_boot_volume_waits_for_its_boot_drivers_only() {
    let _serial = start(vec![Send::Refuse(NtStatus::DEVICE_BUSY), Send::Return(gpt([9; 16]))]);
    unsafe {
        assert!(!hosted_volume_mount::letters_assigned(false), "a driver may still bring it");
        assert!(hosted_volume_mount::letters_assigned(true));
        arrive(12);
        assert!(!hosted_volume_mount::letters_assigned(true), "this one may be it");
        assert_eq!(hosted_volume_mount::redrive(), 0);
        assert!(!hosted_volume_mount::letters_assigned(true));
        assert_eq!(hosted_volume_mount::redrive(), 1);
        assert!(hosted_volume_mount::letters_assigned(true), "it was another one");
        assert!(!hosted_volume_mount::letters_assigned(false));
    }
}

#[test]
fn a_system_without_a_mount_manager_keeps_the_letter_it_made() {
    let _serial = start(vec![Send::Return(gpt(BOOT_PARTITION))]);
    unsafe {
        bind_boot_volume();
        world(|world| world.no_mount_manager = true);
        assert!(!hosted_volume_mount::letters_assigned(true));
        assert_eq!(hosted_drive_letter::redrive(), 1);
        assert!(hosted_volume_mount::letters_assigned(false));
        assert_eq!(hosted_drive_letter::redrive(), 0);
    }
    world(|world| assert_eq!(world.sent_to, [DeviceId(12)]));
}
