//! Exercise the native overlay probe's source against deterministic FileBasic completion.

use std::process::Command;

#[test]
fn mounted_overlay_probe_accepts_a_pending_basic_completion() {
    let source = include_str!("../../../components/ntos-executive/src/mounted_volume_ingress_probe.rs");
    let start = source.find("#[derive(Clone, Copy)]\nenum OverlaySetPhase").unwrap();
    let end = source.find("pub(crate) unsafe fn run_overlay(").unwrap();
    let finish = source.split_once("unsafe fn finish_overlay_probe_file(").unwrap().1
        .split_once("\npub(crate) unsafe fn run_copy_up(").unwrap().0;
    let fixture = format!("{SUPPORT}\n{}\nunsafe fn finish_overlay_probe_file({finish}\n{CASES}", &source[start..end]);
    let directory = std::env::temp_dir().join(format!("nt-overlay-probe-pending-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&input, fixture).unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(built.status.success(), "fixture compilation:\n{}", String::from_utf8_lossy(&built.stderr));
    let result = Command::new(&binary).output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(result.status.success(), "native probe File lifetime:\n{}", String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Id(u64);
impl Id { fn raw(self) -> u64 { self.0 } }
use Id as FileId;
use Id as IrpId;
use Id as DeviceId;
use Id as DriverId;
use Id as ClientId;
const FILE: FileId = FileId(19);
const IRP: IrpId = IrpId(0x0002_0000_002b);
const STALE_IRP: IrpId = IrpId(0x0001_0000_002b);
const DEVICE: DeviceId = DeviceId(31);
const DRIVER: DriverId = DriverId(39);
const TID: u64 = 77;
const STAMP: u64 = 0x01DA_0000_0000_0000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct NtStatus(i32);
impl NtStatus {
    const SUCCESS: Self = Self(0);
    const PENDING: Self = Self(0x103);
    const FAIL: Self = Self(0xc0000034u32 as i32);
}
enum CompletionStep<T> { Done(T), Retry, Failed(u32) }
mod completion_retry {
    use super::*;
    pub fn step_status<T>(result: Result<T, NtStatus>) -> CompletionStep<T> {
        match result {
            Ok(value) => CompletionStep::Done(value),
            Err(NtStatus::PENDING) => CompletionStep::Retry,
            Err(error) => CompletionStep::Failed(error.0 as u32),
        }
    }
}
#[derive(Clone, Copy, PartialEq)]
enum IrpCompletionOrigin { Driver, TransportFailure }

mod nt_process { pub mod native_handle {
    #[derive(Clone, Copy)] pub struct NativeHandleCaller;
    impl NativeHandleCaller {
        pub fn original_thread(self) -> Self { self }
        pub fn thread_id(self) -> u32 { super::super::TID as u32 }
    }
}}
mod nt_fs {
    pub const FILE_BASIC_INFORMATION: u32 = 4;
    pub const FILE_STANDARD_INFORMATION: u32 = 5;
    pub const FILE_DISPOSITION_INFORMATION: u32 = 13;
    pub const FILE_POSITION_INFORMATION: u32 = 14;
    pub const STATUS_INVALID_HANDLE: u32 = 0xc0000008;
}
mod major {
    pub const IRP_MJ_QUERY_INFORMATION: u8 = 5;
    pub const IRP_MJ_SET_INFORMATION: u8 = 6;
}
mod nt_io_manager {
    pub struct SetInformationParameters {
        pub info_class: u32, pub length: u32, pub target_file: Option<super::FileId>,
        pub control: SetInformationControl,
    }
    pub enum SetInformationControl { None }
}

#[derive(Clone, Copy, PartialEq)]
enum Scenario {
    Success, Late, Stale, Foreign, RefusedCompletion, RefusedAck, RetryAck, TerminalError,
    RefusedRelease,
}
struct State {
    scenario: Scenario, events: Vec<&'static str>, open: bool, prepared: u8,
    published: bool, acknowledged: bool, ack_attempts: u8, delete: u8,
}
impl State {
    const fn new(scenario: Scenario) -> Self {
        Self { scenario, events: Vec::new(), open: true, prepared: 0,
            published: false, acknowledged: false, ack_attempts: 0, delete: 0 }
    }
}
static STATE: Mutex<State> = Mutex::new(State::new(Scenario::Success));

struct FileRecord { client_id: ClientId, device_id: DeviceId, state: FileState }
struct FileState(bool);
impl FileState { fn is_open(&self) -> bool { self.0 } }
struct DeviceRecord { driver_id: DriverId }
struct Request {
    id: IrpId, file_id: Option<FileId>, client_id: ClientId, origin_device_id: DeviceId,
    origin_driver_id: DriverId, requestor_tid: u64, origin_major: u8,
}
struct CompletedIrp {
    id: IrpId, file_id: Option<FileId>, client_id: ClientId, device_id: DeviceId,
    driver_id: DriverId, requestor_tid: u64, major: u8,
    completion_origin: IrpCompletionOrigin, status: NtStatus, information: u64, file_context: Option<u64>,
}
struct Io;
impl Io {
    fn file(&self, id: FileId) -> Option<FileRecord> {
        (id == FILE).then(|| FileRecord { client_id: probe_client(), device_id: DEVICE,
            state: FileState(STATE.lock().unwrap().open) })
    }
    fn device(&self, id: DeviceId) -> Option<DeviceRecord> {
        (id == DEVICE).then_some(DeviceRecord { driver_id: DRIVER })
    }
    fn irp(&self, irp: IrpId) -> Option<Request> {
        let state = STATE.lock().unwrap();
        (irp == IRP).then_some(Request {
            id: IRP, file_id: Some(FILE),
            client_id: if state.scenario == Scenario::Foreign { ClientId(80) } else { probe_client() },
            origin_device_id: DEVICE, origin_driver_id: DRIVER, requestor_tid: TID,
            origin_major: major::IRP_MJ_SET_INFORMATION,
        })
    }
    fn publish_ready_completion_for(&self, irp: IrpId) {
        assert_eq!(irp, IRP);
        let mut state = STATE.lock().unwrap();
        assert!(state.open);
        state.events.push("publish");
        state.published = state.prepared == 2;
    }
    fn completed_irp(&self, irp: IrpId) -> Option<CompletedIrp> {
        let state = STATE.lock().unwrap();
        (irp == IRP && state.published && !state.acknowledged).then_some(CompletedIrp {
            id: IRP, file_id: Some(FILE), client_id: probe_client(), device_id: DEVICE,
            driver_id: DRIVER, requestor_tid: TID, major: major::IRP_MJ_SET_INFORMATION,
            completion_origin: if state.scenario == Scenario::RefusedCompletion {
                IrpCompletionOrigin::TransportFailure
            } else { IrpCompletionOrigin::Driver },
            status: if state.scenario == Scenario::TerminalError { NtStatus::FAIL } else { NtStatus::SUCCESS },
            information: 0, file_context: None,
        })
    }
    fn acknowledge_completed_irp_strict(&self, irp: IrpId) -> Result<(), NtStatus> {
        assert_eq!(irp, IRP);
        let owner = unsafe { OVERLAY_SET_OWNER.unwrap() };
        assert!(matches!(owner.phase, OverlaySetPhase::Fenced(exact) if exact == IRP));
        let mut state = STATE.lock().unwrap();
        assert!(state.open && state.published && !state.acknowledged);
        state.events.push("ack");
        state.ack_attempts += 1;
        match state.scenario {
            Scenario::RefusedAck => return Err(NtStatus::FAIL),
            Scenario::RetryAck if state.ack_attempts == 1 => return Err(NtStatus::PENDING),
            _ => {}
        }
        state.acknowledged = true;
        Ok(())
    }
}

mod driver_launch {
    use super::*;
    use nt_process::native_handle::NativeHandleCaller;

    pub const IO_MANAGER_COMPONENT_ID: u64 = 22;
    pub fn io_manager_mut() -> Io { Io }
    pub enum RegisteredFileTarget { Kernel }
    pub fn registered_file_target(device: u64, code: u8) -> Result<RegisteredFileTarget, u32> {
        assert_eq!((device, code), (DEVICE.raw(), major::IRP_MJ_SET_INFORMATION));
        Ok(RegisteredFileTarget::Kernel)
    }
    pub fn service_pending_file_backends() {
        assert_eq!(unsafe { redrive_overlay_probe_retirement() }, 0, "inline still owns the File");
        let mut state = STATE.lock().unwrap();
        assert!(state.open);
        state.events.push("service");
        if !matches!(state.scenario, Scenario::Late | Scenario::RefusedRelease) {
            state.prepared = (state.prepared + 1).min(2);
        }
    }
    pub unsafe fn dispatch_hosted_file_set_information_irp_result_exact(
        file: u64, _: NativeHandleCaller, parameters: nt_io_manager::SetInformationParameters,
        payload: &[u8],
    ) -> Result<(i32, u64, Option<IrpId>, Option<u64>), u32> {
        assert_eq!(file, FILE.raw());
        assert!(matches!(OVERLAY_SET_OWNER.unwrap().phase, OverlaySetPhase::Dispatching));
        assert!(parameters.target_file.is_none());
        assert_eq!(parameters.length as usize, payload.len());
        let mut state = STATE.lock().unwrap();
        assert!(state.open);
        match parameters.info_class {
            nt_fs::FILE_POSITION_INFORMATION => assert_eq!(payload, 3u64.to_le_bytes()),
            nt_fs::FILE_DISPOSITION_INFORMATION => {
                state.events.push("set disposition");
                state.delete = payload[0];
            }
            nt_fs::FILE_BASIC_INFORMATION => {
                assert_eq!(payload.len(), 40);
                assert_eq!(&payload[16..24], STAMP.to_le_bytes());
                assert_eq!(&payload[32..36], 0x82u32.to_le_bytes());
                state.events.push("set basic");
                let irp = if state.scenario == Scenario::Stale { STALE_IRP } else { IRP };
                return Ok((NtStatus::PENDING.0, 0, Some(irp), None));
            }
            _ => panic!(),
        }
        Ok((0, 7, None, None))
    }
    pub unsafe fn dispatch_hosted_file_irp_result_exact(
        file: u64, code: u64, class: u64, _: NativeHandleCaller,
        _: &[u8], output: &mut [u8], _: u64,
    ) -> Result<(i32, u64, Option<IrpId>, Option<u64>), u32> {
        assert_eq!((file, code), (FILE.raw(), u64::from(major::IRP_MJ_QUERY_INFORMATION)));
        let mut state = STATE.lock().unwrap();
        assert!(state.open);
        match class as u32 {
            nt_fs::FILE_POSITION_INFORMATION => output.copy_from_slice(&3u64.to_le_bytes()),
            nt_fs::FILE_BASIC_INFORMATION => {
                assert!(state.acknowledged, "readback must follow the exact ACK");
                state.events.push("read basic");
                output[16..24].copy_from_slice(&STAMP.to_le_bytes());
                output[32..36].copy_from_slice(&2u32.to_le_bytes());
            }
            nt_fs::FILE_STANDARD_INFORMATION => {
                state.events.push("read disposition");
                output[20] = state.delete;
            }
            _ => panic!(),
        }
        Ok((0, output.len() as u64, None, None))
    }
    pub fn release_hosted_file(file: u64) -> Result<(), u32> {
        assert_eq!(file, FILE.raw());
        let mut state = STATE.lock().unwrap();
        assert!(state.open && state.acknowledged, "release must follow the exact ACK");
        state.events.push("release");
        if state.scenario == Scenario::RefusedRelease {
            return Err(nt_fs::STATUS_INVALID_HANDLE);
        }
        state.open = false;
        Ok(())
    }
}
unsafe fn retire_probe_file(file: u64, published: bool) -> bool {
    assert!(published);
    assert!(OVERLAY_SET_OWNER.is_none());
    driver_launch::release_hosted_file(file).is_ok()
}
fn print_str(_: &[u8]) {}
fn print_u64(_: u64) {}
"#;

const CASES: &str = r#"
unsafe fn reset(scenario: Scenario) {
    OVERLAY_SET_OWNER = None;
    *STATE.lock().unwrap() = State::new(scenario);
}

fn main() {
    let caller = nt_process::native_handle::NativeHandleCaller;
    unsafe {
        let exercise = || set_and_read_back_file_information(FILE.raw(), caller);
        let finish = || finish_overlay_probe_file(FILE.raw());

        assert_eq!(exercise(), Ok(true));
        assert!(finish());
        assert_eq!(STATE.lock().unwrap().events, [
            "set basic", "service", "publish", "service", "publish", "ack", "read basic",
            "set disposition", "read disposition", "set disposition", "read disposition", "release",
        ]);

        reset(Scenario::RetryAck);
        assert_eq!(exercise(), Ok(true));
        assert!(finish());
        assert_eq!(STATE.lock().unwrap().ack_attempts, 2);

        reset(Scenario::TerminalError);
        assert_eq!(exercise(), Ok(false));
        assert!(finish());
        let terminal = &STATE.lock().unwrap().events.clone();
        assert!(terminal.ends_with(&["ack", "release"]));
        assert!(!terminal.contains(&"read basic"));

        for (scenario, steps, acks) in [
            (Scenario::Stale, 0, 0), (Scenario::Foreign, 0, 0),
            (Scenario::RefusedCompletion, 2, 0), (Scenario::RefusedAck, 2, 1),
        ] {
            reset(scenario);
            assert_eq!(exercise(), Ok(false));
            assert!(!finish());
            assert_eq!(redrive_overlay_probe_retirement(), 0);
            let state = STATE.lock().unwrap();
            assert!(state.open && !state.acknowledged);
            assert_eq!(state.events.iter().filter(|event| **event == "service").count(), steps);
            assert_eq!(state.ack_attempts, acks);
            assert!(!state.events.contains(&"read basic"));
            assert!(!state.events.contains(&"release"));
            assert!(matches!(OVERLAY_SET_OWNER.unwrap().phase, OverlaySetPhase::Fenced(_)));
        }

        for (scenario, retired) in [(Scenario::Late, 1), (Scenario::RefusedRelease, 0)] {
            reset(scenario);
            assert_eq!(exercise(), Ok(false));
            assert_eq!(STATE.lock().unwrap().events.iter().filter(|event| **event == "service").count(), 4);
            // A completion was published before the in-scope caller handed off. The outer
            // pass is still ineligible to ACK or close the File.
            STATE.lock().unwrap().published = true;
            assert_eq!(redrive_overlay_probe_retirement(), 0);
            assert!(!finish());
            assert_eq!(redrive_overlay_probe_retirement(), retired);
            assert_eq!(redrive_overlay_probe_retirement(), 0);
            let state = STATE.lock().unwrap();
            assert!(state.events.ends_with(&["ack", "release"]));
            assert!(!state.events.contains(&"read basic"));
            assert_eq!(state.open, retired == 0);
            if retired == 0 {
                assert!(matches!(OVERLAY_SET_OWNER.unwrap().phase, OverlaySetPhase::ReleaseFenced));
            } else {
                assert!(OVERLAY_SET_OWNER.is_none());
            }
        }
    }
}
"#;
