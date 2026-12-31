//! #1480: which I/O status block a request of a WOW64 process uses. Runs the production module.

use std::collections::BTreeMap;

#[path = "../../../components/ntos-executive/src/wow64_status_block.rs"]
mod wow64_status_block;
use nt_syscall::NativeService;
use nt_io_completion::FileIoMode;

const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
const NATIVE: usize = 4;
const WOW64: usize = 5;
const ASYNCHRONOUS: u64 = 0x10;
const SYNCHRONOUS: u64 = 0x14;
const OVERLAY: u64 = 0x18;
const DISK: u64 = 0x1c;
const DISK_SYNCHRONOUS: u64 = 0x20;
const KEY: u64 = 0x24;
/// `wow64.dll`'s block, and the program's.
const BLOCK64: u64 = 0x17_f000;
const BLOCK32: u32 = 0x13_f1e0;
const COMPAT: u64 = 1 << 63;

struct ClientEnvironment {
    peb32: Option<u32>,
}
impl ClientEnvironment {
    unsafe fn of_process(pi: usize) -> Self {
        Self { peb32: (pi == WOW64).then_some(0x7ffd_f000) }
    }
}

fn nt_boolean_arg(raw: u64) -> bool {
    raw as u8 != 0
}

mod writable_fs {
    pub unsafe fn file_io_mode(file: u64) -> Result<super::FileIoMode, u32> {
        assert_eq!(file, 3);
        Ok(super::FileIoMode::Asynchronous)
    }
}

struct Handles;
impl Handles {
    fn lookup_handle(&self, _: u32, handle: u32) -> Option<nt_process::HandleObject> {
        use nt_process::HandleObject::{DiskFile, File, OverlayFile};
        let disk = |object_id| DiskFile { first_cluster: 1, size: 1, object_id };
        Some(match u64::from(handle) {
            ASYNCHRONOUS => File(1),
            SYNCHRONOUS => File(2),
            OVERLAY => OverlayFile(3),
            DISK => disk(4),
            DISK_SYNCHRONOUS => disk(5),
            _ => return None,
        })
    }
}
struct Completion;
impl Completion {
    fn io_mode(&self, file: u64) -> Result<FileIoMode, u32> {
        Ok(match file {
            1 => FileIoMode::Asynchronous,
            2 => FileIoMode::SynchronousNonAlertable,
            _ => return Err(0xC000_0008),
        })
    }
}
struct Open {
    create_options: u32,
}
struct Opens;
impl Opens {
    fn get(&self, object: u32) -> Result<Open, u32> {
        Ok(Open { create_options: if object == 5 { nt_fs::FILE_SYNCHRONOUS_IO_NONALERT } else { 0 } })
    }
}

struct ExecNtHandler {
    pi: usize,
    pm: Handles,
    file_completion: Completion,
    readonly_file_opens: Opens,
    memory: BTreeMap<u64, u64>,
}
impl ExecNtHandler {
    fn new(pi: usize) -> Self {
        Self {
            pi,
            pm: Handles,
            file_completion: Completion,
            readonly_file_opens: Opens,
            memory: BTreeMap::from([(BLOCK64, u64::from(BLOCK32))]),
        }
    }
    fn pm_pid_for_pi(&self, _: usize) -> Option<u32> {
        Some(200)
    }
    unsafe fn capture_user_u64(&mut self, address: u64) -> Result<u64, u32> {
        self.memory.get(&address).copied().ok_or(STATUS_ACCESS_VIOLATION)
    }
    fn read(&mut self, file: u64) -> Option<u64> {
        let args = [file, 0, 0, 0, BLOCK64, 0x1000, 16, 0, 0];
        let changed =
            unsafe { self.with_32_bit_status_block(NativeService::NtReadFile, &args) }.unwrap()?;
        let mut expected = args;
        expected[4] = changed[4];
        assert_eq!(changed[..9], expected, "another argument changed");
        Some(changed[4])
    }
}

#[test]
fn only_an_asynchronous_file_of_a_wow64_process_uses_the_programs_block() {
    let programs = Some(COMPAT | u64::from(BLOCK32));
    let mut handler = ExecNtHandler::new(WOW64);
    for file in [ASYNCHRONOUS, OVERLAY, DISK] {
        assert_eq!(handler.read(file), programs, "handle {file:#x}");
    }
    for file in [SYNCHRONOUS, DISK_SYNCHRONOUS, 0x28] {
        assert_eq!(handler.read(file), None, "handle {file:#x}");
    }
    assert_eq!(ExecNtHandler::new(NATIVE).read(ASYNCHRONOUS), None);
}

#[test]
fn a_registry_watch_uses_it_when_it_does_not_wait() {
    let mut handler = ExecNtHandler::new(WOW64);
    let mut args = [KEY, 0, 0, 0, BLOCK64, 4, 0, 0, 0, 1];
    let service = NativeService::NtNotifyChangeKey;
    let changed = unsafe { handler.with_32_bit_status_block(service, &args) };
    assert_eq!(changed.unwrap().unwrap()[4], COMPAT | u64::from(BLOCK32));
    args[9] = 0;
    assert!(unsafe { handler.with_32_bit_status_block(service, &args) }.unwrap().is_none());
}

#[test]
fn a_block_address_beyond_the_program_is_refused() {
    let mut handler = ExecNtHandler::new(WOW64);
    let args = [ASYNCHRONOUS, 0, 0, 0, BLOCK64, 0x1000, 16, 0, 0];
    for memory in [BTreeMap::from([(BLOCK64, 1 << 32)]), BTreeMap::new()] {
        handler.memory = memory;
        let changed = unsafe { handler.with_32_bit_status_block(NativeService::NtReadFile, &args) };
        assert_eq!(changed, Err(STATUS_ACCESS_VIOLATION));
    }
}

#[test]
fn a_request_to_cancel_is_named_as_it_is_kept() {
    let block = u64::from(BLOCK32);
    unsafe {
        assert_eq!(
            ExecNtHandler::new(WOW64).asynchronous_status_block_word(block),
            COMPAT | block
        );
        assert_eq!(ExecNtHandler::new(NATIVE).asynchronous_status_block_word(block), block);
    }
}
