use super::*;
use native_handle::{NativeHandleCaller, KERNEL_HANDLE_TAG};
use nt_security::TokenId;
use nt_types::AccessMode;

const CURRENT_PROCESS: u64 = u64::MAX;
const CURRENT_THREAD: u64 = u64::MAX - 1;

struct Fixture {
    pm: ProcessManager,
    system: ProcessId,
    pid: ProcessId,
    tid: ThreadId,
    user: NativeHandleCaller,
    kernel: NativeHandleCaller,
}

fn fixture() -> Fixture {
    let mut pm = ProcessManager::new();
    let system = pm.create_process("kernel", None, None);
    let system_tid = pm.create_thread(system, 0, 0, true).unwrap();
    pm.designate_initial_system(system, system_tid).unwrap();
    assert!(pm.publish_process_kernel_object(system, 0x1000));
    assert!(pm.publish_thread_kernel_object(system_tid, 0x2000));
    let pid = pm.create_process("client", None, None);
    let tid = pm.create_thread(pid, 0, 0, false).unwrap();
    assert!(pm.publish_process_kernel_object(pid, 0x3000));
    assert!(pm.publish_thread_kernel_object(tid, 0x4000));
    let lifetime = pm.thread_lifetime(tid).unwrap();
    let user = pm.capture_native_handle_caller(lifetime, AccessMode::UserMode).unwrap();
    let kernel = pm.capture_native_handle_caller(lifetime, AccessMode::KernelMode).unwrap();
    Fixture { pm, system, pid, tid, user, kernel }
}

impl Fixture {
    fn insert(&mut self, object: HandleObject, access: u32) -> u64 {
        u64::from(self.pm.insert_handle(self.pid, object, access).unwrap())
    }

    fn compare(&self, first: u64, second: u64) -> u32 {
        self.pm.compare_native_objects(self.user, first, second)
    }
}

#[test]
fn two_handles_to_one_object_compare_equal_whatever_their_access() {
    let mut f = fixture();
    let event = HandleObject::Event(nt_types::ObjectId(0xE1));
    let full = f.insert(event, 0x001F_0003);
    let none = f.insert(event, 0);
    assert_ne!(full, none);
    assert_eq!(f.compare(full, none), STATUS_SUCCESS);
    assert_eq!(f.compare(full, full), STATUS_SUCCESS);
}

#[test]
fn different_objects_and_different_types_are_not_the_same_object() {
    let mut f = fixture();
    let first = f.insert(HandleObject::Event(nt_types::ObjectId(1)), 0);
    let second = f.insert(HandleObject::Event(nt_types::ObjectId(2)), 0);
    let file = f.insert(HandleObject::File(1), 0);
    assert_eq!(f.compare(first, second), STATUS_NOT_SAME_OBJECT);
    assert_eq!(f.compare(first, file), STATUS_NOT_SAME_OBJECT);
}

#[test]
fn pseudo_handles_name_the_calling_process_and_thread() {
    let mut f = fixture();
    let process = f.insert(HandleObject::Process(f.pid), 0);
    let thread = f.insert(HandleObject::Thread(f.tid), 0);
    let other = f.insert(HandleObject::Process(f.system), 0);
    assert_eq!(f.compare(CURRENT_PROCESS, process), STATUS_SUCCESS);
    assert_eq!(f.compare(thread, CURRENT_THREAD), STATUS_SUCCESS);
    assert_eq!(f.compare(CURRENT_PROCESS, other), STATUS_NOT_SAME_OBJECT);
    assert_eq!(f.compare(CURRENT_PROCESS, CURRENT_THREAD), STATUS_NOT_SAME_OBJECT);
}

#[test]
fn a_process_token_handle_names_the_token_the_process_holds() {
    let mut f = fixture();
    let token = TokenId::from_raw(7).unwrap();
    f.pm.replace_process_primary_token(f.pid, Some(token)).unwrap();
    let through_process = f.insert(HandleObject::Token(f.pid), 0);
    let direct = f.insert(HandleObject::TokenObject(token), 0);
    let other = f.insert(HandleObject::TokenObject(TokenId::from_raw(8).unwrap()), 0);
    assert_eq!(f.compare(through_process, direct), STATUS_SUCCESS);
    assert_eq!(f.compare(through_process, other), STATUS_NOT_SAME_OBJECT);
}

#[test]
fn either_handle_must_resolve_in_the_callers_table() {
    let mut f = fixture();
    let valid = f.insert(HandleObject::Event(nt_types::ObjectId(1)), 0);
    let absent = valid + 0x400;
    for (first, second) in [(absent, valid), (valid, absent), (0, valid), (valid, 0),
        (absent, absent), (valid | 1 << 40, valid)]
    {
        assert_eq!(f.compare(first, second), STATUS_INVALID_HANDLE);
    }
}

#[test]
fn kernel_table_handles_resolve_only_for_kernel_callers() {
    let mut f = fixture();
    let event = HandleObject::Event(nt_types::ObjectId(0xE2));
    let local = f.insert(event, 0);
    let system = KERNEL_HANDLE_TAG | u64::from(f.pm.insert_handle(f.system, event, 0).unwrap());
    assert_eq!(f.pm.compare_native_objects(f.kernel, system, local), STATUS_SUCCESS);
    assert_eq!(f.compare(system, local), STATUS_INVALID_HANDLE);
}
