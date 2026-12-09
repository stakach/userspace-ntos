use super::*;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_EXECUTE: u32 = 0x2000_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

#[test]
fn thread_handle_access_maps_through_psp_thread_mapping() {
    // PspThreadMapping: write includes THREAD_SET_LIMITED_INFORMATION and execute includes
    // THREAD_QUERY_LIMITED_INFORMATION.
    assert_eq!(map_thread_access(GENERIC_READ), 0x0002_0048);
    assert_eq!(map_thread_access(GENERIC_WRITE), 0x0002_0437);
    assert_eq!(map_thread_access(GENERIC_EXECUTE), 0x0012_0800);
    assert_eq!(map_thread_access(GENERIC_ALL), 0x001f_ffff);
    assert_eq!(map_thread_access(MAXIMUM_ALLOWED), 0x001f_ffff);
    assert_eq!(map_thread_access(GENERIC_READ | 0x0001), 0x0002_0049);
}

#[test]
fn process_handle_access_maps_through_psp_process_mapping() {
    assert_eq!(map_process_access(GENERIC_READ), 0x0002_0410);
    assert_eq!(map_process_access(GENERIC_WRITE), 0x0002_0beb);
    assert_eq!(map_process_access(GENERIC_EXECUTE), 0x0012_0000);
    assert_eq!(map_process_access(GENERIC_ALL), 0x001f_ffff);
    assert_eq!(map_process_access(MAXIMUM_ALLOWED), 0x001f_ffff);
}

const ASSIGNED: [u8; 20] = [
    1, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

#[test]
fn objects_carry_no_assigned_descriptor_until_inserted() {
    let mut pm = ProcessManager::new();
    let pid = pm.create_process("host.exe", None, None);
    let tid = pm.create_thread(pid, 0x1000, 0, false).unwrap();
    assert_eq!(
        pm.process(pid).unwrap().security_descriptor,
        nt_security::DEFAULT_KEY_SECURITY_DESCRIPTOR
    );
    assert_eq!(
        pm.thread(tid).unwrap().security_descriptor,
        nt_security::DEFAULT_KEY_SECURITY_DESCRIPTOR
    );

    pm.insert_process_security(pid, ASSIGNED.to_vec()).unwrap();
    pm.insert_thread_security(tid, ASSIGNED.to_vec()).unwrap();
    assert_eq!(pm.process(pid).unwrap().security_descriptor, ASSIGNED);
    assert_eq!(pm.thread(tid).unwrap().security_descriptor, ASSIGNED);
}

#[test]
fn inserting_security_requires_an_existing_object() {
    let mut pm = ProcessManager::new();
    assert_eq!(
        pm.insert_process_security(0x1234, ASSIGNED.to_vec()),
        Err(STATUS_INVALID_HANDLE)
    );
    assert_eq!(
        pm.insert_thread_security(0x1234, ASSIGNED.to_vec()),
        Err(STATUS_INVALID_HANDLE)
    );
}

#[test]
fn activation_commit_preserves_descriptor_inserted_after_prepare() {
    let mut pm = ProcessManager::new();
    let pid = pm.create_process("host.exe", None, None);
    pm.create_thread(pid, 0x1000, 0, false).unwrap();
    let fresh = pm.create_dormant_thread(pid).unwrap();
    let plan = pm
        .prepare_thread_activation(fresh, 0x4000, 0, false, 0x7000, 0, false)
        .unwrap();
    pm.insert_thread_security(fresh, ASSIGNED.to_vec()).unwrap();
    pm.commit_thread_activation(plan).unwrap();
    assert_eq!(pm.thread(fresh).unwrap().security_descriptor, ASSIGNED);
}

#[test]
fn reused_thread_activation_installs_the_new_objects_descriptor() {
    let mut pm = ProcessManager::new();
    let pid = pm.create_process("host.exe", None, None);
    pm.create_thread(pid, 0x1000, 0, false).unwrap();
    let worker = pm.create_thread(pid, 0x2000, 0, false).unwrap();
    pm.terminate_thread(worker, 0).unwrap();
    let plan = pm
        .prepare_thread_activation(worker, 0x3000, 0, false, 0x7000, 0, false)
        .unwrap();
    pm.insert_thread_security(worker, ASSIGNED.to_vec())
        .unwrap();
    pm.commit_thread_activation(plan).unwrap();
    assert_eq!(pm.thread(worker).unwrap().security_descriptor, ASSIGNED);
}

#[test]
fn stored_descriptors_are_readable_by_object_id() {
    let mut pm = ProcessManager::new();
    let pid = pm.create_process("host.exe", None, None);
    let tid = pm.create_thread(pid, 0x1000, 0, false).unwrap();
    let default = &nt_security::DEFAULT_KEY_SECURITY_DESCRIPTOR[..];
    assert_eq!(pm.process_security(pid), Some(default));
    assert_eq!(pm.thread_security(tid), Some(default));

    pm.insert_process_security(pid, ASSIGNED.to_vec()).unwrap();
    pm.insert_thread_security(tid, ASSIGNED.to_vec()).unwrap();
    assert_eq!(pm.process_security(pid), Some(&ASSIGNED[..]));
    assert_eq!(pm.thread_security(tid), Some(&ASSIGNED[..]));
    assert_eq!(pm.process_security(0x1234), None);
    assert_eq!(pm.thread_security(0x1234), None);
}

#[test]
fn a_job_carries_its_inserted_descriptor() {
    let mut pm = ProcessManager::new();
    let job = pm.create_job(0).unwrap();
    assert_eq!(pm.job_security(job), None);
    pm.insert_job_security(job, ASSIGNED.to_vec()).unwrap();
    assert_eq!(pm.job_security(job), Some(&ASSIGNED[..]));
    assert_eq!(
        pm.insert_job_security(job + 1, ASSIGNED.to_vec()),
        Err(STATUS_INVALID_HANDLE)
    );
    assert_eq!(pm.job_security(job + 1), None);
}
