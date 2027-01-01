use super::*;

fn threads(pm: &ProcessManager, pid: ProcessId) -> Vec<ListedThread> {
    pm.listed_threads(pm.process(pid).unwrap()).collect()
}

#[test]
fn a_process_is_listed_with_its_started_threads_and_their_time() {
    let mut pm = ProcessManager::new();
    let parent = pm.create_process("smss.exe", None, None);
    let child = pm.create_process("csrss.exe", Some(parent), None);
    let first = pm.create_thread(child, 0x1000, 0, false).unwrap();
    let second = pm.create_thread(child, 0x2000, 0, true).unwrap();
    pm.create_dormant_thread(child).unwrap();
    assert!(pm.set_thread_times(first, 50, 0, 7, 11));
    assert!(pm.set_thread_times(second, 60, 0, 1, 2));

    let listed: Vec<_> = pm.listed_processes().collect();
    let ids: Vec<_> = listed.iter().map(|entry| entry.process.process_id).collect();
    assert_eq!(ids, [parent, child]);
    let times = listed[1].times;
    assert_eq!((times.create_time, times.kernel_time, times.user_time), (50, 8, 13));
    assert_eq!(listed[1].handle_count, 0);

    let listed = threads(&pm, child);
    let ids: Vec<_> = listed.iter().map(|thread| thread.thread_id).collect();
    assert_eq!(ids, [first, second]);
    assert_eq!(listed[0].start_address, 0x1000);
    assert_eq!((listed[0].kernel_time_100ns, listed[0].user_time_100ns), (7, 11));
    assert_eq!(listed[0].process_id, child);
}

#[test]
fn thread_states_are_those_of_the_kernel() {
    let mut pm = ProcessManager::new();
    let pid = pm.create_process("a.exe", None, None);
    let user = pm.create_thread(pid, 0, 0, false).unwrap();
    let system = pm.create_thread(pid, 0, 0, true).unwrap();
    let mut state = |tid, state| {
        pm.set_thread_state(tid, state).unwrap();
        let listed = threads(&pm, pid);
        let thread = listed.iter().find(|thread| thread.thread_id == tid).unwrap();
        (thread.state, thread.wait_reason)
    };
    assert_eq!(state(user, ThreadState::Ready), (1, 0));
    assert_eq!(state(user, ThreadState::Running), (2, 0));
    assert_eq!(state(user, ThreadState::Waiting), (5, 6));
    assert_eq!(state(system, ThreadState::Waiting), (5, 0));
}

#[test]
fn an_ended_process_leaves_the_list_with_its_last_thread() {
    let mut pm = ProcessManager::new();
    let stays = pm.create_process("a.exe", None, None);
    let ends = pm.create_process("b.exe", None, None);
    let first = pm.create_thread(ends, 0, 0, false).unwrap();
    let last = pm.create_thread(ends, 0, 0, false).unwrap();
    pm.terminate_thread(first, 0).unwrap();
    assert_eq!(threads(&pm, ends).len(), 1);
    assert_eq!(pm.listed_processes().count(), 2);
    pm.terminate_thread(last, 0).unwrap();
    let ids: Vec<_> = pm.listed_processes().map(|entry| entry.process.process_id).collect();
    assert_eq!(ids, [stays]);
    assert!(pm.process(ends).is_some());
}

#[test]
fn the_idle_process_runs_one_thread_on_each_processor() {
    let mut pm = ProcessManager::new();
    let idle = pm.create_idle_process().unwrap();
    let listed: Vec<_> = idle.listed_threads(|processor| 5 + processor as i64).collect();
    assert_eq!(listed.len() as u32, pm.active_processor_count());
    assert!(listed.iter().all(|thread| thread.thread_id == 0 && thread.state == 2));
    assert_eq!(listed[0].kernel_time_100ns, 5);
    assert_eq!(pm.listed_processes().count(), 0);
}

#[test]
fn every_open_handle_is_listed_with_its_owner_and_access() {
    let mut pm = ProcessManager::new();
    let one = pm.create_process("a.exe", None, None);
    let two = pm.create_process("b.exe", None, None);
    let closed = pm.insert_handle(one, HandleObject::Section(7), 0x4).unwrap();
    let section = pm.insert_handle(one, HandleObject::Section(7), 0x6).unwrap();
    let process = pm.insert_handle(two, HandleObject::Process(one), 0x1f_ffff).unwrap();
    pm.set_handle_flags(two, process, HandleFlags { inherit: true, protect_from_close: false })
        .unwrap();
    pm.close_handle(one, closed).unwrap();
    pm.try_reserve_handle_slot(two).unwrap();

    let listed: Vec<_> = pm.listed_handles().collect();
    assert_eq!(listed, [
        ListedHandle {
            process_id: one,
            handle: section,
            object: HandleObject::Section(7),
            granted_access: 0x6,
            attributes: 0,
        },
        ListedHandle {
            process_id: two,
            handle: process,
            object: HandleObject::Process(one),
            granted_access: 0x1f_ffff,
            attributes: 2,
        },
    ]);
}

#[test]
fn an_object_has_the_handles_of_every_process() {
    let mut pm = ProcessManager::new();
    let one = pm.create_process("a.exe", None, None);
    let two = pm.create_process("b.exe", None, None);
    let first = pm.insert_handle(one, HandleObject::Section(7), 0x4).unwrap();
    pm.insert_handle(one, HandleObject::Section(8), 0x4).unwrap();
    pm.insert_handle(two, HandleObject::Section(7), 0x6).unwrap();
    assert_eq!(pm.reported_handle_count(HandleObject::Section(7)), 2);
    pm.close_handle(one, first).unwrap();
    assert_eq!(pm.reported_handle_count(HandleObject::Section(7)), 1);
    assert_eq!(pm.reported_handle_count(HandleObject::Process(one)), 0);
}

#[test]
fn every_open_of_a_key_is_an_object_of_its_own() {
    let mut pm = ProcessManager::new();
    let one = pm.create_process("a.exe", None, None);
    for _ in 0..3 {
        pm.insert_handle(one, HandleObject::RegistryKey(5), 0x1).unwrap();
    }
    assert_eq!(pm.reported_handle_count(HandleObject::RegistryKey(5)), 1);
    assert_eq!(pm.handle_totals(|object| matches!(object, HandleObject::RegistryKey(_))), (3, 3));
}

#[test]
fn totals_count_each_open_object_once() {
    let mut pm = ProcessManager::new();
    let one = pm.create_process("a.exe", None, None);
    let two = pm.create_process("b.exe", None, None);
    for (process, object) in [
        (one, HandleObject::Section(7)),
        (one, HandleObject::Section(9)),
        (two, HandleObject::Section(7)),
        (two, HandleObject::Process(one)),
    ] {
        pm.insert_handle(process, object, 0x4).unwrap();
    }
    assert_eq!(pm.handle_totals(|object| matches!(object, HandleObject::Section(_))), (2, 3));
    assert_eq!(pm.handle_totals(|object| matches!(object, HandleObject::Job(_))), (0, 0));
}
