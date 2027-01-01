use super::*;
use crate::job::IoCounters;

#[test]
fn a_request_is_counted_for_its_process_and_for_the_system() {
    let mut pm = ProcessManager::new();
    let first = pm.create_process("a.exe", None, None);
    let second = pm.create_process("b.exe", None, None);
    pm.count_io(first, IoTransferKind::Read, 0x200);
    pm.count_io(first, IoTransferKind::Read, 0x100);
    pm.count_io(first, IoTransferKind::Write, 7);
    pm.count_io(second, IoTransferKind::Other, 0);

    assert_eq!(pm.process(first).unwrap().io().fields(), [2, 1, 0, 0x300, 7, 0]);
    assert_eq!(pm.process(second).unwrap().io().fields(), [0, 0, 1, 0, 0, 0]);
    assert_eq!(pm.system_io().fields(), [2, 1, 1, 0x300, 7, 0]);
}

#[test]
fn a_job_reports_its_running_and_its_ended_processes_once() {
    let mut pm = ProcessManager::new();
    let job = pm.create_job(0).unwrap();
    let runs = pm.create_process("a.exe", None, None);
    let ends = pm.create_process("b.exe", None, None);
    let outside = pm.create_process("c.exe", None, None);
    for process in [runs, ends] {
        pm.assign_process_to_job(job, process).unwrap();
    }
    pm.count_io(runs, IoTransferKind::Read, 10);
    pm.count_io(ends, IoTransferKind::Write, 20);
    pm.count_io(outside, IoTransferKind::Read, 40);
    let expected = IoCounters {
        read_operation_count: 1,
        write_operation_count: 1,
        read_transfer_count: 10,
        write_transfer_count: 20,
        ..IoCounters::default()
    };
    assert_eq!(pm.job_accounting(job).unwrap().io, expected);
    pm.terminate_process(ends, 0).unwrap();
    assert_eq!(pm.job_accounting(job).unwrap().io, expected);
}
