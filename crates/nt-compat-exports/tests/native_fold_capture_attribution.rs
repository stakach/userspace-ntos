//! Attribute the existing native fold receipts to their owning admission and capture.

const NATIVE: &str = include_str!("../../../components/ntos-executive/src/writable_fs/system_wal_fold/native.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

#[test]
fn exact_fold_capture_carries_the_source_admission_and_dirty_publication() {
    let capture = NATIVE.split("unsafe fn advance_recheck()").nth(1).unwrap()
        .split("fn stall_admission(").next().unwrap();
    assert!(SERVICE.contains("fold_system_wal_if_dirty(b\"cadence\")"));
    assert!(SERVICE.contains("fold_system_wal_if_dirty(b\"required-checkpoint\")"));
    let receipt = capture.find("[writable-fs-fold-capture]").expect("exact capture receipt");
    assert!(capture.find("begin_fold_capture()").unwrap() < receipt);
    assert!(capture.contains("capture_epoch.epoch()") && capture.contains("dirty_at_capture")
        && capture.contains("trigger") && capture.contains("prepared.is_some()"));
}

#[test]
fn exact_fold_capture_is_one_standalone_record_after_owner_publication() {
    let capture = NATIVE.split("unsafe fn advance_recheck()").nth(1).unwrap()
        .split("fn stall_admission(").next().unwrap();
    let owner = capture.find("*slot = Some(Work::Active(Active").unwrap();
    let output = capture[owner..].split("if trace {").nth(1).unwrap();
    let receipt = output.find("[writable-fs-fold-capture]").unwrap();
    let exact = output.find("crate::serial_records::print_exact_line(format_args!(")
        .expect("standalone receipt must not depend on the preceding serial fragment");
    assert!(exact < receipt);
    assert_eq!(output.matches("print_exact_line(").count(), 1);
    assert!(!output.contains("print_str(") && !output.contains("print_u64("));
    assert!(output.contains("cm-prepared=/{}/{}/{}/{}/{}/{} trigger={}"));
}
