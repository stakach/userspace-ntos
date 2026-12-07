use super::*;

const PORT: u32 = 7;
const BINDING: FileCompletionBinding = FileCompletionBinding {
    port_id: PORT,
    key_context: 0x1234,
};
const OVERLAY: FileCompletionId = FileCompletionId::local_overlay(0);
const FAT: FileCompletionId = FileCompletionId::local_readonly(3);

#[test]
fn local_files_bind_once_and_honour_skip_on_success() {
    let mut table = FileCompletionTable::<4>::new();
    assert_eq!(
        table.insert_local_file(OVERLAY, FileIoMode::Asynchronous),
        Ok(())
    );
    assert_eq!(table.associate(OVERLAY, BINDING), Ok(()));
    assert_eq!(table.binding(OVERLAY), Some(BINDING));
    // The same object number in another namespace is another File.
    assert_eq!(table.binding(FileCompletionId::hosted(0)), None);
    assert_eq!(table.binding(FileCompletionId::local_readonly(0)), None);
    assert_eq!(
        table.associate(OVERLAY, BINDING),
        Err(STATUS_INVALID_PARAMETER)
    );

    let queue = |table: &FileCompletionTable<4>, status, inline| {
        table.should_queue_completion_packet(OVERLAY, 0xabc, status, inline, false)
    };
    assert_eq!(queue(&table, STATUS_SUCCESS, true), Ok(true));
    assert_eq!(
        table.set_notification_modes(OVERLAY, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS),
        Ok(FILE_SKIP_COMPLETION_PORT_ON_SUCCESS)
    );
    assert_eq!(queue(&table, STATUS_SUCCESS, true), Ok(false));
    assert_eq!(queue(&table, STATUS_SUCCESS, false), Ok(true));
    assert_eq!(queue(&table, 0x8000_0005, true), Ok(true));
    assert_eq!(
        table.should_queue_completion_packet(OVERLAY, 0, STATUS_SUCCESS, false, false),
        Ok(false)
    );
}

#[test]
fn synchronous_local_files_cannot_bind() {
    let mut table = FileCompletionTable::<4>::new();
    assert_eq!(
        table.insert_local_file(FAT, FileIoMode::SynchronousNonAlertable),
        Ok(())
    );
    assert_eq!(table.associate(FAT, BINDING), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(
        table.insert_local_file(FAT, FileIoMode::Asynchronous),
        Err(STATUS_INVALID_PARAMETER)
    );
    assert_eq!(
        table.insert_local_file(FileCompletionId::hosted(9), FileIoMode::Asynchronous),
        Err(STATUS_INVALID_PARAMETER)
    );
}

#[test]
fn destroying_a_local_file_returns_its_port_without_a_packet() {
    let mut table = FileCompletionTable::<1>::new();
    assert_eq!(
        table.insert_local_file(FAT, FileIoMode::Asynchronous),
        Ok(())
    );
    assert_eq!(table.associate(FAT, BINDING), Ok(()));
    let release = table.release_file(FAT).unwrap();
    assert_eq!(
        release,
        FileReferenceRelease {
            cleanup_required: false,
            close_required: true,
            device_id: LOCAL_FILE_DEVICE,
            port_id: Some(PORT),
        }
    );
    // Nothing remains to post through, and the slot is free for the next File.
    assert_eq!(table.binding(FAT), None);
    assert_eq!(
        table.should_queue_completion_packet(FAT, 0xabc, STATUS_SUCCESS, false, false),
        Err(STATUS_INVALID_HANDLE)
    );
    assert_eq!(
        table.insert_local_file(OVERLAY, FileIoMode::Asynchronous),
        Ok(())
    );
}

#[test]
fn hosted_files_keep_their_numeric_identity() {
    let mut table = FileCompletionTable::<2>::new();
    table.insert_file(5, 1, false).unwrap();
    table.associate(5, BINDING).unwrap();
    assert_eq!(table.binding(5u64), Some(BINDING));
    assert_eq!(table.binding(FileCompletionId::hosted(5)), Some(BINDING));
    assert_eq!(table.binding(FileCompletionId::local_overlay(5)), None);
}

#[test]
fn a_refused_local_binding_has_no_effect() {
    let mut table = FileCompletionTable::<1>::new();
    assert_eq!(
        table.associate_local_file(FAT, FileIoMode::SynchronousNonAlertable, BINDING),
        Err(STATUS_INVALID_PARAMETER)
    );
    assert_eq!(table.notification_modes(FAT), Err(STATUS_INVALID_HANDLE));
    assert_eq!(
        table.associate_local_file(OVERLAY, FileIoMode::Asynchronous, BINDING),
        Ok(true)
    );
    // A second binding is refused and the first one stays.
    assert_eq!(
        table.associate_local_file(OVERLAY, FileIoMode::Asynchronous, BINDING),
        Err(STATUS_INVALID_PARAMETER)
    );
    assert_eq!(table.binding(OVERLAY), Some(BINDING));
    assert_eq!(
        table.associate_local_file(FAT, FileIoMode::Asynchronous, BINDING),
        Err(STATUS_INSUFFICIENT_RESOURCES)
    );
    assert_eq!(table.notification_modes(FAT), Err(STATUS_INVALID_HANDLE));
}

#[test]
fn a_file_with_modes_binds_without_readmission() {
    let mut table = FileCompletionTable::<1>::new();
    table
        .insert_local_file(FAT, FileIoMode::Asynchronous)
        .unwrap();
    table
        .set_notification_modes(FAT, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS)
        .unwrap();
    assert_eq!(
        table.associate_local_file(FAT, FileIoMode::Asynchronous, BINDING),
        Ok(false)
    );
    assert_eq!(
        table.notification_modes(FAT),
        Ok(FILE_SKIP_COMPLETION_PORT_ON_SUCCESS)
    );
}
