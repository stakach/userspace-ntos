use super::*;
use crate::{MemFs, FILE_CREATE, FILE_NON_DIRECTORY_FILE, FILE_NOTIFY_CHANGE_FILE_NAME,
    STATUS_INVALID_PARAMETER, STATUS_SUCCESS};

fn volume() -> FileSystem {
    let mut fs = FileSystem::new(MemFs::new());
    assert!(fs.provision_directory_relative(b"users\\desktop"));
    fs
}

fn desktop() -> WatchRequest {
    WatchRequest {
        directory: r"\Users\Desktop".into(),
        completion_filter: FILE_NOTIFY_CHANGE_FILE_NAME,
        watch_tree: false,
        buffer_length: 256,
    }
}

fn create(fs: &mut FileSystem, path: &str) {
    let result = fs.zw_create_file(path, 0x0012_019f, 0x80, 7, FILE_CREATE, FILE_NON_DIRECTORY_FILE);
    assert_eq!(result.status, STATUS_SUCCESS);
}

#[test]
fn a_created_file_is_reported_once_with_its_name() {
    let (mut fs, mut watches) = (volume(), LayeredWatches::new());
    watches.begin(70, 7, desktop()).unwrap();
    assert_eq!(watches.advance(&mut fs), 1);
    assert_eq!(watches.advance(&mut fs), 0, "nothing changed yet");
    assert_eq!(watches.next_completion(), None);

    create(&mut fs, r"\??\C:\users\desktop\a.txt");
    assert_eq!(watches.advance(&mut fs), 1);
    assert!(watches.copy(70, 0, &mut [0; 4]).is_none(), "not reported yet");
    assert_eq!(watches.next_completion(), Some((70, STATUS_SUCCESS, 22)));
    assert_eq!(watches.next_completion(), None);
    let mut record = [0u8; 256];
    assert_eq!(watches.copy(70, 0, &mut record), Some(22));
    assert_eq!(&record[..12], &[0, 0, 0, 0, 1, 0, 0, 0, 10, 0, 0, 0]);
    assert_eq!(&record[12..22], b"a\0.\0t\0x\0t\0");
    assert_eq!(watches.copy(70, 20, &mut record), Some(2));
    assert!(watches.acknowledge(70));
    assert!(!watches.acknowledge(70));
}

#[test]
fn a_watch_can_end_before_the_volume_is_back() {
    let (mut fs, mut watches) = (volume(), LayeredWatches::new());
    watches.begin(70, 7, desktop()).unwrap();
    assert!(watches.cancel(70));
    assert!(!watches.needs_volume());
    assert_eq!(watches.next_completion(), Some((70, STATUS_CANCELLED, 0)));

    watches.begin(71, 7, desktop()).unwrap();
    watches.begin(72, 8, desktop()).unwrap();
    watches.advance(&mut fs);
    watches.cleanup_file(7);
    assert!(!watches.cancel(71), "cleanup already ends it");
    assert_eq!(watches.next_completion(), None, "the volume still holds it");
    assert_eq!(watches.advance(&mut fs), 1);
    assert_eq!(watches.next_completion(), Some((71, STATUS_NOTIFY_CLEANUP, 0)));
    assert!(watches.needs_volume(), "the other File still waits");
}

#[test]
fn a_change_reported_before_the_cancel_keeps_its_result() {
    let (mut fs, mut watches) = (volume(), LayeredWatches::new());
    watches.begin(70, 7, desktop()).unwrap();
    watches.advance(&mut fs);
    create(&mut fs, r"\??\C:\users\desktop\a.txt");
    assert!(watches.cancel(70));
    watches.advance(&mut fs);
    assert_eq!(watches.next_completion(), Some((70, STATUS_SUCCESS, 22)));
}

#[test]
fn a_request_the_table_refuses_reports_that_status() {
    let (mut fs, mut watches) = (volume(), LayeredWatches::new());
    let request = WatchRequest { completion_filter: 0, ..desktop() };
    watches.begin(70, 7, request).unwrap();
    watches.advance(&mut fs);
    assert_eq!(watches.next_completion(), Some((70, STATUS_INVALID_PARAMETER, 0)));
}

#[test]
fn a_change_between_two_requests_answers_the_second_until_the_file_closes() {
    let (mut fs, mut watches) = (volume(), LayeredWatches::new());
    watches.begin(70, 7, desktop()).unwrap();
    watches.advance(&mut fs);
    create(&mut fs, r"\??\C:\users\desktop\a.txt");
    watches.advance(&mut fs);
    assert_eq!(watches.next_completion(), Some((70, STATUS_SUCCESS, 22)));
    assert!(watches.acknowledge(70));

    create(&mut fs, r"\??\C:\users\desktop\b.txt");
    watches.begin(71, 7, desktop()).unwrap();
    watches.advance(&mut fs);
    watches.advance(&mut fs);
    assert_eq!(watches.next_completion(), Some((71, STATUS_SUCCESS, 22)));
    assert!(watches.acknowledge(71));

    create(&mut fs, r"\??\C:\users\desktop\c.txt");
    watches.cleanup_file(7);
    assert!(watches.needs_volume(), "the volume keeps a change for it");
    assert_eq!(watches.advance(&mut fs), 0);
    assert!(!watches.needs_volume());
    watches.begin(72, 7, desktop()).unwrap();
    watches.advance(&mut fs);
    watches.advance(&mut fs);
    assert_eq!(watches.next_completion(), None, "a new open starts with nothing");
}
