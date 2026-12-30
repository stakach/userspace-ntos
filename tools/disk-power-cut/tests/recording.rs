//! The bytes that QEMU's `blklogwrites` writes for three small requests.

use std::io::Cursor;

use disk_power_cut::{Recording, RecordingError, SECTOR};

fn log(entries: &[(u64, u64, u64, u8)]) -> Vec<u8> {
    let mut log = vec![0; SECTOR];
    log[..8].copy_from_slice(b"rhswfsj\0");
    log[8] = 1;
    log[16] = entries.len() as u8;
    log[24..28].copy_from_slice(&(SECTOR as u32).to_le_bytes());
    for (sector, sectors, flags, fill) in entries {
        let mut entry = vec![0; SECTOR];
        for (at, word) in [*sector, *sectors, *flags].into_iter().enumerate() {
            entry[at * 8..at * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        log.extend(entry);
        log.extend(vec![*fill; *sectors as usize * SECTOR]);
    }
    log
}

#[test]
fn writes_are_grouped_by_the_flushes_between_them() {
    let log = log(&[(8, 2, 0, 0x41), (0, 0, 1, 0), (16, 1, 0, 0x42), (3, 1, 2, 0x43)]);
    let recording = Recording::read(Cursor::new(log)).unwrap();
    let writes = |epoch: usize| {
        recording.epochs[epoch].writes.iter()
            .map(|write| (write.lba, write.data.len(), write.data[0], write.permanent))
            .collect::<Vec<_>>()
    };
    assert_eq!(recording.epochs.len(), 2);
    assert_eq!(writes(0), [(8, 1024, 0x41, false)]);
    assert_eq!(writes(1), [(16, 512, 0x42, false), (3, 512, 0x43, true)]);
    assert_eq!(recording.epochs[1].sectors().map(|(lba, _)| lba).collect::<Vec<_>>(), [16]);
}

#[test]
fn a_log_that_cannot_be_trusted_is_refused() {
    let mut short = log(&[(8, 2, 0, 0x41)]);
    short.pop();
    let mut other = log(&[]);
    other[0] ^= 1;
    for bytes in [short, other, log(&[(8, 1, 4, 0)])] {
        assert!(matches!(Recording::read(Cursor::new(bytes)), Err(RecordingError::Format(_))));
    }
}
