//! `MemoryMappedFilenameInformation`, as Wine's ntdll info test records it from Windows.

use nt_io_manager::file_object_name::{answer_mapped_file_name, FileObjectNameAnswer};

const DEVICE: &str = "\\Device\\HarddiskVolume1";
const PATH: &str = "\\Windows\\System32\\ntdll.dll";
const BUFFER: u64 = 0x1000;

fn answer(path: &str, length: usize) -> (FileObjectNameAnswer, Vec<u8>) {
    let units = |text: &str| text.encode_utf16().collect::<Vec<_>>();
    let mut output = vec![0xcc; length];
    let answer =
        answer_mapped_file_name(&units(DEVICE), &units(path), BUFFER, length as u64, &mut output);
    (answer, output)
}

#[test]
fn the_name_follows_its_header_and_is_terminated() {
    let (answer, output) = answer(PATH, 512);
    let name: Vec<u8> = [DEVICE, PATH].concat().encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(answer.status, 0);
    assert_eq!(answer.return_length, Some(16 + name.len() as u32 + 2));
    assert_eq!(answer.copy, 16 + name.len() + 2);
    assert_eq!(output[..2], (name.len() as u16).to_le_bytes());
    assert_eq!(output[2..4], (name.len() as u16 + 2).to_le_bytes());
    assert_eq!(output[8..16], (BUFFER + 16).to_le_bytes());
    assert_eq!(output[16..16 + name.len()], name);
    assert_eq!(output[16 + name.len()..][..2], [0, 0]);
}

#[test]
fn a_short_buffer_reports_the_length_and_writes_no_name() {
    let whole = answer(PATH, 512).0.return_length;
    let (overflow, _) = answer(PATH, 32);
    assert_eq!((overflow.status, overflow.copy), (0x8000_0005, 0));
    assert_eq!(overflow.return_length, whole);
    let (mismatch, _) = answer(PATH, 15);
    assert_eq!((mismatch.status, mismatch.copy), (0xC000_0004, 0));
    assert_eq!(mismatch.return_length, whole);
}

#[test]
fn a_view_without_a_named_file_is_file_invalid() {
    let (refused, _) = answer("", 512);
    assert_eq!((refused.status, refused.copy, refused.return_length), (0xC000_0098, 0, None));
}
