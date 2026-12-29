use nt_io_manager::user_transfer_buffer::{
    TransferPiece, UserSegments, UserSegmentsTable, UserTransferBuffer,
};
use nt_status::NtStatus;

fn pieces(buffer: &UserTransferBuffer, length: u64) -> Vec<(u64, u64, u64)> {
    let mut found = Vec::new();
    buffer
        .each_piece(length, |offset, piece| {
            found.push((offset, piece.address, piece.length));
            Ok(())
        })
        .unwrap();
    found
}

fn segments(pages: &[u64]) -> UserSegments {
    UserSegments::new(pages.to_vec()).unwrap()
}

#[test]
fn a_range_is_one_piece() {
    let buffer = UserTransferBuffer::Range(0x1_0234);
    assert_eq!(pieces(&buffer, 0x3000), [(0, 0x1_0234, 0x3000)]);
    assert_eq!(pieces(&buffer, 0), [(0, 0x1_0234, 0)]);
    assert_eq!(buffer.piece(0x1005, 7), Some(TransferPiece { address: 0x1_1239, length: 7 }));
    assert_eq!(UserTransferBuffer::Range(u64::MAX).piece(1, 1), None);
}

#[test]
fn segments_are_used_in_the_callers_order_and_the_last_in_part() {
    let buffer = UserTransferBuffer::Segments(segments(&[0x9000, 0x4000, 0x7000]));
    assert_eq!(
        pieces(&buffer, 0x2200),
        [(0, 0x9000, 0x1000), (0x1000, 0x4000, 0x1000), (0x2000, 0x7000, 0x200)]
    );
    assert_eq!(buffer.piece(0x1ff0, 0x100), Some(TransferPiece { address: 0x4ff0, length: 0x10 }));
}

#[test]
fn a_transfer_never_reaches_past_the_list() {
    let buffer = UserTransferBuffer::Segments(segments(&[0x9000]));
    let mut seen = 0;
    let result = buffer.each_piece(0x1001, |_, _| {
        seen += 1;
        Ok(())
    });
    assert_eq!((result, seen), (Err(NtStatus::ACCESS_VIOLATION.raw() as u32), 1));
    assert_eq!(buffer.each_piece(0x1000, |_, _| Err(7)), Err(7));
}

#[test]
fn each_segment_is_a_whole_page() {
    assert_eq!(UserSegments::new(vec![0x9000, 0x4008]), Err(NtStatus::INVALID_PARAMETER));
    assert_eq!([0, 1, 0x1000, 0x1001, u32::MAX].map(UserSegments::count), [0, 1, 1, 2, 0x10_0000]);
}

#[test]
fn a_list_lives_while_its_call_or_a_request_uses_it() {
    let mut table = UserSegmentsTable::new();
    let first = segments(&[0x1000]);
    let first_id = table.retain(&first, |_| false).unwrap();
    // Still inside its call: nobody names it yet.
    let second = segments(&[0x2000]);
    let second_id = table.retain(&second, |_| false).unwrap();
    assert_ne!(first_id, second_id);
    assert_eq!(table.piece(first_id, 0, 8), Some(TransferPiece { address: 0x1000, length: 8 }));

    drop((first, second));
    let third = segments(&[0x3000]);
    let third_id = table.retain(&third, |id| id == second_id).unwrap();
    assert_eq!(table.len(), 2);
    assert_eq!(table.piece(first_id, 0, 8), None);
    assert_eq!(table.piece(second_id, 0, 8), Some(TransferPiece { address: 0x2000, length: 8 }));
    assert_eq!(table.piece(third_id, 8, 8), Some(TransferPiece { address: 0x3008, length: 8 }));
}
