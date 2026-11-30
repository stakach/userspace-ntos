//! The GDI image service defines two reply words: status and module handle.
//! Message registers beyond the declared length may contain stale request data.

use nt_io_manager::gdi_image_reply::{decode, GdiImageReply, ReplyError};

const HANDLE: u64 = 0x1000_a06d_080;
const INVALID_PARAMETER: u32 = 0xc000_000d;

#[test]
fn loaded_image_accepts_stale_registers_outside_two_word_reply() {
    assert_eq!(
        decode(2, [0, HANDLE, 0x8fb, 0]),
        Ok(GdiImageReply { status: 0, handle: HANDLE }),
    );
    assert_eq!(
        decode(2, [0, HANDLE, u64::MAX, u64::MAX]),
        Ok(GdiImageReply { status: 0, handle: HANDLE }),
    );
}

#[test]
fn failed_load_with_no_handle_is_a_terminal_reply() {
    assert_eq!(
        decode(2, [INVALID_PARAMETER as u64, 0, 0x8fb, 0]),
        Ok(GdiImageReply { status: INVALID_PARAMETER, handle: 0 }),
    );
}

#[test]
fn reply_length_and_defined_status_handle_words_stay_strict() {
    for words in [0, 1, 3, 4] {
        assert_eq!(decode(words, [0, HANDLE, 0, 0]), Err(ReplyError::Malformed));
    }
    for registers in [
        [0, 0, 0, 0],
        [INVALID_PARAMETER as u64, HANDLE, 0, 0],
        [0x103, 0, 0, 0],
        [1u64 << 32, HANDLE, 0, 0],
    ] {
        assert_eq!(decode(2, registers), Err(ReplyError::Malformed));
    }
}
