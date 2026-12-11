//! #608: distinguish class-key consumption from publication to a GUI message loop.
//!
//! On KVM 48732447202 boot 2, all 14 class edges reached win32k but no
//! Explorer WM_CHAR was published. A complete returned WM_KEYDOWN is the first
//! missing boundary to observe before attributing the failure to focus,
//! translation or paint. This fixture specifies a bounded, text-free receipt;
//! the native adapter must supply a separately authenticated physical caller.

use nt_user_callback::{
    published_keydown_message, DISPATCH_MESSAGE_OUTPUT_BYTES,
    NTUSER_DISPATCH_MESSAGE_SSN, NTUSER_GET_MESSAGE_SSN,
    NTUSER_PEEK_MESSAGE_SSN, WM_CHAR, WM_KEYDOWN,
};

fn keydown(hwnd: u64, time: u32) -> [u8; DISPATCH_MESSAGE_OUTPUT_BYTES as usize] {
    // Exact 48-byte amd64 MSG: hwnd, message, padding, wParam, lParam, time, pt.
    let mut bytes = [0u8; DISPATCH_MESSAGE_OUTPUT_BYTES as usize];
    bytes[0..8].copy_from_slice(&hwnd.to_le_bytes());
    bytes[8..12].copy_from_slice(&WM_KEYDOWN.to_le_bytes());
    bytes[0x10..0x18].copy_from_slice(&(b'c' as u64).to_le_bytes());
    bytes[0x18..0x20].copy_from_slice(&0x002e_0001u64.to_le_bytes());
    bytes[0x20..0x24].copy_from_slice(&time.to_le_bytes());
    bytes[0x24..0x28].copy_from_slice(&100i32.to_le_bytes());
    bytes[0x28..0x2c].copy_from_slice(&690i32.to_le_bytes());
    bytes
}

#[test]
fn complete_get_or_peek_keydown_names_its_window_without_exposing_the_key() {
    let msg = keydown(0x300fe, 1056620);
    for ssn in [NTUSER_GET_MESSAGE_SSN, NTUSER_PEEK_MESSAGE_SSN] {
        // USER returns a 32-bit BOOL; the generic transport retains RAX's
        // unrelated high half. Peek proves publication, not dequeue.
        for result in [1, 0xfeed_beef_0000_0001] {
            let receipt = published_keydown_message(
                ssn, result, DISPATCH_MESSAGE_OUTPUT_BYTES, &msg,
            ).expect("complete published keydown");
            assert_eq!((receipt.hwnd, receipt.time), (0x300fe, 1056620));
        }
    }
}

#[test]
fn a_class_edge_or_partial_output_cannot_claim_explorer_keydown() {
    let mut msg = keydown(0x300fe, 1056620);
    let published = |ssn, result, length, bytes: &[u8]| {
        published_keydown_message(ssn, result, length, bytes).is_some()
    };
    for ssn in [NTUSER_GET_MESSAGE_SSN, NTUSER_PEEK_MESSAGE_SSN] {
        assert!(!published(ssn, 0, DISPATCH_MESSAGE_OUTPUT_BYTES, &msg));
        assert!(!published(ssn, 2, DISPATCH_MESSAGE_OUTPUT_BYTES, &msg));
        assert!(!published(ssn, 1, 0, &msg));
        assert!(!published(ssn, 1, DISPATCH_MESSAGE_OUTPUT_BYTES - 1, &msg));
        assert!(!published(ssn, 1, DISPATCH_MESSAGE_OUTPUT_BYTES, &msg[..47]));
    }
    assert!(!published(NTUSER_DISPATCH_MESSAGE_SSN, 1,
                       DISPATCH_MESSAGE_OUTPUT_BYTES, &msg));
    msg[0..8].fill(0);
    assert!(!published(NTUSER_GET_MESSAGE_SSN, 1,
                       DISPATCH_MESSAGE_OUTPUT_BYTES, &msg));
    msg[0..8].copy_from_slice(&0x300feu64.to_le_bytes());
    for message in [0x0101u32, WM_CHAR, 0x0201] {
        msg[8..12].copy_from_slice(&message.to_le_bytes());
        assert!(!published(NTUSER_GET_MESSAGE_SSN, 1,
                           DISPATCH_MESSAGE_OUTPUT_BYTES, &msg));
    }
}
