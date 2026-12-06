//! Provider-published output ownership for USER Get/Peek message dispatches.

use crate::{
    DISPATCH_MESSAGE_OUTPUT_BYTES, NTUSER_DISPATCH_MESSAGE_SSN, NTUSER_GET_MESSAGE_SSN,
    NTUSER_PEEK_MESSAGE_SSN, WM_CHAR, WM_QUIT,
};

const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_LBUTTONDBLCLK: u32 = 0x0203;
const WM_NCLBUTTONDOWN: u32 = 0x00a1;
const WM_NCLBUTTONUP: u32 = 0x00a2;
const WM_NCLBUTTONDBLCLK: u32 = 0x00a3;
const WM_MOUSEMOVE: u32 = 0x0200;

/// One fully published mouse message returned to a USER message loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishedMouseMessage {
    pub hwnd: u64,
    pub message: u32,
    pub wparam: u64,
    pub lparam: u64,
    pub time: u32,
    pub x: i32,
    pub y: i32,
}

/// Exact live client identity; numeric thread IDs alone can be reused after retirement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MouseMoveOwner {
    pub pi: u64,
    pub pid: u64,
    pub generation: u64,
    pub tid: u64,
}

/// Value-only identity shared by a copied Get/Peek result and DispatchMessage input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MouseMoveFingerprint {
    pub owner: MouseMoveOwner,
    pub hwnd: u64,
    pub time: u32,
    pub x: i32,
    pub y: i32,
}

/// A copied Peek result may remain queued. Require a separate, complete DispatchMessage input
/// from the same live owner before counting that move as dispatched by the client.
pub fn dispatched_copied_mouse_move(
    copied: MouseMoveFingerprint,
    dispatch_owner: MouseMoveOwner,
    ssn: u64,
    bytes: &[u8],
) -> Option<MouseMoveFingerprint> {
    if copied.owner != dispatch_owner || copied.owner.pi == 0 || copied.owner.pid == 0
        || copied.owner.generation == 0 || copied.owner.tid == 0
        || copied.hwnd == 0
    {
        return None;
    }
    let staged = staged_dispatch_mouse_move(dispatch_owner, ssn, bytes)?;
    (staged == copied).then_some(staged)
}

/// Parse only the exact x64 MSG copied from an authenticated DispatchMessage caller.
pub fn staged_dispatch_mouse_move(
    owner: MouseMoveOwner,
    ssn: u64,
    bytes: &[u8],
) -> Option<MouseMoveFingerprint> {
    if ssn != NTUSER_DISPATCH_MESSAGE_SSN
        || bytes.len() != DISPATCH_MESSAGE_OUTPUT_BYTES as usize
        || owner.pi == 0 || owner.pid == 0 || owner.generation == 0 || owner.tid == 0
        || u32::from_le_bytes(bytes[8..12].try_into().ok()?) != WM_MOUSEMOVE
    {
        return None;
    }
    let hwnd = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
    (hwnd != 0).then_some(MouseMoveFingerprint {
        owner,
        hwnd,
        time: u32::from_le_bytes(bytes[0x20..0x24].try_into().ok()?),
        x: i32::from_le_bytes(bytes[0x24..0x28].try_into().ok()?),
        y: i32::from_le_bytes(bytes[0x28..0x2c].try_into().ok()?),
    })
}

/// Identity of a copied `WM_CHAR` input to `NtUserDispatchMessage`.
/// The character value is deliberately omitted from diagnostic receipts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StagedCharMessage {
    pub hwnd: u64,
    pub time: u32,
}

/// Window and timestamp of a provider-published `WM_CHAR`; the character is private.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishedCharMessage {
    pub hwnd: u64,
    pub time: u32,
}

/// Recognize a complete `WM_CHAR` returned by Get/Peek after its output has been copied back.
pub fn published_char_message(
    ssn: u64,
    raw_result: u64,
    published_length: u32,
    bytes: &[u8],
) -> Option<PublishedCharMessage> {
    if !message_dispatch_returned_message(ssn, raw_result)
        || published_length != DISPATCH_MESSAGE_OUTPUT_BYTES
        || bytes.len() != DISPATCH_MESSAGE_OUTPUT_BYTES as usize
        || u32::from_le_bytes(bytes[8..12].try_into().ok()?) != WM_CHAR
    {
        return None;
    }
    let hwnd = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
    if hwnd == 0 {
        return None;
    }
    Some(PublishedCharMessage {
        hwnd,
        time: u32::from_le_bytes(bytes[0x20..0x24].try_into().ok()?),
    })
}

/// A private code unit from a consumed, complete GetMessage WM_CHAR. Peek may leave
/// the same message queued, so its repeated output cannot extend a text sequence.
/// Diagnostic serial must never print this value.
pub fn published_char_code_unit(
    ssn: u64,
    raw_result: u64,
    published_length: u32,
    bytes: &[u8],
) -> Option<u16> {
    if ssn != NTUSER_GET_MESSAGE_SSN {
        return None;
    }
    published_char_message(ssn, raw_result, published_length, bytes)?;
    Some(u64::from_le_bytes(bytes[0x10..0x18].try_into().ok()?) as u16)
}

/// Inspect only an exact x64 `MSG` that the executive has already copied from
/// the authenticated GUI client. A returned Get/Peek message is not proof that
/// the client called DispatchMessage with the same window and timestamp.
pub fn staged_dispatch_char_message(ssn: u64, bytes: &[u8]) -> Option<StagedCharMessage> {
    if ssn != NTUSER_DISPATCH_MESSAGE_SSN || bytes.len() != DISPATCH_MESSAGE_OUTPUT_BYTES as usize {
        return None;
    }
    if u32::from_le_bytes(bytes[8..12].try_into().ok()?) != WM_CHAR {
        return None;
    }
    Some(StagedCharMessage {
        hwnd: u64::from_le_bytes(bytes[0..8].try_into().ok()?),
        time: u32::from_le_bytes(bytes[0x20..0x24].try_into().ok()?),
    })
}

/// Observe a left-button message only after Get/Peek published an entire x64 `MSG`.
/// A class read or a provider return alone does not prove delivery to a GUI queue.
pub fn published_left_button_message(
    ssn: u64,
    raw_result: u64,
    published_length: u32,
    bytes: &[u8],
) -> Option<PublishedMouseMessage> {
    let mouse = published_mouse_message(ssn, raw_result, published_length, bytes)?;
    matches!(mouse.message, WM_LBUTTONDOWN | WM_LBUTTONUP | WM_LBUTTONDBLCLK
        | WM_NCLBUTTONDOWN | WM_NCLBUTTONUP | WM_NCLBUTTONDBLCLK).then_some(mouse)
}

/// Observe a mouse move only after a complete Get/Peek `MSG` was published and copied back.
/// A consumed class record alone does not establish delivery to this window's queue.
pub fn published_mouse_move_message(
    ssn: u64,
    raw_result: u64,
    published_length: u32,
    bytes: &[u8],
) -> Option<PublishedMouseMessage> {
    handler_returned_mouse_move_message(ssn, raw_result, published_length, bytes)
}

/// Parse a complete provider Get/Peek result before client copyout. This is only handler-return
/// evidence; callers must separately prove successful copyout for client-visible delivery.
pub fn handler_returned_mouse_move_message(
    ssn: u64,
    raw_result: u64,
    published_length: u32,
    bytes: &[u8],
) -> Option<PublishedMouseMessage> {
    let mouse = published_mouse_message(ssn, raw_result, published_length, bytes)?;
    (mouse.message == WM_MOUSEMOVE).then_some(mouse)
}

fn published_mouse_message(
    ssn: u64,
    raw_result: u64,
    published_length: u32,
    bytes: &[u8],
) -> Option<PublishedMouseMessage> {
    if !message_dispatch_returned_message(ssn, raw_result)
        || published_length != DISPATCH_MESSAGE_OUTPUT_BYTES
        || bytes.len() != DISPATCH_MESSAGE_OUTPUT_BYTES as usize
    {
        return None;
    }
    let message = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
    Some(PublishedMouseMessage {
        hwnd: u64::from_le_bytes(bytes[0..8].try_into().ok()?),
        message,
        wparam: u64::from_le_bytes(bytes[0x10..0x18].try_into().ok()?),
        lparam: u64::from_le_bytes(bytes[0x18..0x20].try_into().ok()?),
        time: u32::from_le_bytes(bytes[0x20..0x24].try_into().ok()?),
        x: i32::from_le_bytes(bytes[0x24..0x28].try_into().ok()?),
        y: i32::from_le_bytes(bytes[0x28..0x2c].try_into().ok()?),
    })
}

/// Whether a completed Get/Peek dispatch returned a message. These USER services return a 32-bit
/// `BOOL`; the generic win32k transport preserves the handler's full RAX so its high half is not
/// part of this ABI result and must not participate in the comparison.
pub const fn message_dispatch_returned_message(ssn: u64, raw_result: u64) -> bool {
    matches!(ssn, NTUSER_GET_MESSAGE_SSN | NTUSER_PEEK_MESSAGE_SSN) && raw_result as u32 == 1
}

/// Number of bytes a completed USER message dispatch authoritatively staged for its caller.
///
/// This is evaluated by the win32k provider after the real handler returns. The executive consumes
/// the published length rather than inferring ownership from the SSN or from a process role. A
/// successful Peek/Get returns one `MSG`; GetMessage also returns `FALSE` for a staged `WM_QUIT`.
pub const fn message_dispatch_output_length(ssn: u64, raw_result: u64, staged_message: u32) -> u32 {
    if message_dispatch_returned_message(ssn, raw_result)
        || (ssn == NTUSER_GET_MESSAGE_SSN && raw_result as u32 == 0 && staged_message == WM_QUIT)
    {
        DISPATCH_MESSAGE_OUTPUT_BYTES
    } else {
        0
    }
}

/// Whether provider-published output ownership agrees with the public Get/Peek return contract.
/// A returned message owns one complete `MSG`. GetMessage `FALSE` can mean either a staged
/// `WM_QUIT` or no output, so the provider's exact published length disambiguates those cases.
pub const fn message_dispatch_output_length_matches_result(
    ssn: u64,
    raw_result: u64,
    output_length: u32,
) -> bool {
    if ssn == NTUSER_GET_MESSAGE_SSN && raw_result as u32 == 0 {
        output_length == 0 || output_length == DISPATCH_MESSAGE_OUTPUT_BYTES
    } else if message_dispatch_returned_message(ssn, raw_result) {
        output_length == DISPATCH_MESSAGE_OUTPUT_BYTES
    } else {
        output_length == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NTUSER_DISPATCH_MESSAGE_SSN;

    #[test]
    fn mouse_move_receipt_requires_complete_copied_get_or_peek_message() {
        let mut bytes = [0u8; DISPATCH_MESSAGE_OUTPUT_BYTES as usize];
        bytes[0..8].copy_from_slice(&0x10002_0033u64.to_le_bytes());
        bytes[8..12].copy_from_slice(&0x0200u32.to_le_bytes());
        bytes[0x20..0x24].copy_from_slice(&77u32.to_le_bytes());
        bytes[0x24..0x28].copy_from_slice(&17i32.to_le_bytes());
        bytes[0x28..0x2c].copy_from_slice(&732i32.to_le_bytes());
        let expected = PublishedMouseMessage {
            hwnd: 0x10002_0033, message: 0x0200, wparam: 0, lparam: 0,
            time: 77, x: 17, y: 732,
        };
        for ssn in [NTUSER_GET_MESSAGE_SSN, NTUSER_PEEK_MESSAGE_SSN] {
            assert_eq!(published_mouse_move_message(
                ssn, 1, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes,
            ), Some(expected));
            assert_eq!(published_mouse_move_message(ssn, 0, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes), None);
            assert_eq!(published_mouse_move_message(ssn, 1, 0, &bytes), None);
            assert_eq!(published_mouse_move_message(ssn, 1, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes[..47]), None);
        }
        bytes[8..12].copy_from_slice(&WM_LBUTTONDOWN.to_le_bytes());
        assert_eq!(published_mouse_move_message(
            NTUSER_GET_MESSAGE_SSN, 1, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes,
        ), None);
    }

    #[test]
    fn copied_peek_move_requires_exact_dispatch_input_before_it_is_dispatched() {
        let owner = MouseMoveOwner { pi: 16, pid: 620, generation: 21, tid: 624 };
        let copied = MouseMoveFingerprint {
            owner, hwnd: 0x200fc, time: 0x115d51, x: 28, y: 743,
        };
        let mut bytes = [0u8; DISPATCH_MESSAGE_OUTPUT_BYTES as usize];
        bytes[0..8].copy_from_slice(&copied.hwnd.to_le_bytes());
        bytes[8..12].copy_from_slice(&WM_MOUSEMOVE.to_le_bytes());
        bytes[0x20..0x24].copy_from_slice(&copied.time.to_le_bytes());
        bytes[0x24..0x28].copy_from_slice(&copied.x.to_le_bytes());
        bytes[0x28..0x2c].copy_from_slice(&copied.y.to_le_bytes());

        assert_eq!(dispatched_copied_mouse_move(
            copied, owner, NTUSER_PEEK_MESSAGE_SSN, &bytes,
        ), None);
        assert_eq!(dispatched_copied_mouse_move(
            copied, owner, NTUSER_DISPATCH_MESSAGE_SSN, &bytes,
        ), Some(copied));
        assert_eq!(dispatched_copied_mouse_move(
            copied, MouseMoveOwner { generation: 22, ..owner },
            NTUSER_DISPATCH_MESSAGE_SSN, &bytes,
        ), None);
        assert_eq!(dispatched_copied_mouse_move(
            copied, MouseMoveOwner { tid: 625, ..owner },
            NTUSER_DISPATCH_MESSAGE_SSN, &bytes,
        ), None);
        assert_eq!(dispatched_copied_mouse_move(
            copied, owner, NTUSER_DISPATCH_MESSAGE_SSN, &bytes[..47],
        ), None);
        let mut other_message = bytes;
        other_message[8..12].copy_from_slice(&WM_LBUTTONDOWN.to_le_bytes());
        assert_eq!(dispatched_copied_mouse_move(
            copied, owner, NTUSER_DISPATCH_MESSAGE_SSN, &other_message,
        ), None);
        for (offset, replacement) in [(0, 0x300fcu64), (0x20, 0x115d52),
            (0x24, 29), (0x28, 744)] {
            let mut altered = bytes;
            if offset == 0 {
                altered[offset..offset + 8].copy_from_slice(&replacement.to_le_bytes());
            } else {
                altered[offset..offset + 4].copy_from_slice(&(replacement as u32).to_le_bytes());
            }
            assert_eq!(dispatched_copied_mouse_move(
                copied, owner, NTUSER_DISPATCH_MESSAGE_SSN, &altered,
            ), None);
        }
    }

    #[test]
    fn mouse_receipt_requires_exact_published_message_and_preserves_target() {
        let mut bytes = [0u8; DISPATCH_MESSAGE_OUTPUT_BYTES as usize];
        bytes[0..8].copy_from_slice(&0x1234_5678_9abc_def0u64.to_le_bytes());
        bytes[8..12].copy_from_slice(&WM_LBUTTONDOWN.to_le_bytes());
        bytes[0x10..0x18].copy_from_slice(&1u64.to_le_bytes());
        bytes[0x18..0x20].copy_from_slice(&0x02b2_0064u64.to_le_bytes());
        bytes[0x20..0x24].copy_from_slice(&45u32.to_le_bytes());
        bytes[0x24..0x28].copy_from_slice(&100i32.to_le_bytes());
        bytes[0x28..0x2c].copy_from_slice(&690i32.to_le_bytes());
        let expected = PublishedMouseMessage {
            hwnd: 0x1234_5678_9abc_def0,
            message: WM_LBUTTONDOWN,
            wparam: 1,
            lparam: 0x02b2_0064,
            time: 45,
            x: 100,
            y: 690,
        };
        for ssn in [NTUSER_GET_MESSAGE_SSN, NTUSER_PEEK_MESSAGE_SSN] {
            assert_eq!(published_left_button_message(
                ssn, 0xfeed_beef_0000_0001, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes,
            ), Some(expected));
            assert_eq!(published_left_button_message(ssn, 0, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes), None);
            assert_eq!(published_left_button_message(ssn, 1, 0, &bytes), None);
            assert_eq!(published_left_button_message(ssn, 1, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes[..47]), None);
        }
        assert_eq!(published_left_button_message(
            NTUSER_DISPATCH_MESSAGE_SSN, 1, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes,
        ), None);
        bytes[8..12].copy_from_slice(&0x0200u32.to_le_bytes());
        assert_eq!(published_left_button_message(
            NTUSER_GET_MESSAGE_SSN, 1, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes,
        ), None);
        bytes[8..12].copy_from_slice(&WM_LBUTTONUP.to_le_bytes());
        assert_eq!(published_left_button_message(
            NTUSER_GET_MESSAGE_SSN, 1, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes,
        ).map(|message| message.message), Some(WM_LBUTTONUP));
    }

    #[test]
    fn mouse_receipt_observes_transformed_left_button_down() {
        let mut bytes = [0u8; DISPATCH_MESSAGE_OUTPUT_BYTES as usize];
        bytes[0..8].copy_from_slice(&0x300feu64.to_le_bytes());
        bytes[0x24..0x28].copy_from_slice(&100i32.to_le_bytes());
        bytes[0x28..0x2c].copy_from_slice(&690i32.to_le_bytes());
        for message in [0x0203u32, 0x00a1, 0x00a2, 0x00a3] {
            bytes[8..12].copy_from_slice(&message.to_le_bytes());
            assert_eq!(published_left_button_message(
                NTUSER_GET_MESSAGE_SSN, 1, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes,
            ).map(|observed| (observed.hwnd, observed.message, observed.x, observed.y)),
                       Some((0x300fe, message, 100, 690)));
        }
    }

    #[test]
    fn dispatch_char_observation_requires_exact_copied_input_and_omits_text() {
        let mut bytes = [0u8; DISPATCH_MESSAGE_OUTPUT_BYTES as usize];
        bytes[0..8].copy_from_slice(&0x300feu64.to_le_bytes());
        bytes[8..12].copy_from_slice(&crate::WM_CHAR.to_le_bytes());
        bytes[0x10..0x18].copy_from_slice(&(b'c' as u64).to_le_bytes());
        bytes[0x20..0x24].copy_from_slice(&1056620u32.to_le_bytes());
        assert_eq!(
            staged_dispatch_char_message(NTUSER_DISPATCH_MESSAGE_SSN, &bytes),
            Some(StagedCharMessage { hwnd: 0x300fe, time: 1056620 }),
        );
        assert_eq!(staged_dispatch_char_message(NTUSER_GET_MESSAGE_SSN, &bytes), None);
        assert_eq!(staged_dispatch_char_message(NTUSER_DISPATCH_MESSAGE_SSN, &bytes[..47]), None);
        bytes[8..12].copy_from_slice(&WM_LBUTTONUP.to_le_bytes());
        assert_eq!(staged_dispatch_char_message(NTUSER_DISPATCH_MESSAGE_SSN, &bytes), None);
    }

    #[test]
    fn published_char_receipt_requires_complete_get_or_peek_output_and_omits_text() {
        let mut bytes = [0u8; DISPATCH_MESSAGE_OUTPUT_BYTES as usize];
        bytes[0..8].copy_from_slice(&0x300feu64.to_le_bytes());
        bytes[8..12].copy_from_slice(&WM_CHAR.to_le_bytes());
        bytes[0x10..0x18].copy_from_slice(&(b'c' as u64).to_le_bytes());
        bytes[0x20..0x24].copy_from_slice(&1056620u32.to_le_bytes());
        for ssn in [NTUSER_GET_MESSAGE_SSN, NTUSER_PEEK_MESSAGE_SSN] {
            for result in [1, 0xfeed_beef_0000_0001] {
                let receipt = published_char_message(
                    ssn, result, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes,
                ).expect("complete published WM_CHAR");
                let PublishedCharMessage { hwnd, time } = receipt;
                assert_eq!((hwnd, time), (0x300fe, 1056620));
            }
            for result in [0, 2, u32::MAX as u64] {
                assert_eq!(published_char_message(
                    ssn, result, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes,
                ), None);
            }
            for length in [0, DISPATCH_MESSAGE_OUTPUT_BYTES - 1] {
                assert_eq!(published_char_message(ssn, 1, length, &bytes), None);
            }
            assert_eq!(published_char_message(
                ssn, 1, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes[..47],
            ), None);
            assert_eq!(published_char_message(
                ssn, 1, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes[..0],
            ), None);
        }
        assert_eq!(published_char_message(
            NTUSER_DISPATCH_MESSAGE_SSN, 1, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes,
        ), None);
        bytes[8..12].copy_from_slice(&WM_LBUTTONUP.to_le_bytes());
        assert_eq!(published_char_message(
            NTUSER_GET_MESSAGE_SSN, 1, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes,
        ), None);
        bytes[8..12].copy_from_slice(&WM_CHAR.to_le_bytes());
        bytes[0..8].fill(0);
        assert_eq!(published_char_message(
            NTUSER_GET_MESSAGE_SSN, 1, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes,
        ), None);
    }

    #[test]
    fn private_code_unit_uses_only_a_complete_published_char_message() {
        let mut bytes = [0u8; DISPATCH_MESSAGE_OUTPUT_BYTES as usize];
        bytes[0..8].copy_from_slice(&0x301u64.to_le_bytes());
        bytes[8..12].copy_from_slice(&WM_CHAR.to_le_bytes());
        bytes[0x10..0x18].copy_from_slice(&0xfeed_beef_0000_0041u64.to_le_bytes());
        assert_eq!(published_char_code_unit(NTUSER_PEEK_MESSAGE_SSN, 1,
            DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes), None);
        assert_eq!(published_char_code_unit(NTUSER_GET_MESSAGE_SSN,
            0xfeed_beef_0000_0001, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes), Some(0x41));
        assert_eq!(published_char_code_unit(NTUSER_GET_MESSAGE_SSN,
            0, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes), None);
        assert_eq!(published_char_code_unit(NTUSER_GET_MESSAGE_SSN,
            1, DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes[..47]), None);
        bytes[8..12].copy_from_slice(&WM_LBUTTONUP.to_le_bytes());
        assert_eq!(published_char_code_unit(NTUSER_GET_MESSAGE_SSN, 1,
            DISPATCH_MESSAGE_OUTPUT_BYTES, &bytes), None);
    }

    #[test]
    fn provider_and_consumer_agree_across_bool_quit_and_error_results() {
        for high_half in [0, 0xfeed_beef_0000_0000] {
            for ssn in [
                NTUSER_GET_MESSAGE_SSN,
                NTUSER_PEEK_MESSAGE_SSN,
                NTUSER_DISPATCH_MESSAGE_SSN,
            ] {
                for low_result in [0, 1, 2, u32::MAX] {
                    for message in [0, 0x0102, WM_QUIT] {
                        let result = high_half | u64::from(low_result);
                        let length = message_dispatch_output_length(ssn, result, message);
                        assert!(message_dispatch_output_length_matches_result(ssn, result, length),
                            "provider publication must be consumable: ssn={ssn:x} result={result:x} message={message:x}");
                        assert_eq!(
                            message_dispatch_returned_message(ssn, result),
                            ssn != NTUSER_DISPATCH_MESSAGE_SSN && low_result == 1
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn false_get_message_preserves_both_exact_publication_outcomes() {
        for result in [0, 0xfeed_beef_0000_0000] {
            assert_eq!(
                message_dispatch_output_length(NTUSER_GET_MESSAGE_SSN, result, 0),
                0
            );
            assert_eq!(
                message_dispatch_output_length(NTUSER_GET_MESSAGE_SSN, result, WM_QUIT),
                DISPATCH_MESSAGE_OUTPUT_BYTES
            );
            assert!(message_dispatch_output_length_matches_result(
                NTUSER_GET_MESSAGE_SSN,
                result,
                0
            ));
            assert!(message_dispatch_output_length_matches_result(
                NTUSER_GET_MESSAGE_SSN,
                result,
                DISPATCH_MESSAGE_OUTPUT_BYTES
            ));
            assert!(!message_dispatch_returned_message(
                NTUSER_GET_MESSAGE_SSN,
                result
            ));
        }
    }

    #[test]
    fn peek_false_and_existing_error_contracts_never_own_a_message() {
        assert_eq!(
            message_dispatch_output_length(NTUSER_PEEK_MESSAGE_SSN, 0, WM_QUIT),
            0
        );
        assert_eq!(
            message_dispatch_output_length(NTUSER_PEEK_MESSAGE_SSN, 1, WM_QUIT),
            DISPATCH_MESSAGE_OUTPUT_BYTES
        );
        for ssn in [NTUSER_GET_MESSAGE_SSN, NTUSER_PEEK_MESSAGE_SSN] {
            for result in [u32::MAX as u64, u64::MAX] {
                assert_eq!(message_dispatch_output_length(ssn, result, WM_QUIT), 0);
                assert!(message_dispatch_output_length_matches_result(
                    ssn, result, 0
                ));
                assert!(!message_dispatch_output_length_matches_result(
                    ssn,
                    result,
                    DISPATCH_MESSAGE_OUTPUT_BYTES
                ));
            }
        }
        assert!(!message_dispatch_output_length_matches_result(
            NTUSER_PEEK_MESSAGE_SSN,
            0,
            DISPATCH_MESSAGE_OUTPUT_BYTES
        ));
    }

    #[test]
    fn true_requires_complete_msg_and_partial_publications_are_always_rejected() {
        for ssn in [NTUSER_GET_MESSAGE_SSN, NTUSER_PEEK_MESSAGE_SSN] {
            for result in [1, 0xfeed_beef_0000_0001] {
                assert!(!message_dispatch_output_length_matches_result(
                    ssn, result, 0
                ));
                assert!(message_dispatch_output_length_matches_result(
                    ssn,
                    result,
                    DISPATCH_MESSAGE_OUTPUT_BYTES
                ));
            }
            for result in [0, 1, u32::MAX as u64] {
                for length in [
                    1,
                    DISPATCH_MESSAGE_OUTPUT_BYTES - 1,
                    DISPATCH_MESSAGE_OUTPUT_BYTES + 1,
                    u32::MAX,
                ] {
                    assert!(!message_dispatch_output_length_matches_result(
                        ssn, result, length
                    ));
                }
            }
        }
    }
}
