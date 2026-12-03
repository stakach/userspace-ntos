//! Fixed-layout `MOUSE_INPUT_DATA` records returned by the mouse class File.

pub const MOUSE_INPUT_RECORD_BYTES: usize = 24;
const LEFT_BUTTON_TRANSITIONS: u16 = 0x0003;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MouseButtonTransition {
    pub record_index: usize,
    pub record_count: usize,
    pub flags: u16,
    pub buttons: u16,
}

/// Inspect button transitions in a complete mouse class Read output.
///
/// `None` means the output is not a complete sequence of input records.
pub fn mouse_button_transitions(
    bytes: &[u8],
) -> Option<impl Iterator<Item = MouseButtonTransition> + '_> {
    (bytes.len() >= MOUSE_INPUT_RECORD_BYTES && bytes.len() % MOUSE_INPUT_RECORD_BYTES == 0).then(
        || {
            bytes
                .chunks_exact(MOUSE_INPUT_RECORD_BYTES)
                .enumerate()
                .filter_map(move |(record_index, record)| {
                    let buttons = u16::from_le_bytes([record[4], record[5]]);
                    (buttons & LEFT_BUTTON_TRANSITIONS != 0).then_some(MouseButtonTransition {
                        record_index,
                        record_count: bytes.len() / MOUSE_INPUT_RECORD_BYTES,
                        flags: u16::from_le_bytes([record[2], record[3]]),
                        buttons,
                    })
                })
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn down_before_motion_in_one_batched_read_is_visible() {
        let mut bytes = [0u8; 2 * MOUSE_INPUT_RECORD_BYTES];
        bytes[4] = 1;
        let mut records = mouse_button_transitions(&bytes).expect("two complete records");
        assert_eq!(
            records.next(),
            Some(MouseButtonTransition {
                record_index: 0,
                record_count: 2,
                flags: 0,
                buttons: 1,
            })
        );
        assert_eq!(records.next(), None);
    }

    #[test]
    fn transitions_after_motion_keep_their_record_index() {
        let mut bytes = [0u8; 2 * MOUSE_INPUT_RECORD_BYTES];
        bytes[MOUSE_INPUT_RECORD_BYTES + 4] = 2;
        let mut records = mouse_button_transitions(&bytes).expect("two complete records");
        assert_eq!(
            records.next(),
            Some(MouseButtonTransition {
                record_index: 1,
                record_count: 2,
                flags: 0,
                buttons: 2,
            })
        );
        assert_eq!(records.next(), None);
    }

    #[test]
    fn partial_read_is_not_a_complete_record_batch() {
        let bytes = [0u8; MOUSE_INPUT_RECORD_BYTES + 1];
        assert!(mouse_button_transitions(&bytes).is_none());
    }
}
