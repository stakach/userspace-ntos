//! Fixed-layout `MOUSE_INPUT_DATA` records returned by the mouse class File.

pub const MOUSE_INPUT_RECORD_BYTES: usize = 24;
const LEFT_BUTTON_TRANSITIONS: u16 = 0x0003;
const MOUSE_MOVE_ABSOLUTE: u16 = 0x0001;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MouseButtonTransition {
    pub record_index: usize,
    pub record_count: usize,
    pub flags: u16,
    pub buttons: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MouseInputSummary {
    pub records: usize,
    pub moving: usize,
    pub left_button_transitions: usize,
    pub first_motion: Option<(i32, i32)>,
    pub last_motion: Option<(i32, i32)>,
}

fn complete_records(bytes: &[u8]) -> Option<&[[u8; MOUSE_INPUT_RECORD_BYTES]]> {
    let (records, remainder) = bytes.as_chunks::<MOUSE_INPUT_RECORD_BYTES>();
    (!records.is_empty() && remainder.is_empty()).then_some(records)
}

/// Summarize a complete read without treating its record layout as proof of a mouse device.
pub fn mouse_input_summary(bytes: &[u8]) -> Option<MouseInputSummary> {
    let records = complete_records(bytes)?;
    let mut summary = MouseInputSummary {
        records: records.len(),
        moving: 0,
        left_button_transitions: 0,
        first_motion: None,
        last_motion: None,
    };
    for record in records {
        let flags = u16::from_le_bytes([record[2], record[3]]);
        let buttons = u16::from_le_bytes([record[4], record[5]]);
        summary.left_button_transitions += usize::from(buttons & LEFT_BUTTON_TRANSITIONS != 0);
        let x = i32::from_le_bytes(record[12..16].try_into().expect("fixed record"));
        let y = i32::from_le_bytes(record[16..20].try_into().expect("fixed record"));
        // Absolute (0, 0) still reports a cursor position at the display origin.
        if flags & MOUSE_MOVE_ABSOLUTE != 0 || x != 0 || y != 0 {
            summary.moving += 1;
            summary.first_motion.get_or_insert((x, y));
            summary.last_motion = Some((x, y));
        }
    }
    Some(summary)
}

/// Inspect button transitions in a complete mouse class Read output.
///
/// `None` means the output is not a complete sequence of input records.
pub fn mouse_button_transitions(
    bytes: &[u8],
) -> Option<impl Iterator<Item = MouseButtonTransition> + '_> {
    complete_records(bytes).map(|records| {
        records
            .iter()
            .enumerate()
            .filter_map(move |(record_index, record)| {
                let buttons = u16::from_le_bytes([record[4], record[5]]);
                (buttons & LEFT_BUTTON_TRANSITIONS != 0).then_some(MouseButtonTransition {
                    record_index,
                    record_count: records.len(),
                    flags: u16::from_le_bytes([record[2], record[3]]),
                    buttons,
                })
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn motion_only_read_reports_complete_batch() {
        let mut bytes = [0u8; 2 * MOUSE_INPUT_RECORD_BYTES];
        bytes[12..16].copy_from_slice(&4i32.to_le_bytes());
        bytes[MOUSE_INPUT_RECORD_BYTES + 16..MOUSE_INPUT_RECORD_BYTES + 20]
            .copy_from_slice(&(-3i32).to_le_bytes());
        assert_eq!(
            mouse_input_summary(&bytes),
            Some(MouseInputSummary {
                records: 2,
                moving: 2,
                left_button_transitions: 0,
                first_motion: Some((4, 0)),
                last_motion: Some((0, -3)),
            })
        );
    }

    #[test]
    fn mixed_button_and_motion_read_keeps_both_counts() {
        let mut bytes = [0u8; 3 * MOUSE_INPUT_RECORD_BYTES];
        bytes[4..6].copy_from_slice(&1u16.to_le_bytes());
        bytes[MOUSE_INPUT_RECORD_BYTES + 12..MOUSE_INPUT_RECORD_BYTES + 16]
            .copy_from_slice(&(-7i32).to_le_bytes());
        bytes[2 * MOUSE_INPUT_RECORD_BYTES + 4..2 * MOUSE_INPUT_RECORD_BYTES + 6]
            .copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            mouse_input_summary(&bytes),
            Some(MouseInputSummary {
                records: 3,
                moving: 1,
                left_button_transitions: 2,
                first_motion: Some((-7, 0)),
                last_motion: Some((-7, 0)),
            })
        );
    }

    #[test]
    fn partial_or_empty_read_is_not_a_mouse_batch() {
        assert_eq!(mouse_input_summary(&[]), None);
        assert_eq!(
            mouse_input_summary(&[0u8; MOUSE_INPUT_RECORD_BYTES + 1]),
            None
        );
    }

    #[test]
    fn absolute_origin_is_still_a_motion_report() {
        let mut bytes = [0u8; MOUSE_INPUT_RECORD_BYTES];
        bytes[2..4].copy_from_slice(&1u16.to_le_bytes()); // MOUSE_MOVE_ABSOLUTE
        assert_eq!(
            mouse_input_summary(&bytes),
            Some(MouseInputSummary {
                records: 1,
                moving: 1,
                left_button_transitions: 0,
                first_motion: Some((0, 0)),
                last_motion: Some((0, 0)),
            })
        );
    }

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
