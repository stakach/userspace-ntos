//! #605: the read-shape receipt must follow exact terminal and output publication.

const READ: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_win32k_async_read.rs"
);
const PARSER: &str = include_str!("../../nt-io-abi/src/mouse_input.rs");

fn ordered(source: &str, stages: &[&str]) {
    let mut cursor = 0;
    for stage in stages {
        let at = source[cursor..]
            .find(stage)
            .unwrap_or_else(|| panic!("missing ordered stage: {stage}"));
        cursor += at + stage.len();
    }
}

#[test]
fn mouse_batch_observation_follows_exact_read_output_publication() {
    let terminal = READ
        .split("if !self.terminal_captured {")
        .nth(1)
        .expect("retained terminal capture");
    ordered(
        terminal,
        &[
            "completed_irp_exact(irp.raw())",
            "completion.file_id != self.file.file_id()",
            "completion.requestor_tid",
            "self.capture_terminal(completion.status, completion.information)",
            "self.source_current(false)",
            ".begin_output(&self.token)",
            "copy_nonoverlapping(",
            ".confirm_output(&self.token)",
            "mouse_input_summary(",
            "io.file(FileId(self.file.file_id()))",
            "file.device_id.raw() == self.file.device_id()",
            "io.device(file.device_id)",
            "[win32k-mouse-batch-shape]",
            ".begin_iosb(&self.token)",
        ],
    );
    assert!(READ.contains("if crate::boot_progress_sealed()"));
    assert!(READ.contains("sequence <= 512 || sequence.is_power_of_two()"));
}

#[test]
fn batch_parser_rejects_partial_output_and_keeps_button_parser() {
    assert!(PARSER.contains("(!records.is_empty() && remainder.is_empty()).then_some(records)"));
    assert!(PARSER.contains("pub fn mouse_input_summary(bytes: &[u8])"));
    assert!(PARSER.contains("pub fn mouse_button_transitions("));
    assert!(PARSER.contains("complete_records(bytes).map(|records|"));
}
