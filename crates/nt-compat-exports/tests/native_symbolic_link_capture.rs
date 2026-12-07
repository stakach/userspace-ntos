//! #656 (KVM 47848798990, 47858691047): SMSS's SmpInitializeDosDevices failed to create
//! `NUL => \Device\Null` with STATUS_OBJECT_NAME_INVALID and the boot stopped with c000021a.
//! `[symlink-create-fail]` showed the name and root correct but the target read as
//! `?   ice\MailSlot`, while SMSS itself still held `\Device\Null`.
//!
//! The name was captured through `process_memory_read_status`, whose page step makes the page
//! resident and retires its COW alias before copying. The target was read through `xas_read`,
//! which copies through the page's persistent alias with no such step, so it can read a stale
//! frame. The rule: a native service captures every caller buffer once, through the prepared
//! process-memory reader.

const SYMLINK: &str =
    include_str!("../../../components/ntos-executive/src/exec_named_symbolic_links.rs");
const COPY: &str =
    include_str!("../../../components/ntos-executive/src/exec_virtual_memory_copy.rs");
const CAPTURE: &str =
    include_str!("../../../components/ntos-executive/src/exec_user_capture.rs");

/// One function's text, from its declaration to its closing brace at four-space indent.
fn function(source: &str, declaration: &str) -> String {
    let start = source.find(declaration).unwrap_or_else(|| panic!("`{declaration}`"));
    let end = source[start..].find("\n    }\n").expect("end of function") + start + 7;
    source[start..end].to_owned()
}

#[test]
fn the_link_target_is_captured_through_the_prepared_reader() {
    let create = function(SYMLINK, "pub(super) unsafe fn nt_create_symbolic_link_object(");
    assert!(create.contains("self.capture_user_unicode_string16(self.pi, tgt)"),
        "the target must be captured through the prepared process-memory reader");
    for unprepared in ["read_unicode_string16(", "xas_read("] {
        assert!(!create.contains(unprepared), "the service reads a caller buffer via {unprepared}");
    }
}

#[test]
fn the_unicode_capture_prepares_every_page_it_reads() {
    // The header and buffer reads, and their page preparation, are host-tested in
    // nt-address-space (`capture_unicode_string16`); the executive only supplies the pages.
    let capture = function(CAPTURE, "pub(crate) unsafe fn capture_user_unicode_string16(");
    assert!(capture.contains("self.nt_name(pi, string, PrepareMode::Capture)"));
    let process = function(COPY, "pub(crate) unsafe fn process_unicode_string16(");
    assert!(process.contains("capture_unicode_string16("));
    assert!(process.contains("&mut ProcessPageReader { handler: self, pi, mode }"));
    assert!(!capture.contains("xas_read(") && !process.contains("xas_read("));
}
