//! A retained provider MAP reads a bounded window, then publishes each page
//! from the acknowledged staging bytes into the unpublished map.

use std::fs;

#[test]
fn provider_map_dispatches_a_window_and_selects_each_acknowledged_page() {
    let source = fs::read_to_string(format!(
        "{}/../../components/ntos-executive/src/provider_section_map_work.rs",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();

    let body: String = source.chars().filter(|character| !character.is_whitespace()).collect();

    // Native wiring must use the crate's window. A smaller request makes a font map wait for
    // more completions.
    assert!(
        body.contains("work.file_size,(prepared.pages-work.page).min(MAX_DATA_READ_WINDOW_PAGES),"),
        "provider MAP must batch a window without reading beyond the prepared view"
    );
    // The completed window remains staged until strict ACK, and each page
    // selects its own 4 KiB slice before publication.
    assert!(body.contains("acknowledge_completed_irp_strict"));
    assert!(body.contains("take_acknowledged_if"));
    assert!(body.contains("plan.page_bytes(work.pageasu64,bytes)"));
}

/// A page is one step. A 1500-page bitmap at eight steps a turn waited for 187 turns of the
/// service loop, which took three quarters of the call (#620).
#[test]
fn a_turn_maps_enough_pages_for_a_window_bitmap() {
    let source =
        include_str!("../../../components/ntos-executive/src/provider_section_map_work.rs");
    let steps: usize = source
        .split("const STEPS_PER_TURN: usize = ")
        .nth(1)
        .and_then(|rest| rest.split(';').next())
        .expect("the bound of one turn")
        .parse()
        .unwrap();
    assert!((64..=128).contains(&steps), "enough for a bitmap, and root still gets around");
    let redrive = &source[source.find("pub(crate) unsafe fn redrive(").unwrap()..];
    assert!(redrive.contains("for _ in 0..STEPS_PER_TURN {"));
}
