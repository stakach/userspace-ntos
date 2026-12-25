//! #1065: image and data views judge `NtMapViewOfSection`'s arguments by the same rule.

const VIEWS: &str = include_str!("../../../components/ntos-executive/src/exec_section_views.rs");
const IMAGE: &str = include_str!("../../../components/ntos-executive/src/exec_native_image_view.rs");

fn body<'a>(source: &'a str, start: &str) -> &'a str {
    let body = &source[source.find(start).unwrap()..];
    &body[..body.find("\n    }\n").unwrap()]
}

#[test]
fn arguments_are_judged_before_either_kind_of_view() {
    let map = body(VIEWS, "    unsafe fn map_view_of_section(");
    let arguments = map
        .find("admit_map_view_arguments(request.inherit, request.allocation_type)")
        .unwrap();
    assert!(arguments < map.find("self.map_native_image_section_view(").unwrap());
}

#[test]
fn an_image_view_leaves_alignment_to_the_shared_rule() {
    let map = body(IMAGE, "    pub(super) unsafe fn map_native_image_section_view(");
    let admit = map.find("request.space.admit(base, requested_size, offset)?;").unwrap();
    assert!(admit < map.find("plan_image_view_placement(").unwrap());
    assert!(!map.contains("0xffff"), "a second alignment rule");
}
