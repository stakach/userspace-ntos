//! A driver may submit its next forward as soon as it has read the last Reply for the previous
//! one, on the same route and with a packet at the same address. The finished row must not
//! refuse it: a refused START stops the device, and refused the boot disk's controller.

const OWNERS: [(&str, &str, &str); 5] = [
    (
        "lower PnP",
        include_str!("../../../components/ntos-executive/src/hosted_lower_pnp_work.rs"),
        "source_work_index(",
    ),
    (
        "lower power",
        include_str!("../../../components/ntos-executive/src/hosted_lower_control_work.rs"),
        "work_index(",
    ),
    (
        "filter FDO",
        include_str!("../../../components/ntos-executive/src/hosted_filter_fdo_work.rs"),
        "work_index(",
    ),
    (
        "start FDO",
        include_str!("../../../components/ntos-executive/src/hosted_start_fdo_work.rs"),
        "work_index(",
    ),
    (
        "query path",
        include_str!("../../../components/ntos-executive/src/hosted_query_path_work.rs"),
        "source_work_index(",
    ),
];

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| panic!("{signature}"));
    let end = source[start..].find("\n}").expect("function end") + start;
    &source[start..end]
}

#[test]
fn every_forward_owner_retires_finished_rows_before_the_duplicate_check() {
    for (name, source, index) in OWNERS {
        let submit = body(source, "pub(super) unsafe fn submit(");
        let retired = submit
            .find("retire_finished_rows(")
            .unwrap_or_else(|| panic!("{name}: submit keeps finished rows"));
        let duplicate = submit.find(index).expect("duplicate check");
        assert!(retired < duplicate, "{name}: retires after the duplicate check");
        assert!(submit[retired..duplicate].contains("work.advance_ack()"), "{name}");
    }
}

#[test]
fn a_row_that_released_its_packet_is_not_that_packets_owner() {
    for (name, source, index) in OWNERS {
        let lookup = body(source, &format!("fn {index}"));
        assert!(lookup.contains("!work.source_released"), "{name}");
    }
}
