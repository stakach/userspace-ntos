//! A registry write ahead of the storage relation finishes on the relation's hidden route (#1110).

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const BLOCK: &str = include_str!("../../../components/ntos-executive/src/mounted_native_block.rs");

fn function<'a>(source: &'a str, start: &str) -> &'a str {
    let tail = &source[source.find(start).expect("function start")..];
    &tail[..tail.find("\n}\n").expect("function end") + 2]
}

#[test]
fn the_relation_lends_its_route_only_while_it_waits_for_another_registry_owner() {
    let waits = function(LAUNCH, "unsafe fn storage_relation_waits_for_registry(");
    assert!(waits.contains("retained_native_storage_relation_publication_mut()"));
    assert!(waits.contains("HostedRelationPublicationPhase::Begin")
        && waits.contains("HostedRelationPublicationPhase::Admit"));

    let route = function(LAUNCH, "unsafe fn registry_storage_route(");
    assert!(route.contains("storage_relation_waits_for_registry()"));
    assert!(route.contains("retained_native_storage_wal_scsi_authority(route)"),
        "a hidden route needs the relation's exact SCSI authority");
}

#[test]
fn every_registry_storage_service_uses_the_lent_route() {
    for service in ["unsafe fn service_registry_exact(",
        "pub(super) unsafe fn background_holder_ready(",
        "pub(super) unsafe fn service_background_holder("] {
        let body = function(BLOCK, service);
        assert!(body.contains("registry_storage_route()"), "{service}");
        assert!(!body.contains("native_disk_relation::native_storage_route()"), "{service}");
    }
    let outer = function(BLOCK, "unsafe fn service_entered()");
    let hidden = &outer[outer.find("retained_native_storage_recheck_route()").unwrap()..];
    let own = hidden.find("native_storage_relation_recheck_id()").expect("own recheck first");
    let lent = hidden.find("claim_next_native_snapshot_io()").expect("then any registry owner");
    assert!(own < lent && hidden.contains("storage_relation_waits_for_registry()"));
    assert!(!hidden.contains("next_claim()"), "mounted file sectors stay behind publication");
}
