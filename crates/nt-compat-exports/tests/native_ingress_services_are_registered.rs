//! A service that the native ingress handles by number is reached only if the service table has
//! that number: the dispatcher answers any other call with STATUS_INVALID_SYSTEM_SERVICE first.

use std::collections::BTreeSet;

fn service_numbers(source: &str) -> BTreeSet<&str> {
    source
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|word| word.starts_with("SSN_NT_"))
        .collect()
}

#[test]
fn every_service_the_native_ingress_names_is_in_the_service_table() {
    let ingress = include_str!("../../../components/ntos-executive/src/executor/syscall_nt.rs");
    let main = include_str!("../../../components/ntos-executive/src/main.rs");
    let registered: BTreeSet<&str> = main
        .split("NativeService::Nt")
        .skip(1)
        .filter_map(|row| row.split_once(')'))
        .flat_map(|(row, _)| service_numbers(row))
        .collect();
    let named = service_numbers(ingress);
    assert!(named.contains("SSN_NT_LOCK_VM") && registered.contains("SSN_NT_LOCK_VM"));
    let missing: Vec<_> = named.difference(&registered).collect();
    assert!(missing.is_empty(), "not in the service table: {missing:?}");
}
