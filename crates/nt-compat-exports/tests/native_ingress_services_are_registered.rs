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

/// Services named by the patterns of a `match`: `NativeService::A | NativeService::B =>`.
fn matched_services(source: &str) -> BTreeSet<String> {
    let code: String =
        source.lines().map(|line| line.split("//").next().unwrap().to_owned() + "\n").collect();
    let mut services = BTreeSet::new();
    for before_arrow in code.split("=>") {
        // The pattern is the last item before the arrow.
        let pattern = before_arrow.rsplit([',', '{', '}', ';']).next().unwrap();
        for name in pattern.split('|').filter_map(|part| part.trim().strip_prefix("NativeService::")) {
            services.insert(name.split_whitespace().next().unwrap().to_owned());
        }
    }
    services
}

#[test]
fn every_service_the_handler_implements_is_in_the_service_table() {
    let handler = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
    let main = include_str!("../../../components/ntos-executive/src/main.rs");
    let table = main.split_once("fn build_nt_table()").unwrap().1.split_once("\n}\n").unwrap().0;
    let registered: BTreeSet<&str> = table
        .split("NativeService::")
        .skip(1)
        .filter_map(|row| row.split_once(','))
        .map(|(name, _)| name)
        .collect();
    let mut handled = matched_services(handler);
    // `NativeIngressRoute::select` routes this one by number, before the table is asked.
    assert!(handled.remove("NtGetCurrentProcessorNumber"));
    assert!(handled.len() > 200, "{}", handled.len());
    assert!(handled.contains("NtCreateThread"));
    let missing: Vec<_> = handled.iter().filter(|name| !registered.contains(name.as_str())).collect();
    assert!(missing.is_empty(), "not in the service table: {missing:?}");
}
