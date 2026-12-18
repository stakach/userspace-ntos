use nt_syscall::{NativeService, NativeServiceTable, UserlandAbiProfile};

/// Named keyed events are reopened through the three-argument native service.
/// The staged ntdll exports this stub, so leaving it outside the dispatcher
/// makes a published object unreachable from another handle table.
#[test]
fn keyed_event_open_routes_at_the_staged_ntdll_service_number() {
    let service = NativeService::NtOpenKeyedEvent;
    assert_eq!(service.name(), "NtOpenKeyedEvent");
    assert_eq!(service.arg_count(), (3, 3));
    assert!(NativeService::ALL.contains(&service));

    let number = nt_syscall_abi::ssn_of("NtOpenKeyedEvent").unwrap();
    let table = NativeServiceTable::from_numbers(
        UserlandAbiProfile::Windows7,
        &[(service, number)],
    );
    assert_eq!(table.lookup(number).map(|entry| entry.service), Some(service));
}
