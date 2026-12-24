//! Object comparison and timer resolution are native contracts at the numbers ntdll issues.

use nt_syscall::{NativeService, NativeServiceTable, UserlandAbiProfile};

#[test]
fn object_comparison_and_timer_resolution_route_at_the_numbers_ntdll_issues() {
    let services = [
        (NativeService::NtCompareObjects, 0x301, 2),
        (NativeService::NtSetTimerResolution, 254, 3),
        (NativeService::NtQueryTimerResolution, 0x477, 3),
    ];
    let pairs = services.map(|(service, number, _)| (service, number));
    let table = NativeServiceTable::from_numbers(UserlandAbiProfile::Windows7, &pairs);
    for (service, number, arguments) in services {
        assert_eq!(nt_syscall_abi::ssn_of(service.name()), Some(number));
        assert_eq!(table.lookup(number).unwrap().service, service);
        assert_eq!(service.arg_count(), (arguments, arguments));
        assert!(NativeService::ALL.contains(&service));
    }
}
