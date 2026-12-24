//! NtAllocateVirtualMemoryEx is a native contract at the number ntdll issues.

use nt_syscall::{NativeService, NativeServiceTable, UserlandAbiProfile};

#[test]
fn extended_allocation_routes_at_the_number_ntdll_issues() {
    let service = NativeService::NtAllocateVirtualMemoryEx;
    let table = NativeServiceTable::from_numbers(UserlandAbiProfile::Windows7, &[(service, 0x409)]);
    assert_eq!(nt_syscall_abi::ssn_of(service.name()), Some(0x409));
    assert_eq!(table.lookup(0x409).unwrap().service, service);
    assert_eq!(service.arg_count(), (7, 7));
    assert!(NativeService::ALL.contains(&service));
}
