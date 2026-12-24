//! NtRenameKey is a native contract at the number ntdll issues.

use nt_syscall::{NativeService, NativeServiceTable, UserlandAbiProfile};

#[test]
fn key_rename_routes_at_the_number_ntdll_issues() {
    let service = NativeService::NtRenameKey;
    let table = NativeServiceTable::from_numbers(UserlandAbiProfile::Windows7, &[(service, 200)]);
    assert_eq!(nt_syscall_abi::ssn_of(service.name()), Some(200));
    assert_eq!(table.lookup(200).unwrap().service, service);
    assert_eq!(service.arg_count(), (2, 2));
    assert!(NativeService::ALL.contains(&service));
}
