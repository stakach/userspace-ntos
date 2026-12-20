use nt_user_host::durable_context_lease::DurableContextLeases;

#[derive(Debug)]
struct Bank { primary: u64, secondary: Option<u64> }

#[test]
fn suspended_owner_still_excludes_both_physical_banks() {
    let mut leases = DurableContextLeases::<u64, Bank>::new();
    let reservation = leases.reserve().unwrap();
    let ticket = leases.retain(reservation, 17, Bank {
        primary: 0x1000, secondary: Some(0x2000),
    }).unwrap();
    leases.bind(ticket).unwrap();
    leases.unbind(ticket).unwrap();
    assert!(leases.any_held(|bank| bank.primary == 0x1000));
    assert!(leases.any_held(|bank| bank.secondary == Some(0x2000)));
    assert!(!leases.any_held(|bank| bank.primary == 0x3000));
    leases.retire(ticket).unwrap();
    assert!(!leases.any_held(|bank| bank.primary == 0x1000));
}

#[test]
fn fenced_non_top_selector_still_owns_its_row_without_hiding_other_bindings() {
    let mut leases = DurableContextLeases::<u64, Bank>::new();
    let first = leases.reserve().unwrap();
    let first = leases.retain(first, 17, Bank { primary: 0x1000, secondary: None }).unwrap();
    let second = leases.reserve().unwrap();
    let second = leases.retain(second, 19, Bank { primary: 0x2000, secondary: None }).unwrap();
    leases.bind(first).unwrap();
    leases.bind(second).unwrap();
    assert!(leases.unbind(first).is_err());
    // Ordinary unbind correctly refuses a non-top ticket. Its failed transition cannot
    // also remove that exact ambient selector for a permanent quarantine.
    assert!(leases.find_active(|bank| bank.primary == 0x1000).is_some());
    assert!(leases.find_active(|bank| bank.primary == 0x1000).is_none());
    assert!(leases.any_held(|bank| bank.primary == 0x1000));
    assert_eq!(leases.active_ticket(), Some(second));
    leases.unbind(second).unwrap();
    assert!(leases.active().is_none());
    assert!(leases.get(first).is_some());
}
