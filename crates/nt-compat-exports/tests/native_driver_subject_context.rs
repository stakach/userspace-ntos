//! The tokens in the access state of a CREATE. Root makes the access state without them; a driver
//! that wants to read them locks the subject context first, and so gets them.

use std::cell::{Cell, RefCell};
use nt_kernel_abi::{security_create_x64::SecuritySubjectContext, GuestAddr};

const STATUS_SUCCESS: i32 = 0;
const PRIMARY: u64 = 0x1000;
const CLIENT: u64 = 0x2000;

thread_local! {
    static ASKED: RefCell<Vec<(u64, u64)>> = const { RefCell::new(Vec::new()) };
    static RELEASED: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    static CLIENT_FAILS: Cell<bool> = const { Cell::new(false) };
    static UNKNOWN: Cell<bool> = const { Cell::new(false) };
}

mod hosted_driver_client_security {
    pub const SUBJECT_CLIENT: u64 = 5;
    pub const SUBJECT_PRIMARY: u64 = 6;
    pub fn ask(op: u64, value: u64, options: u64) -> (i32, u64, u64) {
        assert_eq!(options, 0);
        super::ASKED.with_borrow_mut(|asked| asked.push((op, value)));
        match op {
            _ if super::UNKNOWN.get() => (-1, 0, 0),
            SUBJECT_PRIMARY => (0, super::PRIMARY, 148),
            SUBJECT_CLIENT if super::CLIENT_FAILS.get() => (-1, 0, 0),
            SUBJECT_CLIENT => (0, super::CLIENT, 2),
            _ => unreachable!(),
        }
    }
}

extern "C" fn s_ps_dereference_primary_token(token: u64) {
    RELEASED.with_borrow_mut(|released| released.push(token));
}

#[path = "../../../components/ntos-executive/src/hosted_driver_subject_context.rs"]
mod subject;

fn address(context: &mut SecuritySubjectContext) -> u64 {
    std::ptr::from_mut(context) as u64
}

#[test]
fn a_lock_brings_the_tokens_of_the_create_once() {
    let mut context = SecuritySubjectContext::default();
    let at = address(&mut context);
    unsafe { subject::fill_if_empty(at) };
    assert_eq!(ASKED.take(), [(6, at), (5, at)], "root finds the CREATE by the context's address");
    assert_eq!((context.primary_token.0, context.client_token.0), (PRIMARY, CLIENT));
    assert_eq!((context.impersonation_level, context.process_audit_id.0), (2, 148));

    // fastfat.sys puts a filtered token there. Another lock leaves it.
    context.client_token = GuestAddr(0x3000);
    unsafe { subject::fill_if_empty(address(&mut context)) };
    assert_eq!(context.client_token.0, 0x3000);
    assert!(ASKED.take().is_empty());

    unsafe { subject::release(address(&mut context)) };
    assert_eq!(RELEASED.take(), [0x3000, PRIMARY]);
    assert!(!context.names_token());
}

#[test]
fn a_subject_is_never_the_process_when_its_client_is_missing() {
    CLIENT_FAILS.set(true);
    let mut context = SecuritySubjectContext::default();
    unsafe { subject::fill_if_empty(address(&mut context)) };
    assert_eq!(context, SecuritySubjectContext::default());
    assert_eq!(RELEASED.take(), [PRIMARY]);
}

#[test]
fn a_context_that_root_does_not_know_stays_as_it_is() {
    UNKNOWN.set(true);
    let mut context = SecuritySubjectContext::default();
    unsafe { subject::fill_if_empty(address(&mut context)) };
    assert_eq!(context, SecuritySubjectContext::default());
}

#[test]
fn a_capture_asks_for_the_calling_thread() {
    let mut context = SecuritySubjectContext::default();
    unsafe { subject::capture(address(&mut context)) };
    assert_eq!(ASKED.take(), [(6, 0), (5, 0)]);
    assert_eq!(context.primary_token.0, PRIMARY);
}

#[test]
fn checks_use_the_tokens_that_the_context_names() {
    const CHECK: &str = include_str!("../../../components/ntos-executive/src/hosted_driver_object_security.rs");
    const PRIMARY_TOKEN: &str = include_str!("../../../components/ntos-executive/src/hosted_primary_token.rs");
    let decide = CHECK.split_once("unsafe fn decide(").unwrap().1.split_once("\n}\n").unwrap().0;
    let named = decide.find("SecuritySubjectContext::names_token").expect("the context's own tokens");
    assert!(named < decide.find("lookup_subject_context(").unwrap());
    // A CREATE's tokens go with the CREATE, so giving one back must not end the driver.
    let release = PRIMARY_TOKEN.split_once("fn dereference(").unwrap().1.split_once("\n}\n").unwrap().0;
    assert!(release.find("holds_for_create(").expect("a CREATE's token")
        < release.find("retire_primary(").unwrap());
}
