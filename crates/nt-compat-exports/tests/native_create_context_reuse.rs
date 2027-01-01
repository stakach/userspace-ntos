//! #1533: a driver's component frees a CREATE's security context before the executive sees the
//! CREATE return. The next CREATE may get the same address: it must be accepted, and the address
//! must name it and not the one before. Runs the production module over a pretended pool.

use nt_kernel_abi::security_create_x64::{initial_create_access_state, AccessState, IoSecurityContext};
use nt_kernel_abi::GuestAddr;
use nt_security::source_create_security::{SourceCreateSecurityKey, SourceCreateSecurityTicket};
use nt_security::{AccessToken, TokenId, TokenStore};
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy)]
struct DriverInstance {
    driver_id: u64,
    pml4: u64,
    exec_pool_va: u64,
    hosted_domain_id: u64,
    hosted_domain_cookie: u64,
}

const DRIVER: DriverInstance = DriverInstance {
    driver_id: 1, pml4: 2, exec_pool_va: 3, hosted_domain_id: 4, hosted_domain_cookie: 5,
};
const CONTEXT: u64 = 0x1000;
const ACCESS: u64 = 0x2000;

fn instance_by_driver_id(driver: u64) -> Option<(usize, DriverInstance)> {
    (driver == DRIVER.driver_id).then_some((0, DRIVER))
}

thread_local! {
    /// Every live allocation: its generation and its bytes.
    static POOL: RefCell<HashMap<u64, (u64, Vec<u8>)>> = RefCell::default();
}

mod hosted_source_pool_memory {
    use super::*;
    pub fn live_source(_: DriverInstance) -> bool { true }
    pub struct SourcePoolMemory;
    impl SourcePoolMemory {
        pub unsafe fn new(_: DriverInstance) -> Option<Self> { Some(Self) }
        pub fn allocation_generation(&self, address: u64) -> Option<u64> {
            POOL.with_borrow(|pool| pool.get(&address).map(|block| block.0))
        }
        pub fn read_value<T: Copy>(&self, address: u64) -> Option<T> {
            POOL.with_borrow(|pool| {
                let bytes = &pool.get(&address)?.1;
                assert!(core::mem::size_of::<T>() <= bytes.len());
                Some(unsafe { bytes.as_ptr().cast::<T>().read_unaligned() })
            })
        }
    }
    impl nt_security::ClientMemory for SourcePoolMemory {
        fn read(&self, _: u64, _: &mut [u8]) -> bool { false }
    }
}

mod driver_hosted_token_projection {
    use super::*;
    pub enum SubjectTokenRole {}
    pub struct ProjectedToken;
    pub struct ReservedTokenProjection;
    pub struct RetiringTokenProjection;
    type Owner = nt_security::source_create_security::SourceCreateSecurityOwner;
    pub unsafe fn bind(
        _: ReservedTokenProjection, _: DriverInstance, _: &Owner, _: SourceCreateSecurityTicket,
        _: SourceCreateSecurityKey, _: SubjectTokenRole, _: &mut TokenStore,
    ) -> Result<ProjectedToken, (i32, ReservedTokenProjection)> { unreachable!() }
    pub unsafe fn retire_binding(
        _: DriverInstance, _: DriverInstance, _: &Owner, _: SourceCreateSecurityTicket,
        _: SourceCreateSecurityKey, _: u64, _: &mut TokenStore,
    ) -> Result<RetiringTokenProjection, i32> { unreachable!() }
    pub use retire_binding as abort_unentered_binding;
}

#[allow(dead_code)]
#[path = "../../../components/ntos-executive/src/hosted_source_create_security.rs"]
mod hosted_source_create_security;
use hosted_source_create_security as security;

fn place<T>(address: u64, generation: u64, value: &T) {
    let bytes = unsafe {
        core::slice::from_raw_parts((value as *const T).cast::<u8>(), core::mem::size_of::<T>())
    };
    POOL.with_borrow_mut(|pool| pool.insert(address, (generation, bytes.to_vec())));
}

/// What the driver's component builds for a CREATE, always at the same addresses.
fn build(generation: u64) {
    place(ACCESS, generation, &initial_create_access_state(1));
    place(CONTEXT, generation, &IoSecurityContext {
        security_qos: GuestAddr(0), access_state: GuestAddr(ACCESS),
        desired_access: 1, full_create_options: 0,
    });
}

fn register(irp: u64, token: TokenId, tokens: &mut TokenStore) -> Result<security::SourceSecurityIdentity, u32> {
    unsafe {
        let context = security::live_context(DRIVER, CONTEXT).expect("the context is live");
        let access = security::capture_create_access(DRIVER, CONTEXT)?;
        security::capture(DRIVER, irp, 1, context, token, None, 0, access, tokens)
    }
}

#[test]
fn a_create_may_reuse_the_context_address_of_one_that_just_returned() {
    let mut tokens = TokenStore::new();
    let first_token = tokens.insert(AccessToken::system());
    let second_token = tokens.insert(AccessToken::user(42));
    build(1);
    let first = register(11, first_token, &mut tokens).unwrap();
    assert_eq!(register(12, second_token, &mut tokens), Err(0xc000_0008), "one context, one CREATE");

    // The component freed the first CREATE's context; its return waits for the executive's turn.
    POOL.with_borrow_mut(|pool| pool.clear());
    let named = ACCESS + core::mem::offset_of!(AccessState, subject_security_context) as u64;
    unsafe {
        assert!(security::lookup(DRIVER, CONTEXT).is_none());
        assert!(security::lookup_subject_context(DRIVER, named).is_none());
    }
    build(2);
    let second = register(12, second_token, &mut tokens).expect("the address is free again");
    unsafe {
        assert_eq!(security::lookup(DRIVER, CONTEXT), Some(second));
        assert_eq!(security::lookup_subject_context(DRIVER, named), Some(second));
    }
    assert_eq!(security::subject(DRIVER, second, &tokens).unwrap().primary, second_token);

    for identity in [first, second] {
        assert!(security::mark_terminal(DRIVER, identity));
        security::release(DRIVER, identity, &mut tokens).unwrap();
    }
    assert_eq!(security::row_count(), 0);
}
