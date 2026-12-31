//! `SeQueryInformationToken`: a driver gets pool memory with what root says about its token.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;

const STATUS_SUCCESS: i32 = 0;
const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xC000_009Au32 as i32;
const STATUS_INVALID_INFO_CLASS: i32 = 0xC000_0003u32 as i32;
const TOKEN: u64 = 0x1000;

thread_local! {
    static POOL: RefCell<HashMap<u64, Box<[u64]>>> = RefCell::default();
    static LENGTH: Cell<u32> = const { Cell::new(0) };
    static NO_MEMORY: Cell<bool> = const { Cell::new(false) };
}

unsafe fn pool_alloc(bytes: u64) -> u64 {
    if NO_MEMORY.get() {
        return 0;
    }
    let block = vec![0xA5A5_A5A5_A5A5_A5A5u64; bytes.div_ceil(8) as usize].into_boxed_slice();
    let address = block.as_ptr() as u64;
    POOL.with_borrow_mut(|pool| pool.insert(address, block));
    address
}

extern "C" fn s_ex_free_pool(address: u64) {
    assert!(POOL.with_borrow_mut(|pool| pool.remove(&address)).is_some());
}

mod hosted_driver_client_security {
    pub const TOKEN_INFORMATION: u64 = 10;
    /// Root: the class and the length stand in the block, and the answer takes their place.
    pub fn ask(op: u64, token: u64, block: u64) -> (i32, u64, u64) {
        assert_eq!((op, token), (TOKEN_INFORMATION, super::TOKEN));
        let [class, length] = unsafe { (block as *const [u32; 2]).read() };
        if class == 99 {
            return (super::STATUS_INVALID_INFO_CLASS, 0, 0);
        }
        let need = super::LENGTH.get();
        if need > length {
            // The token changes while the driver gets more memory.
            super::LENGTH.set(need.min(200));
            return (0, u64::from(need), 0);
        }
        unsafe { (block as *mut u8).write_bytes(class as u8, need as usize) };
        (0, u64::from(need), 1)
    }
}

#[path = "../../../components/ntos-executive/src/hosted_driver_token_query.rs"]
mod query;

fn call(class: u32, need: u32, output: &mut u64) -> i32 {
    LENGTH.set(need);
    unsafe { query::query(TOKEN, class, output) }
}

fn blocks() -> usize {
    POOL.with_borrow(HashMap::len)
}

#[test]
fn the_answer_is_one_pool_block_that_the_caller_frees() {
    for need in [4, 28, 3000] {
        let mut output = 0;
        assert_eq!(call(2, need, &mut output), STATUS_SUCCESS);
        assert_eq!(blocks(), 1, "memory that was too small is given back");
        let bytes = unsafe { std::slice::from_raw_parts(output as *const u8, LENGTH.get() as usize) };
        assert!(bytes.iter().all(|byte| *byte == 2));
        s_ex_free_pool(output);
    }
}

#[test]
fn a_session_id_is_the_answer_itself() {
    let mut output = 0x1111_1111_0000_0000;
    assert_eq!(call(12, 4, &mut output), STATUS_SUCCESS);
    assert_eq!(output, 0x1111_1111_0C0C_0C0C, "a ULONG is written");
    assert_eq!(blocks(), 0);
}

#[test]
fn a_refusal_leaves_no_memory_behind() {
    let mut output = 7;
    assert_eq!(call(99, 4, &mut output), STATUS_INVALID_INFO_CLASS);
    assert_eq!((output, blocks()), (7, 0));
    NO_MEMORY.set(true);
    assert_eq!(call(2, 4, &mut output), STATUS_INSUFFICIENT_RESOURCES);
    assert_eq!(output, 7);
}

/// The pointers in the answer are the driver's own, and the token is one that it holds.
#[test]
fn root_encodes_for_the_drivers_address() {
    const ROOT: &str =
        include_str!("../../../components/ntos-executive/src/hosted_driver_client_security.rs");
    let root = ROOT.split_once("fn token_information(").unwrap().1.split_once("\n}\n").unwrap().0;
    assert!(root.contains("driver_hosted_token_projection::token_id(provider, token, tokens)"));
    assert!(root.contains("tokens.encode_information(id, class, block, output)"));
}
