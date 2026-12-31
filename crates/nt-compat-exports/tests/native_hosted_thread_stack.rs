//! #1480: a WOW64 thread has a 64-bit and a 32-bit stack, each described by its own TEB. Runs the
//! production module over a fake process.

use core::cell::RefCell;
use nt_address_space::copy::MemoryCopyFailure;
use nt_address_space::{VmRegionMap, MEM_COMMIT, MEM_RESERVE, PAGE_GUARD, PAGE_READWRITE};
use std::collections::BTreeMap;

#[path = "../../../components/ntos-executive/src/hosted_thread_stack.rs"]
mod hosted_thread_stack;
use hosted_thread_stack::stack_with;

const NATIVE: usize = 4;
const WOW64: usize = 5;
const BADGE: u64 = 77;
const TEB: u64 = 0x7f62_0000;
const TEB32: u64 = TEB + 0x2000;
const NATIVE_STACK: (u64, u64) = (0x50_0000, 0x54_0000);
const STACK32: (u64, u64) = (0x20_0000, 0x30_0000);
const GUARD: u64 = 0x2f_0000;

thread_local! {
    static MAP: RefCell<Option<&'static VmRegionMap<64>>> = const { RefCell::new(None) };
}

unsafe fn process_vm_region_map(_: usize) -> Option<&'static VmRegionMap<64>> {
    MAP.with_borrow(|map| *map)
}

struct ClientEnvironment {
    peb32: Option<u32>,
}

impl ClientEnvironment {
    unsafe fn of_process(pi: usize) -> Self {
        Self { peb32: (pi == WOW64).then_some(0x7ffd_f000) }
    }
}

#[derive(Default)]
struct ExecNtHandler {
    memory: BTreeMap<u64, u8>,
    reads: usize,
}

impl ExecNtHandler {
    fn put(&mut self, address: u64, bytes: &[u8]) {
        for (index, byte) in bytes.iter().enumerate() {
            self.memory.insert(address + index as u64, *byte);
        }
    }
    fn hosted_thread_user_stack_for_badge(&self, badge: u64, _: usize) -> Option<(u64, u64, ())> {
        (badge == BADGE).then_some((NATIVE_STACK.0, NATIVE_STACK.1, ()))
    }
    fn hosted_thread_teb_for_badge(&self, badge: u64) -> Option<u64> {
        (badge == BADGE).then_some(TEB)
    }
    unsafe fn process_memory_read_status(
        &mut self,
        _: usize,
        address: u64,
        output: &mut [u8],
    ) -> Result<(), u32> {
        self.reads += 1;
        for (index, byte) in output.iter_mut().enumerate() {
            *byte = *self.memory.get(&(address + index as u64)).ok_or(0xC000_0005u32)?;
        }
        Ok(())
    }
    unsafe fn process_memory_write_checked(
        &mut self,
        _: usize,
        address: u64,
        bytes: &[u8],
    ) -> Result<(), MemoryCopyFailure> {
        self.put(address, bytes);
        Ok(())
    }
}

fn world() -> ExecNtHandler {
    let mut map = VmRegionMap::<64>::new(0x1_0000, 0x7fff_0000);
    let mut commit = |base, size, protection| {
        map.allocate(Some(base), size, MEM_RESERVE | MEM_COMMIT, protection).unwrap();
    };
    commit(NATIVE_STACK.0, NATIVE_STACK.1 - NATIVE_STACK.0, PAGE_READWRITE);
    commit(STACK32.0, STACK32.1 - STACK32.0, PAGE_READWRITE);
    map.protect(GUARD, 0x1000, PAGE_READWRITE | PAGE_GUARD).unwrap();
    MAP.set(Some(Box::leak(Box::new(map))));
    let mut handler = ExecNtHandler::default();
    handler.put(TEB + 8, &NATIVE_STACK.1.to_le_bytes());
    handler.put(TEB + 0x10, &NATIVE_STACK.0.to_le_bytes());
    handler.put(TEB32 + 4, &(STACK32.1 as u32).to_le_bytes());
    handler.put(TEB32 + 8, &(GUARD as u32 + 0x1000).to_le_bytes());
    handler.put(TEB32 + 0xe0c, &(STACK32.0 as u32).to_le_bytes());
    handler
}

#[test]
fn a_guard_page_of_the_32_bit_stack_belongs_to_the_32_bit_teb() {
    let mut handler = world();
    unsafe {
        let stack = stack_with(&mut handler, WOW64, BADGE, GUARD).expect("the 32-bit stack");
        assert_eq!((stack.allocation_base, stack.stack_base), STACK32);
        assert_eq!(stack.read_tib(&mut handler, WOW64), Ok((STACK32.1, GUARD + 0x1000)));
        handler.put(TEB32 + 12, &[0xaa; 4]);
        stack.write_limit(&mut handler, WOW64, GUARD).unwrap();
        assert_eq!(stack.read_tib(&mut handler, WOW64), Ok((STACK32.1, GUARD)));
        assert_eq!(handler.memory[&(TEB32 + 12)], 0xaa, "the next field stays");
        assert!(stack_with(&mut handler, NATIVE, BADGE, GUARD).is_none(), "no 32-bit TEB there");
    }
}

#[test]
fn a_page_of_the_64_bit_stack_belongs_to_the_64_bit_teb() {
    let mut handler = world();
    unsafe {
        for pi in [NATIVE, WOW64] {
            let stack = stack_with(&mut handler, pi, BADGE, NATIVE_STACK.0 + 0x1000).unwrap();
            assert_eq!(stack.read_tib(&mut handler, pi), Ok((NATIVE_STACK.1, NATIVE_STACK.0)));
            stack.write_limit(&mut handler, pi, NATIVE_STACK.0 + 0x1000).unwrap();
            assert_eq!(stack.read_tib(&mut handler, pi).unwrap().1, NATIVE_STACK.0 + 0x1000);
            stack.write_limit(&mut handler, pi, NATIVE_STACK.0).unwrap();
        }
    }
}

#[test]
fn other_faults_do_not_read_the_32_bit_teb() {
    let mut handler = world();
    unsafe {
        for page in [STACK32.0 + 0x1000, 0x1234_0000] {
            assert!(stack_with(&mut handler, WOW64, BADGE, page).is_none());
        }
        assert!(stack_with(&mut handler, WOW64, BADGE + 1, GUARD).is_none());
    }
    assert_eq!(handler.reads, 0);
}
