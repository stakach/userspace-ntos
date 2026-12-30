use super::*;
use std::alloc::{alloc, dealloc, Layout};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::vec::Vec;

/// Host memory that knows what is still allocated and can refuse from a given call on.
#[derive(Default)]
struct Host {
    live: RefCell<BTreeMap<usize, Layout>>,
    left: Cell<Option<usize>>,
}

unsafe impl DriverMemory for Host {
    unsafe fn allocate(&self, bytes: usize) -> *mut u8 {
        if let Some(left) = self.left.get() {
            if left == 0 {
                return ptr::null_mut();
            }
            self.left.set(Some(left - 1));
        }
        let layout = Layout::from_size_align(bytes.max(1), ALIGNMENT).unwrap();
        let allocation = alloc(layout);
        ptr::write_bytes(allocation, 0xa5, bytes);
        self.live.borrow_mut().insert(allocation as usize, layout);
        allocation
    }
    unsafe fn free(&self, allocation: *mut u8) {
        let layout = self
            .live
            .borrow_mut()
            .remove(&(allocation as usize))
            .expect("a live block");
        dealloc(allocation, layout);
    }
    unsafe fn allocate_mdl(&self, buffer: *mut u8, length: u32) -> *mut Mdl {
        let mdl = self.allocate(size_of::<Mdl>()).cast::<Mdl>();
        if !mdl.is_null() {
            mdl.write(Mdl {
                mapped_system_va: buffer,
                byte_count: length,
                ..Mdl::EMPTY
            });
        }
        mdl
    }
    unsafe fn partial_mdl(&self, source: *mut Mdl, offset: u32, length: u32) -> *mut Mdl {
        assert!(length != 0 && offset + length <= (*source).byte_count);
        self.allocate_mdl((*source).mapped_system_va.add(offset as usize), length)
    }
    unsafe fn free_mdl(&self, mdl: *mut Mdl) {
        self.free(mdl.cast());
    }
    unsafe fn system_address(&self, mdl: *mut Mdl) -> *mut u8 {
        (*mdl).mapped_system_va
    }
}

impl Host {
    fn live(&self) -> usize {
        self.live.borrow().len()
    }
    /// A chain of one MDL for each piece.
    unsafe fn chain(&self, pieces: &mut [Vec<u8>]) -> *mut Mdl {
        let mut next = ptr::null_mut();
        for piece in pieces.iter_mut().rev() {
            let mdl = self.allocate_mdl(piece.as_mut_ptr(), piece.len() as u32);
            (*mdl).next = next;
            next = mdl;
        }
        next
    }
    unsafe fn free_chain(&self, mut mdl: *mut Mdl) {
        while !mdl.is_null() {
            let next = (*mdl).next;
            self.free_mdl(mdl);
            mdl = next;
        }
    }
    unsafe fn pool(&self, context_size: u16, buffer: bool, data_size: u32) -> *mut u8 {
        allocate_list_pool(self, &parameters(context_size, buffer, data_size))
    }
    unsafe fn read(&self, buffer: *mut NetBuffer) -> Vec<u8> {
        let length = (*buffer).data_length as usize;
        let mut storage = vec![0; length];
        let data = data_buffer(self, buffer, length as u32, storage.as_mut_ptr(), 1, 0);
        assert!(!data.is_null());
        core::slice::from_raw_parts(data, length).to_vec()
    }
}

fn parameters(context_size: u16, buffer: bool, data_size: u32) -> ListPoolParameters {
    ListPoolParameters {
        header_type: 0x80,
        header_revision: 1,
        header_size: 16,
        protocol_id: 6,
        allocate_net_buffer: u8::from(buffer),
        context_size,
        pool_tag: 0,
        data_size,
    }
}

fn pieces() -> [Vec<u8>; 3] {
    [b"head".to_vec(), b"er".to_vec(), b"payload".to_vec()]
}

#[test]
fn a_freed_pool_leaves_nothing_and_is_no_pool() {
    let host = Host::default();
    unsafe {
        let pool = host.pool(0, true, 0);
        assert_eq!(host.live(), 1);
        free_list_pool(&host, pool);
        assert_eq!(host.live(), 0);
        free_list_pool(&host, ptr::null_mut());
        let mut other = [0u64; 8];
        free_list_pool(&host, other.as_mut_ptr().cast());
    }
}

#[test]
fn a_pool_accepts_only_what_the_wdk_allows() {
    let host = Host::default();
    let good = parameters(32, true, 0);
    let refused = [
        ListPoolParameters {
            header_type: 1,
            ..good
        },
        ListPoolParameters {
            header_revision: 3,
            ..good
        },
        ListPoolParameters {
            header_size: 12,
            ..good
        },
        ListPoolParameters {
            context_size: 8,
            ..good
        },
        ListPoolParameters {
            allocate_net_buffer: 0,
            data_size: 1,
            ..good
        },
    ];
    unsafe {
        for bad in &refused {
            assert!(allocate_list_pool(&host, bad).is_null());
        }
        assert!(allocate_list_pool(&host, ptr::null()).is_null());
        assert_eq!(host.live(), 0);
        assert!(!allocate_list_pool(&host, &good).is_null());
    }
}

#[test]
fn a_list_describes_the_callers_chain_and_leaves_it_alone() {
    let host = Host::default();
    let mut pieces = pieces();
    unsafe {
        let chain = host.chain(&mut pieces);
        let pool = host.pool(0, true, 0);
        let before = host.live();
        let list = allocate_buffer_and_list(&host, pool, 0, 0, chain, 5, 4);
        let buffer = (*list).first_net_buffer;
        assert_eq!((*buffer).current_mdl, (*chain).next);
        assert_eq!(
            ((*buffer).current_mdl_offset, (*buffer).data_offset),
            (1, 5)
        );
        assert_eq!(host.read(buffer), b"rpay");
        assert_eq!((*list).info[layout::INFO_PROTOCOL_ID] as usize, 6);
        assert_eq!((*list).ndis_pool_handle, pool);
        assert!((*list).context.is_null() && (*list).parent.is_null());
        free_list(&host, list);
        assert_eq!(host.live(), before);

        // More than the chain holds, no chain at all, and a pool that brings its own data.
        assert!(allocate_buffer_and_list(&host, pool, 0, 0, chain, 5, 9).is_null());
        assert!(allocate_buffer_and_list(&host, pool, 0, 0, chain, 0, 1 << 32).is_null());
        assert!(allocate_buffer_and_list(&host, pool, 0, 0, ptr::null_mut(), 0, 1).is_null());
        assert!(
            allocate_buffer_and_list(&host, host.pool(0, true, 8), 0, 0, chain, 0, 1).is_null()
        );
        assert!(
            allocate_buffer_and_list(&host, host.pool(0, false, 0), 0, 0, chain, 0, 1).is_null()
        );
    }
}

#[test]
fn context_space_comes_from_the_pool_and_then_from_a_block_of_its_own() {
    let host = Host::default();
    unsafe {
        let pool = host.pool(32, true, 0);
        let before = host.live();
        for (size, back_fill, expected) in [
            (0, 0, (32, 32)),
            (16, 0, (32, 16)),
            (32, 0, (32, 0)),
            (48, 16, (64, 16)),
        ] {
            let list =
                allocate_buffer_and_list(&host, pool, size, back_fill, ptr::null_mut(), 0, 0);
            let context = &*(*list).context;
            assert_eq!((context.size, context.offset), expected);
            assert_eq!(context.next.is_null(), size <= 32);
            free_list(&host, list);
            assert_eq!(host.live(), before);
        }
        assert!(allocate_buffer_and_list(&host, pool, 8, 0, ptr::null_mut(), 0, 0).is_null());
        assert!(allocate_buffer_and_list(&host, pool, 0xfff0, 16, ptr::null_mut(), 0, 0).is_null());
    }
}

#[test]
fn data_is_returned_in_place_only_when_it_is_whole_and_aligned() {
    let host = Host::default();
    let mut pieces = pieces();
    unsafe {
        let chain = host.chain(&mut pieces);
        let list = allocate_buffer_and_list(&host, host.pool(0, true, 0), 0, 0, chain, 0, 13);
        let buffer = (*list).first_net_buffer;
        let mut storage = [0u8; 16];
        let get = |needed, storage, multiple, offset| {
            data_buffer(&host, buffer, needed, storage, multiple, offset)
        };
        let start = (*chain).mapped_system_va;
        assert_eq!(get(4, ptr::null_mut(), 1, 0), start);
        assert!(get(5, ptr::null_mut(), 1, 0).is_null());
        assert_eq!(get(13, storage.as_mut_ptr(), 1, 0), storage.as_mut_ptr());
        assert_eq!(&storage[..13], b"headerpayload");
        assert!(get(14, storage.as_mut_ptr(), 1, 0).is_null());
        assert!(get(0, storage.as_mut_ptr(), 1, 0).is_null());
        assert!(get(4, storage.as_mut_ptr(), 3, 0).is_null());
        let misaligned = (start as usize as u32 + 1) & 1;
        assert!(get(4, ptr::null_mut(), 2, misaligned).is_null());
        assert_eq!(
            get(4, storage.as_mut_ptr(), 2, misaligned),
            storage.as_mut_ptr()
        );
    }
}

#[test]
fn advancing_and_retreating_inside_the_chain_moves_only_the_view() {
    let host = Host::default();
    let mut pieces = pieces();
    unsafe {
        let chain = host.chain(&mut pieces);
        let list = allocate_buffer_and_list(&host, host.pool(0, true, 0), 0, 0, chain, 0, 13);
        let buffer = (*list).first_net_buffer;
        let live = host.live();
        advance(&host, buffer, 7, true, None);
        assert_eq!(host.read(buffer), b"ayload");
        assert_eq!((*buffer).mdl_chain, chain);
        advance(&host, buffer, 7, false, None);
        assert_eq!(
            (*buffer).data_length,
            6,
            "more than there is changes nothing"
        );
        assert_eq!(retreat(&host, buffer, 5, 0, None), NDIS_STATUS_SUCCESS);
        assert_eq!(host.read(buffer), b"aderpayload");
        advance(&host, buffer, 12, false, None);
        assert_eq!(
            (*buffer).data_length,
            11,
            "more than there is changes nothing"
        );
        assert_eq!(host.live(), live);
    }
}

#[test]
fn a_retreat_past_the_chain_adds_an_mdl_that_an_advance_takes_away() {
    let host = Host::default();
    let mut pieces = pieces();
    unsafe {
        let chain = host.chain(&mut pieces);
        let list = allocate_buffer_and_list(&host, host.pool(0, true, 0), 0, 0, chain, 2, 11);
        let buffer = (*list).first_net_buffer;
        let live = host.live();
        assert_eq!(retreat(&host, buffer, 6, 8, None), NDIS_STATUS_SUCCESS);
        let added = (*buffer).mdl_chain;
        assert_eq!(((*added).byte_count, (*added).next), (12, chain));
        assert_eq!(((*buffer).data_offset, (*buffer).data_length), (8, 17));
        ptr::copy_nonoverlapping(b"new:".as_ptr(), (*added).mapped_system_va.add(8), 4);
        assert_eq!(host.read(buffer), b"new:headerpayload");

        advance(&host, buffer, 6, true, None);
        assert_eq!((*buffer).mdl_chain, chain);
        assert_eq!(((*buffer).data_offset, (*buffer).data_length), (2, 11));
        assert_eq!(host.read(buffer), b"aderpayload");
        assert_eq!(host.live(), live);
        assert_eq!(
            retreat(&host, buffer, u32::MAX, 0, None),
            NDIS_STATUS_FAILURE
        );
    }
}

#[test]
fn a_callers_own_mdl_goes_back_to_the_caller() {
    let host = Host::default();
    let mut pieces = pieces();
    let mut room = [0u8; 32];
    unsafe {
        let chain = host.chain(&mut pieces);
        let list = allocate_buffer_and_list(&host, host.pool(0, true, 0), 0, 0, chain, 0, 13);
        let buffer = (*list).first_net_buffer;
        let live = host.live();
        let base = room.as_mut_ptr();
        let allocate = |size: &mut u32| {
            *size = 32;
            host.allocate_mdl(base, 32)
        };
        assert_eq!(
            retreat(&host, buffer, 4, 0, Some(&allocate)),
            NDIS_STATUS_SUCCESS
        );
        assert_eq!((*buffer).data_offset, 28);
        advance(&host, buffer, 4, true, None);
        assert_ne!((*buffer).mdl_chain, chain, "only the caller can free it");
        assert_eq!((*buffer).data_offset, 32);
        assert_eq!(retreat(&host, buffer, 4, 0, None), NDIS_STATUS_SUCCESS);
        let freed = Cell::new(0);
        let free = |mdl| {
            freed.set(freed.get() + 1);
            host.free_mdl(mdl);
        };
        advance(&host, buffer, 4, true, Some(&free));
        assert_eq!(
            (freed.get(), (*buffer).mdl_chain, (*buffer).data_offset),
            (1, chain, 0)
        );
        assert_eq!(host.live(), live);

        let none = |_: &mut u32| ptr::null_mut();
        assert_eq!(
            retreat(&host, buffer, 4, 0, Some(&none)),
            NDIS_STATUS_RESOURCES
        );
        assert_eq!(host.live(), live);
    }
}

#[test]
fn a_clone_shares_the_data_but_not_the_mdls() {
    let host = Host::default();
    let mut pieces = pieces();
    unsafe {
        let chain = host.chain(&mut pieces);
        let pool = host.pool(16, true, 0);
        let list = allocate_buffer_and_list(&host, pool, 0, 0, chain, 3, 8);
        (*list).source_handle = 0x77 as *mut u8;
        (*list).info[layout::INFO_CORRELATION_ID] = 0x99 as *mut u8;
        let live = host.live();
        for (list_pool, flags) in [
            (pool, 0),
            (ptr::null_mut(), 0),
            (pool, CLONE_USE_ORIGINAL_MDLS),
        ] {
            let clone = allocate_clone(&host, list, list_pool, ptr::null_mut(), flags);
            let buffer = (*clone).first_net_buffer;
            assert_eq!(host.read(buffer), b"derpaylo");
            assert_eq!((*buffer).mdl_chain == chain, flags != 0);
            assert_eq!((*buffer).data_offset, if flags != 0 { 3 } else { 0 });
            assert!((*buffer).next.is_null() && (*clone).context.is_null());
            assert!((*clone).parent.is_null());
            assert_eq!((*clone).source_handle as usize, 0x77);
            assert_eq!((*clone).info[layout::INFO_CORRELATION_ID] as usize, 0x99);
            // Each list has one call that frees it.
            let held = host.live();
            free_list(&host, clone);
            free_clone(&host, list);
            assert_eq!(host.live(), held);
            free_clone(&host, clone);
            assert_eq!(host.live(), live);
        }
        assert!(allocate_clone(&host, list, pool, ptr::null_mut(), 4).is_null());
        assert!(allocate_clone(&host, list, pool, 8 as *mut u8, 0).is_null());
        host.free_chain(chain);
    }
}

#[test]
fn a_clone_has_a_buffer_for_each_of_the_originals_and_one_for_none() {
    let host = Host::default();
    let mut first = pieces();
    let mut second = [b"next".to_vec()];
    unsafe {
        let pool = host.pool(0, true, 0);
        let one = allocate_buffer_and_list(&host, pool, 0, 0, host.chain(&mut first), 0, 13);
        let two = allocate_buffer_and_list(&host, pool, 0, 0, host.chain(&mut second), 1, 3);
        (*(*one).first_net_buffer).next = (*two).first_net_buffer;
        let clone = allocate_clone(&host, one, ptr::null_mut(), ptr::null_mut(), 0);
        let buffer = (*clone).first_net_buffer;
        assert_eq!(host.read(buffer), b"headerpayload");
        assert_eq!(host.read((*buffer).next), b"ext");
        assert!((*(*buffer).next).next.is_null());
        free_clone(&host, clone);

        (*two).first_net_buffer = ptr::null_mut();
        let empty = allocate_clone(&host, two, ptr::null_mut(), ptr::null_mut(), 0);
        assert_eq!((*(*empty).first_net_buffer).data_length, 0);
        assert!((*(*empty).first_net_buffer).mdl_chain.is_null());
    }
}

#[test]
fn running_out_of_memory_at_any_point_leaks_nothing() {
    let host = Host::default();
    let mut pieces = pieces();
    unsafe {
        let chain = host.chain(&mut pieces);
        let pool = host.pool(16, true, 0);
        let list = allocate_buffer_and_list(&host, pool, 0, 0, chain, 0, 13);
        let buffer = (*list).first_net_buffer;
        let live = host.live();
        for allowed in 0..5 {
            host.left.set(Some(allowed));
            assert!(allocate_clone(&host, list, pool, ptr::null_mut(), 0).is_null());
            assert_eq!(host.live(), live, "clone after {allowed}");
        }
        for allowed in 0..2 {
            host.left.set(Some(allowed));
            assert!(allocate_buffer_and_list(&host, pool, 32, 0, chain, 0, 13).is_null());
            assert_eq!(host.live(), live, "list after {allowed}");
        }
        for allowed in 0..3 {
            host.left.set(Some(allowed));
            assert_eq!(retreat(&host, buffer, 4, 0, None), NDIS_STATUS_RESOURCES);
            assert_eq!(host.live(), live, "retreat after {allowed}");
        }
        assert_eq!(host.read(buffer), b"headerpayload");
    }
}
