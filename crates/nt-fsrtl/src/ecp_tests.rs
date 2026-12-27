use super::*;
use std::boxed::Box;

const A: Guid = Guid([1, 0, 0, 0]);
const B: Guid = Guid([1, 0, 0, 2]);

#[repr(align(16))]
struct Block(#[allow(dead_code)] [u8; HEADER_BYTES + 32]);

fn ecp(kind: Guid, size: u32, cleanup: u64, lookaside: u64) -> *mut u8 {
    let block = Box::into_raw(Box::new(Block([0xAA; HEADER_BYTES + 32]))).cast();
    unsafe { initialize(block, kind, size, cleanup, lookaside) }
}

fn list() -> *mut EcpList {
    let list = Box::into_raw(Box::new(EcpList {
        signature: 0,
        reserved: 0,
        entries: ListEntry::UNLINKED,
    }));
    unsafe { initialize_list(list) };
    list
}

unsafe fn free(context: *mut u8) {
    let released = release(context).unwrap();
    drop(Box::from_raw(released.block.cast::<Block>()));
}

#[test]
fn a_new_context_is_zeroed_and_the_size_cannot_wrap() {
    let context = ecp(A, 24, 0, 0);
    let bytes = unsafe { core::slice::from_raw_parts(context, 32) };
    assert_eq!(bytes[..24], [0; 24]);
    assert_eq!(
        bytes[24..],
        [0xAA; 8],
        "nothing past the context is written"
    );
    assert_eq!(block_bytes(24), Some(HEADER_BYTES as u32 + 24));
    assert_eq!(block_bytes(u32::MAX), None);
    unsafe { free(context) };
}

#[test]
fn a_list_has_one_context_of_each_type() {
    unsafe {
        let (list, a, b, other) = (list(), ecp(A, 8, 0, 0), ecp(B, 16, 0, 0), ecp(A, 4, 0, 0));
        assert_eq!(find(list, &A), Err(STATUS_NOT_FOUND));
        assert_eq!(insert(list, a), Ok(()));
        assert_eq!(
            insert(list, a),
            Err(STATUS_INVALID_PARAMETER),
            "already in this list"
        );
        assert_eq!(
            insert(list, other),
            Err(STATUS_INVALID_PARAMETER),
            "type already present"
        );
        assert_eq!(insert(list, b), Ok(()));
        assert_eq!(find(list, &A), Ok((a, 8)));
        assert_eq!(next(list, core::ptr::null_mut()), Ok((a, 8, A)));
        assert_eq!(next(list, a), Ok((b, 16, B)));
        assert_eq!(next(list, b), Err(STATUS_NOT_FOUND));
        assert_eq!(
            next(list, other),
            Err(STATUS_INVALID_PARAMETER),
            "not a member"
        );
        assert_eq!(release(a), None, "a member cannot be freed");
        assert_eq!(remove(list, &A), Ok((a, 8)));
        assert_eq!(remove(list, &A), Err(STATUS_NOT_FOUND));
        assert_eq!(insert(list, other), Ok(()));
        assert!(!retire_list(list), "it still has members");
        assert_eq!(detach_first(list), Some(b));
        assert_eq!(detach_first(list), Some(other));
        assert_eq!(detach_first(list), None);
        assert!(retire_list(list));
        assert!(
            !is_list(list) && !retire_list(list),
            "the memory is no list any more"
        );
        for context in [a, b, other] {
            free(context);
        }
        drop(Box::from_raw(list));
    }
}

#[test]
fn a_released_context_names_its_cleanup_and_origin_once() {
    unsafe {
        let context = ecp(B, 8, 0x1234, 0x5678);
        let released = release(context).unwrap();
        assert_eq!(
            released,
            Release {
                block: context.sub(HEADER_BYTES),
                context,
                kind: B,
                cleanup: 0x1234,
                lookaside: 0x5678,
            }
        );
        assert_eq!(release(context), None);
        assert_eq!(
            insert(core::ptr::null_mut(), context),
            Err(STATUS_INVALID_PARAMETER)
        );
        drop(Box::from_raw(released.block.cast::<Block>()));
    }
}

#[test]
fn acknowledgement_ends_with_a_reuse_and_the_origin_does_not() {
    unsafe {
        let context = ecp(A, 0, 0, 0);
        assert!(!is_acknowledged(context) && !is_from_user_mode(context));
        acknowledge(context);
        mark_from_user_mode(context);
        assert!(is_acknowledged(context) && is_from_user_mode(context));
        prepare_to_reuse(context);
        assert!(!is_acknowledged(context) && is_from_user_mode(context));
        assert!(!is_acknowledged(core::ptr::null_mut()));
        free(context);
    }
}
