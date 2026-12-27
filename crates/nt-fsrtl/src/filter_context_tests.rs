use super::*;
use core::ptr::null_mut;

fn context(owner: u64, instance: u64, free: u64) -> FilterContext {
    FilterContext {
        links: ListEntry::UNLINKED,
        owner,
        instance,
        free,
    }
}

fn header(flags2: u8) -> AdvancedFcbHeader {
    AdvancedFcbHeader {
        node: [0x702, 0x200],
        flags: 0,
        fast_io: 0,
        flags2,
        version: 0x10,
        resources: [0; 2],
        sizes: [0; 3],
        fast_mutex: 0xF00,
        contexts: ListEntry::UNLINKED,
    }
}

#[test]
fn only_a_stream_that_supports_contexts_has_them() {
    unsafe {
        let mut plain = header(0);
        assert_eq!(stream(&raw mut plain), Err(STATUS_INVALID_DEVICE_REQUEST));
        assert_eq!(stream(null_mut()), Err(STATUS_INVALID_DEVICE_REQUEST));
        let mut advanced = header(SUPPORTS_FILTER_CONTEXTS | 0x40);
        let expected = &raw mut advanced.contexts;
        assert_eq!(stream(&raw mut advanced), Ok((0xF00, expected)));
    }
}

#[test]
fn owner_and_instance_narrow_a_lookup() {
    unsafe {
        let mut head = ContextHead {
            contexts: ListEntry::UNLINKED,
        };
        let head = &raw mut head;
        ContextHead::initialize(head);
        let list = ContextHead::contexts(head);
        assert_eq!(lookup(list, 0, 0), None);
        let (mut first, mut second, mut third) = (
            context(1, 10, 0xA),
            context(1, 11, 0xB),
            context(2, 10, 0xC),
        );
        let (first, second, third) = (&raw mut first, &raw mut second, &raw mut third);
        for context in [first, second, third] {
            insert(list, context);
        }
        assert_eq!(lookup(list, 0, 0), Some(third), "the newest");
        assert_eq!(lookup(list, 1, 0), Some(second));
        assert_eq!(lookup(list, 1, 10), Some(first));
        assert_eq!(lookup(list, 3, 0), None);
        assert_eq!(remove(list, 1, 0), Some(second));
        assert_eq!(remove(list, 1, 11), None);
        assert_eq!(free_callback(second), 0xB);
        assert!(!ContextHead::is_empty(head));
        assert_eq!(remove(list, 0, 0), Some(third));
        assert_eq!(remove(list, 0, 0), Some(first));
        assert!(ContextHead::is_empty(head));
    }
}
