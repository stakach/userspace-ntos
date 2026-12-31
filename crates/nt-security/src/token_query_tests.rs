use super::*;
use crate::token_information_class_is_queryable;
use alloc::vec;

#[test]
fn every_served_class_sizes_and_writes_the_same_length() {
    let mut store = TokenStore::new();
    let id = store.insert(AccessToken::system());
    for class in 0..64 {
        let sized = store.encode_information(id, class, 0x5000, &mut []);
        // A primary token has no impersonation level.
        let served = token_information_class_is_queryable(class) && class != 9;
        assert_eq!(sized.is_ok(), served, "class {class}");
        let Ok(sized) = sized else {
            assert_eq!(sized, Err(STATUS_INVALID_INFO_CLASS));
            continue;
        };
        assert!(!sized.written);
        let mut bytes = vec![0xAA; sized.required_length + 4];
        let written = store.encode_information(id, class, 0x5000, &mut bytes).unwrap();
        assert_eq!((written.required_length, written.written), (sized.required_length, true));
        assert_eq!(&bytes[sized.required_length..], &[0xAA; 4], "class {class}");
        let mut short = vec![0xBB; sized.required_length - 1];
        assert!(!store.encode_information(id, class, 0x5000, &mut short).unwrap().written);
        assert!(short.iter().all(|byte| *byte == 0xBB), "class {class}");
    }
}

#[test]
fn pointers_are_the_readers() {
    let mut store = TokenStore::new();
    let id = store.insert(AccessToken::system());
    let system = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    let mut user = [0xCC; 28];
    store.encode_information(id, 1, 0x7000, &mut user).unwrap();
    assert_eq!(user[..8], 0x7010u64.to_le_bytes());
    assert_eq!(user[8..16], [0; 8]);
    assert_eq!(user[16..], system);
    let mut group = [0xCC; 20];
    store.encode_information(id, 5, 0x7000, &mut group).unwrap();
    assert_eq!(group[..8], 0x7008u64.to_le_bytes());
    assert_eq!(group[8..], system);
}

#[test]
fn a_token_that_is_gone_answers_nothing() {
    let mut store = TokenStore::new();
    let id = store.insert(AccessToken::system());
    store.release(id).unwrap();
    assert_eq!(store.encode_information(id, 8, 0, &mut []), Err(STATUS_INVALID_HANDLE));
}
