//! `NtCreateLowBoxToken` contracts, after LiberNT's `ntos_se/SeLowBoxToken.c`.

use alloc::vec;
use alloc::vec::Vec;

use crate::create_token::{SE_GROUP_ENABLED, SE_GROUP_USE_FOR_DENY_ONLY};
use crate::*;

const EVERYTHING: u32 = 0x001f_0001;
const MAPPING: GenericMapping = GenericMapping {
    generic_read: 0x0002_0001,
    generic_write: 0x0002_0000,
    generic_execute: 0x0010_0000,
    generic_all: EVERYTHING,
};

fn package(last: u32) -> Sid {
    Sid::new(15, &[2, 1, 2, 3, 4, 5, 6, last])
}

fn capability(attributes: u32) -> TokenGroup {
    TokenGroup::from_native_attributes(Sid::new(15, &[3, 1]), attributes)
}

fn low_box(store: &mut TokenStore, package: Sid, capabilities: Vec<TokenGroup>) -> TokenId {
    let source = store.insert(AccessToken::user(7));
    let (token, _) = store.create_low_box(source, package, capabilities).unwrap();
    store.release(source).unwrap();
    token
}

/// Whether `token` may have right 1 of an object that lets in `sids`.
fn admits(token: &AccessToken, owner: Sid, sids: &[Sid]) -> bool {
    let sd = SecurityDescriptor {
        owner: Some(owner),
        dacl: Some(Acl {
            aces: sids.iter().map(|sid| Ace::allow(sid.clone(), 1)).collect(),
        }),
        ..Default::default()
    };
    access_check(&sd, token, 1, &MAPPING, ProcessorMode::UserMode).status == 0
}

#[test]
fn only_package_sids_name_a_package() {
    assert_eq!(check_package_sid(&package(7)), Ok(()));
    let child = Sid::new(15, &[2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    assert_eq!(check_package_sid(&child), Ok(()));
    for sid in [
        Sid::everyone(),
        Sid::new(15, &[]),
        Sid::new(15, &[3, 1, 2, 3, 4, 5, 6, 7]),
    ] {
        assert_eq!(check_package_sid(&sid), Err(STATUS_INVALID_PARAMETER));
    }
    assert_eq!(
        check_package_sid(&Sid::all_application_packages()),
        Err(STATUS_INVALID_PACKAGE_SID_LENGTH)
    );
}

#[test]
fn a_package_token_is_a_low_copy_whose_objects_the_package_may_use() {
    let mut store = TokenStore::new();
    let mut original = AccessToken::user(7);
    let old = NativeAcl::with_allow_ace(None, 1, &Sid::local_system()).unwrap();
    original.default_dacl = Some(old.clone());
    let source = store.insert(original.clone());
    let (created, _) = store.create_low_box(source, package(7), vec![]).unwrap();

    assert_eq!(store.get(source), Some(&original));
    let token = store.get(created).unwrap();
    assert_eq!(token.token_type, original.token_type);
    assert_eq!(token.integrity_level, Some(0x1000));
    let dacl = token.default_dacl.as_ref().unwrap().as_bytes();
    assert_eq!(u16::from_le_bytes([dacl[4], dacl[5]]), 2);
    assert_eq!(dacl[8..old.as_bytes().len()], old.as_bytes()[8..]);
    let ace = &dacl[old.as_bytes().len()..];
    assert_eq!(ace[4..8], 0x1000_0000u32.to_le_bytes());
    assert_eq!(Sid::from_native_bytes(&ace[8..]), Ok(package(7)));
}

#[test]
fn a_default_dacl_that_cannot_grow_makes_no_token() {
    let mut store = TokenStore::new();
    let mut token = AccessToken::user(7);
    let mut full = vec![0u8; 0xfffc];
    full[..4].copy_from_slice(&[2, 0, 0xfc, 0xff]);
    token.default_dacl = Some(NativeAcl::from_bytes(&full).unwrap());
    let source = store.insert(token);
    assert_eq!(
        store.create_low_box(source, package(7), vec![]),
        Err(STATUS_INVALID_ACL)
    );
    assert_eq!(
        store.logon_session_reference_count(Luid::new(0x2_0000)),
        Some(1)
    );
}

#[test]
fn a_package_needs_a_grant_of_its_own_besides_its_users() {
    let mut store = TokenStore::new();
    let id = low_box(&mut store, package(7), vec![capability(SE_GROUP_ENABLED)]);
    let token = store.get(id).unwrap();
    let (user, other) = (token.user.clone(), Sid::local_system());

    assert!(admits(
        &AccessToken::user(7),
        other.clone(),
        &[user.clone()]
    ));
    assert!(!admits(token, other.clone(), &[user.clone()]));
    for sid in [
        package(7),
        capability(0).sid,
        Sid::all_application_packages(),
        Sid::all_restricted_application_packages(),
    ] {
        assert!(admits(token, other.clone(), &[user.clone(), sid.clone()]));
        assert!(!admits(token, other.clone(), &[sid]));
    }
    assert!(!admits(token, other.clone(), &[user.clone(), package(8)]));

    // The user owning an object does not let the package read or change its descriptor.
    let sd = SecurityDescriptor {
        owner: Some(user),
        dacl: Some(Acl { aces: vec![] }),
        ..Default::default()
    };
    let read = |token: &AccessToken| {
        access_check(&sd, token, 0x0002_0000, &MAPPING, ProcessorMode::UserMode).status
    };
    assert_eq!(read(&AccessToken::user(7)), 0);
    assert_eq!(read(token), STATUS_ACCESS_DENIED);

    // An object with no DACL is open to everyone.
    let open = SecurityDescriptor::default();
    assert_eq!(
        access_check(&open, token, 1, &MAPPING, ProcessorMode::UserMode).status,
        0
    );
}

#[test]
fn a_capability_counts_only_as_its_attributes_say() {
    let mut store = TokenStore::new();
    for (attributes, allowed, denied) in [
        (SE_GROUP_ENABLED, true, true),
        (SE_GROUP_USE_FOR_DENY_ONLY, false, true),
        (0, false, false),
    ] {
        let id = low_box(&mut store, package(7), vec![capability(attributes)]);
        let token = store.get(id).unwrap();
        let user = token.user.clone();
        let sid = capability(0).sid;
        assert_eq!(
            admits(token, Sid::local_system(), &[user.clone(), sid.clone()]),
            allowed
        );

        let sd = SecurityDescriptor {
            dacl: Some(Acl {
                aces: vec![
                    Ace::deny(sid, 1),
                    Ace::allow(user, 1),
                    Ace::allow(package(7), 1),
                ],
            }),
            ..Default::default()
        };
        let status = access_check(&sd, token, 1, &MAPPING, ProcessorMode::UserMode).status;
        assert_eq!(status != 0, denied);
    }
}

#[test]
fn copies_stay_in_the_package_and_a_new_package_replaces_the_old() {
    let mut store = TokenStore::new();
    let first = low_box(&mut store, package(7), vec![capability(SE_GROUP_ENABLED)]);
    let copy = store
        .duplicate(
            first,
            TokenType::Primary,
            SecurityImpersonationLevel::Anonymous,
            false,
        )
        .unwrap();
    let filtered = store
        .filter(
            first,
            TokenFilterRequest {
                flags: 0,
                sids_to_disable: &[],
                privileges_to_delete: &[],
                restricted_sids: &[],
            },
        )
        .unwrap();
    let boxed = store.get(first).unwrap().low_box.clone();
    assert!(boxed.is_some());
    assert_eq!(store.get(copy).unwrap().low_box, boxed);
    assert_eq!(store.get(filtered).unwrap().low_box, boxed);

    let (second, _) = store.create_low_box(first, package(8), vec![]).unwrap();
    let low_box = store.get(second).unwrap().low_box.as_ref().unwrap();
    assert_eq!(low_box.package, package(8));
    assert!(low_box.capabilities.is_empty());
    assert_eq!(store.get(first).unwrap().low_box, boxed);
}

#[test]
fn a_package_keeps_its_number_in_a_session_while_a_token_of_it_lives() {
    let mut store = TokenStore::new();
    let number = |store: &TokenStore, id| store.get(id).unwrap().low_box.as_ref().unwrap().number;
    let first = low_box(&mut store, package(1), vec![]);
    let second = low_box(&mut store, package(2), vec![]);
    let again = low_box(&mut store, package(1), vec![]);
    assert_eq!(
        [first, second, again].map(|id| number(&store, id)),
        [1, 2, 1]
    );

    store.release(first).unwrap();
    let third = low_box(&mut store, package(3), vec![]);
    assert_eq!(number(&store, third), 3);
    store.release(again).unwrap();
    let fourth = low_box(&mut store, package(4), vec![]);
    assert_eq!(number(&store, fourth), 1);

    let mut elsewhere = AccessToken::user(7);
    elsewhere.session_id = 9;
    let source = store.insert(elsewhere);
    let (other, _) = store.create_low_box(source, package(5), vec![]).unwrap();
    assert_eq!(number(&store, other), 1);
}

#[test]
fn what_a_package_token_kept_is_let_go_with_its_last_copy() {
    let mut store = TokenStore::new();
    let source = store.insert(AccessToken::user(7));
    let (first, id) = store.create_low_box(source, package(1), vec![]).unwrap();
    let (other, other_id) = store.create_low_box(source, package(1), vec![]).unwrap();
    assert_ne!(id, other_id);
    let copy = store
        .duplicate(
            first,
            TokenType::Primary,
            SecurityImpersonationLevel::Anonymous,
            false,
        )
        .unwrap();
    store.release(first).unwrap();
    assert!(store.take_retired_low_boxes().is_empty());
    store.release(copy).unwrap();
    assert_eq!(store.take_retired_low_boxes(), [id]);
    assert!(store.take_retired_low_boxes().is_empty());
    store.release(other).unwrap();
    assert_eq!(store.take_retired_low_boxes(), [other_id]);
}

#[test]
fn queries_answer_the_package_or_nothing() {
    let mut store = TokenStore::new();
    let id = low_box(&mut store, package(7), vec![capability(SE_GROUP_ENABLED)]);
    let token = store.get(id).unwrap();
    let base = 0x10000u64;
    let length = package(7).native_len().unwrap();

    let mut output = vec![0xffu8; 8 + length];
    let small = encode_token_app_container_sid(token, base, &mut []).unwrap();
    assert_eq!((small.required_length, small.written), (8 + length, false));
    assert!(
        encode_token_app_container_sid(token, base, &mut output)
            .unwrap()
            .written
    );
    assert_eq!(output[..8], (base + 8).to_le_bytes());
    assert_eq!(Sid::from_native_bytes(&output[8..]), Ok(package(7)));

    let size = encode_token_capabilities(token, base, &mut [])
        .unwrap()
        .required_length;
    let mut output = vec![0u8; size];
    assert!(
        encode_token_capabilities(token, base, &mut output)
            .unwrap()
            .written
    );
    assert_eq!(output[..4], 1u32.to_le_bytes());
    assert_eq!(output[16..20], SE_GROUP_ENABLED.to_le_bytes());

    let plain = AccessToken::user(7);
    let mut output = [0xffu8; 8];
    let answer = encode_token_app_container_sid(&plain, base, &mut output).unwrap();
    assert_eq!((answer.required_length, answer.written), (8, true));
    assert_eq!(output, [0; 8]);
    assert_eq!(
        encode_token_capabilities(&plain, base, &mut [])
            .unwrap()
            .required_length,
        4
    );
}

#[test]
fn tokens_of_different_packages_do_not_compare_equal() {
    let mut store = TokenStore::new();
    let ids = [7, 7, 8].map(|last| low_box(&mut store, package(last), vec![]));
    let [first, same, other] = ids.map(|id| store.get(id).unwrap().clone());
    assert!(first.grants_same_access(&same));
    assert!(!first.grants_same_access(&other));
    let mut outside = first.clone();
    outside.low_box = None;
    assert!(!first.grants_same_access(&outside));
}
