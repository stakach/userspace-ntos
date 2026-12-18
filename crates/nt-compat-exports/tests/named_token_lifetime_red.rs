//! #789 RED: the ObjectNamespace entry is the only named Token binding.
//!
//! The entry supplies a generation identity, TokenId payload and permanence flag. This pure
//! contract receives a copy of those fields; it owns no name map or ProcessManager handle count.
//! Publication retains one TokenStore reference. Releasing the final handle or a failed create's
//! provisional owner yields a retirement receipt, but the name reference remains held until the
//! executive retires that exact entry and completes the receipt.

use nt_security::{AccessToken, TokenId, TokenSource, TokenStore};
use nt_user_host::named_token::{
    admit_named_create, finish_name_retirement, publish_name, release_token_owner,
    NamedTokenCreate, TokenNameSnapshot,
};

const TOKEN_KIND: u8 = 12;
const OTHER_KIND: u8 = 11;
const STATUS_OBJECT_TYPE_MISMATCH: u32 = 0xC000_0024;
const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;

fn created(store: &mut TokenStore) -> TokenId {
    store.insert_created(AccessToken::system(), -1, TokenSource::system())
}

fn snapshot(token: TokenId, identity: u64, permanent: bool) -> TokenNameSnapshot {
    TokenNameSnapshot::from_entry(identity, u64::from(token.raw()), permanent).unwrap()
}

#[test]
fn openif_admits_only_the_same_live_token_kind_and_preserves_exact_identity() {
    let mut store = TokenStore::new();
    let token = created(&mut store);
    let entry = snapshot(token, 60, false);

    assert_eq!(
        admit_named_create(None, TOKEN_KIND, false),
        Ok(NamedTokenCreate::Create)
    );
    assert_eq!(
        admit_named_create(Some((TOKEN_KIND, entry)), TOKEN_KIND, false),
        Err(STATUS_OBJECT_NAME_COLLISION),
    );
    assert_eq!(
        admit_named_create(Some((TOKEN_KIND, entry)), TOKEN_KIND, true),
        Ok(NamedTokenCreate::Open(entry)),
    );
    assert_eq!(
        admit_named_create(Some((OTHER_KIND, entry)), TOKEN_KIND, true),
        Err(STATUS_OBJECT_TYPE_MISMATCH),
    );
    assert!(TokenNameSnapshot::from_entry(0, u64::from(token.raw()), false).is_err());
    assert_eq!(store.release(token), Ok(true));
}

#[test]
fn token_query_name_uses_the_existing_object_header_record_contract() {
    use nt_object_manager::name_query::{
        basic_name_info_size, header_object_name, object_name_information_bytes,
        write_object_name_information,
    };

    let path = b"\\BaseNamedObjects\\AuthenticationToken";
    let name = header_object_name(b"Token", path).unwrap();
    let needed = object_name_information_bytes(name);
    assert_eq!(basic_name_info_size(name), needed as u32);
    let mut record = [0xa5u8; 128];
    assert_eq!(
        write_object_name_information(name, 0x7000, &mut record),
        Some(needed)
    );
    assert_eq!(
        u16::from_le_bytes(record[0..2].try_into().unwrap()),
        (path.len() * 2) as u16
    );
    assert_eq!(
        u64::from_le_bytes(record[8..16].try_into().unwrap()),
        0x7010
    );
    assert_eq!(&record[16..20], &[b'\\', 0, b'B', 0]);

    assert_eq!(basic_name_info_size(b""), 0);
    assert_eq!(header_object_name(b"Token", b"").unwrap(), b"");
}

#[test]
fn temporary_last_handle_retires_name_only_after_exact_receipt_and_keeps_process_owner() {
    let mut store = TokenStore::new();
    let token = created(&mut store); // The new handle's provisional owner.
    let entry = snapshot(token, 71, false);
    publish_name(&mut store, token, entry).unwrap();
    assert_eq!(store.reference_count(token), Some(2));
    store.retain(token).unwrap(); // An unrelated process primary-token owner.
    store.retain(token).unwrap(); // A second native handle owner.
    assert!(release_token_owner(&mut store, token, Some(entry), false)
        .unwrap()
        .is_none());
    assert_eq!(
        store.reference_count(token),
        Some(3),
        "one live handle keeps the name"
    );

    let mut pending = release_token_owner(&mut store, token, Some(entry), true).unwrap();
    assert!(
        pending.is_some(),
        "last handle must request exact temporary-name retirement"
    );
    assert_eq!(
        store.reference_count(token),
        Some(2),
        "the name ref must outlive retirement"
    );
    assert_eq!(
        finish_name_retirement(&mut store, &mut pending, 71, token),
        Ok(false),
    );
    assert!(pending.is_none(), "a retirement receipt is one-use");
    assert_eq!(store.reference_count(token), Some(1));
    assert!(
        store.get(token).is_some(),
        "unlink cannot destroy a live process token"
    );
    assert_eq!(store.release(token), Ok(true));
}

#[test]
fn permanent_zero_handle_name_can_reopen_then_make_temporary_and_unlink() {
    let mut store = TokenStore::new();
    let token = created(&mut store);
    let permanent = snapshot(token, 82, true);
    publish_name(&mut store, token, permanent).unwrap();
    store.set_permanent(token, true).unwrap();

    assert!(
        release_token_owner(&mut store, token, Some(permanent), true)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store.reference_count(token),
        Some(1),
        "permanent name owns the token"
    );
    assert_eq!(
        permanent.token_id(),
        token,
        "OPENIF resolves the same object payload"
    );

    store.retain(permanent.token_id()).unwrap(); // A new handle opened through the same entry.
    let temporary = permanent.make_temporary(token).unwrap();
    store.set_permanent(token, false).unwrap();
    assert_eq!(temporary.identity(), permanent.identity());
    assert_eq!(
        store.reference_count(token),
        Some(2),
        "MakeTemporary alone does not unlink"
    );
    let mut pending = release_token_owner(&mut store, token, Some(temporary), true).unwrap();
    assert!(
        pending.is_some(),
        "MakeTemporary permits last-handle name retirement"
    );
    assert_eq!(
        store.reference_count(token),
        Some(1),
        "only the name ref remains"
    );
    assert_eq!(
        finish_name_retirement(&mut store, &mut pending, 82, token),
        Ok(true)
    );
    assert!(store.get(token).is_none());
}

#[test]
fn wrong_token_and_stale_generation_cannot_retire_another_name() {
    let mut store = TokenStore::new();
    let token = created(&mut store);
    let other = created(&mut store);
    let entry = snapshot(token, 93, false);
    publish_name(&mut store, token, entry).unwrap();

    assert!(release_token_owner(&mut store, other, Some(entry), true).is_err());
    assert_eq!(store.reference_count(other), Some(1));
    assert_eq!(store.reference_count(token), Some(2));

    let mut pending = release_token_owner(&mut store, token, Some(entry), true).unwrap();
    assert!(finish_name_retirement(&mut store, &mut pending, 94, token).is_err());
    assert!(
        pending.is_some(),
        "a wrong-generation refusal keeps the name owner"
    );
    assert_eq!(store.reference_count(token), Some(1));
    assert!(finish_name_retirement(&mut store, &mut pending, 93, other).is_err());
    assert!(
        pending.is_some(),
        "a wrong-payload refusal keeps the name owner"
    );
    assert_eq!(
        finish_name_retirement(&mut store, &mut pending, 93, token),
        Ok(true)
    );
    assert!(pending.is_none());
    assert_eq!(store.release(other), Ok(true));
}

#[test]
fn failed_handle_publication_rolls_back_name_and_provisional_token_owner() {
    let mut store = TokenStore::new();
    let token = created(&mut store);
    let entry = snapshot(token, 104, false);
    publish_name(&mut store, token, entry).unwrap();
    assert_eq!(store.reference_count(token), Some(2));

    // No handle reached ProcessManager. Releasing the provisional owner takes the same exact
    // two-phase path as a temporary last-handle close; no name ref is dropped before retirement.
    let mut pending = release_token_owner(&mut store, token, Some(entry), true).unwrap();
    assert_eq!(store.reference_count(token), Some(1));
    assert_eq!(
        finish_name_retirement(&mut store, &mut pending, 104, token),
        Ok(true)
    );
    assert!(store.get(token).is_none());

    let later = created(&mut store);
    let later_entry = snapshot(later, 105, false); // A later namespace generation.
    publish_name(&mut store, later, later_entry).unwrap();
    assert_ne!(later, token);
    let mut later_pending =
        release_token_owner(&mut store, later, Some(later_entry), true).unwrap();
    assert!(finish_name_retirement(&mut store, &mut later_pending, 104, token).is_err());
    assert_eq!(store.reference_count(later), Some(1));
    assert_eq!(
        finish_name_retirement(&mut store, &mut later_pending, 105, later),
        Ok(true)
    );
}
