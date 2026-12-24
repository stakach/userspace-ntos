//! RED contract for keyed-event rendezvous before native handle integration.
//! An admitted operation carries the exact object and process lifetime, not a raw Key alone.

use nt_user_host::named_object_admission::{
    admit_named_create, admit_named_open, NamedObjectAdmission,
};
use nt_user_host::keyed_event::{
    admit_default_object, DEFAULT_KEYED_EVENT_PATH,
    KeyedEventAdmissionError, KeyedEventRendezvous, KeyedEventSide,
};
use nt_user_host::process_identity::{ProcessGeneration, ProcessIdentity};

const PROCESS: ProcessIdentity = ProcessIdentity {
    pid: 104,
    generation: ProcessGeneration::Hosted(3),
};

fn admit(
    object_identity: u64,
    process: ProcessIdentity,
    key: u64,
    access: u32,
    side: KeyedEventSide,
) -> Result<KeyedEventRendezvous, KeyedEventAdmissionError> {
    KeyedEventRendezvous::admit(object_identity, process, key, access, side)
}

#[test]
fn named_admission_distinguishes_creation_openif_collision_and_wrong_type() {
    const KIND: u8 = 11;
    assert_eq!(admit_named_create(None, KIND, 0), Ok(NamedObjectAdmission::Create));
    assert_eq!(admit_named_create(Some((KIND, 51)), KIND, 0), Err(0xC000_0035));
    assert_eq!(admit_named_create(Some((2, 51)), KIND, 0x80), Err(0xC000_0024));
    assert_eq!(admit_named_create(Some((KIND, 51)), KIND, 0x80),
        Ok(NamedObjectAdmission::Open(51)));
    assert_eq!(admit_named_open(None, KIND), Err(0xC000_0034));
    assert_eq!(admit_named_open(Some((2, 51)), KIND), Err(0xC000_0024));
    assert_eq!(admit_named_open(Some((KIND, 51)), KIND), Ok(51));
}

#[test]
fn null_handle_and_canonical_named_open_resolve_to_one_permanent_object() {
    const KIND: u8 = 11;
    const OBJECT: u64 = 91;
    assert_eq!(DEFAULT_KEYED_EVENT_PATH, b"\\KernelObjects\\CritSecOutOfMemoryEvent");
    let observed = Some((KIND, OBJECT, true));
    let null_handle = admit_default_object(observed, KIND).unwrap();
    let named_open = admit_named_open(observed.map(|(kind, identity, _)| (kind, identity)), KIND)
        .unwrap();
    assert_eq!(null_handle, named_open);
    assert_eq!(admit_default_object(Some((KIND, OBJECT, false)), KIND), Err(0xC000_0008));
    assert_eq!(admit_default_object(None, KIND), Err(0xC000_0008));
    assert_eq!(admit_default_object(Some((2, OBJECT, true)), KIND), Err(0xC000_0008));
}

#[test]
fn opposite_sides_pair_only_for_the_same_live_object_process_and_key() {
    let waiter = admit(71, PROCESS, 0x4000, 0x1, KeyedEventSide::Wait).unwrap();
    let releaser = admit(71, PROCESS, 0x4000, 0x2, KeyedEventSide::Release).unwrap();
    assert!(waiter.pairs_with(releaser));
    assert!(releaser.pairs_with(waiter));

    let another_object = admit(72, PROCESS, 0x4000, 0x2, KeyedEventSide::Release).unwrap();
    let another_key = admit(71, PROCESS, 0x4002, 0x2, KeyedEventSide::Release).unwrap();
    let another_process = admit(71, ProcessIdentity { pid: 108, ..PROCESS },
        0x4000, 0x2, KeyedEventSide::Release).unwrap();
    let recycled_process = admit(71, ProcessIdentity {
        generation: ProcessGeneration::Hosted(4), ..PROCESS
    }, 0x4000, 0x2, KeyedEventSide::Release).unwrap();
    let same_side = admit(71, PROCESS, 0x4000, 0x1, KeyedEventSide::Wait).unwrap();
    for other in [another_object, another_key, another_process, recycled_process, same_side] {
        assert!(!waiter.pairs_with(other));
    }
}

#[test]
fn admission_rejects_wrong_rights_odd_keys_and_stale_identity() {
    assert_eq!(
        admit(71, PROCESS, 0x4000, 0x2, KeyedEventSide::Wait),
        Err(KeyedEventAdmissionError::AccessDenied),
    );
    assert_eq!(
        admit(71, PROCESS, 0x4000, 0x1, KeyedEventSide::Release),
        Err(KeyedEventAdmissionError::AccessDenied),
    );
    for side in [KeyedEventSide::Wait, KeyedEventSide::Release] {
        assert_eq!(
            admit(71, PROCESS, 0x4001, 0x3, side),
            Err(KeyedEventAdmissionError::InvalidKey),
        );
    }
    assert_eq!(
        admit(0, PROCESS, 0x4000, 0x3, KeyedEventSide::Wait),
        Err(KeyedEventAdmissionError::InvalidObject),
    );
    assert_eq!(
        admit(71, ProcessIdentity {
            generation: ProcessGeneration::Hosted(0), ..PROCESS
        }, 0x4000, 0x3, KeyedEventSide::Wait),
        Err(KeyedEventAdmissionError::InvalidProcess),
    );

    let old = admit(71, PROCESS, 0x4000, 0x1, KeyedEventSide::Wait).unwrap();
    let reused_slot = admit(72, PROCESS, 0x4000, 0x2, KeyedEventSide::Release).unwrap();
    assert!(!old.pairs_with(reused_slot),
        "a new object generation cannot wake a retained Reply for the old object");
}
