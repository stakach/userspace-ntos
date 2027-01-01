use super::*;

const CURRENT_PROCESS: u64 = u64::MAX;
const CURRENT_THREAD: u64 = u64::MAX - 1;

struct Fixture {
    pm: ProcessManager,
    caller_tid: ThreadId,
    caller: ProcessId,
    other: ProcessId,
}

fn fixture() -> Fixture {
    let mut pm = ProcessManager::new();
    let caller = pm.create_process("caller", None, None);
    let caller_tid = pm.create_thread(caller, 0, 0, true).unwrap();
    let other = pm.create_process("other", None, None);
    pm.create_thread(other, 0, 0, true).unwrap();
    Fixture {
        pm,
        caller_tid,
        caller,
        other,
    }
}

#[test]
fn a_table_handle_carries_its_access_and_attributes() {
    let mut f = fixture();
    let event = HandleObject::Event(nt_types::ObjectId(0xE1));
    let handle = f.pm.insert_handle(f.other, event, 0x0010_0000).unwrap();
    let flags = HandleFlags {
        inherit: true,
        protect_from_close: false,
    };
    f.pm.set_handle_flags(f.other, handle, flags).unwrap();
    assert_eq!(
        f.pm.duplicate_source(f.other, f.caller_tid, u64::from(handle)),
        Ok(DuplicateSource {
            object: event,
            granted_access: 0x0010_0000,
            flags
        })
    );
    // The handle belongs to the source process, not to the caller.
    assert_eq!(
        f.pm.duplicate_source(f.caller, f.caller_tid, u64::from(handle)),
        Err(STATUS_INVALID_HANDLE)
    );
}

/// Winsock keeps a real handle to each thread that calls it (#1141).
#[test]
fn the_current_thread_is_the_caller_even_for_another_source_process() {
    let f = fixture();
    let expected = DuplicateSource {
        object: HandleObject::Thread(f.caller_tid),
        granted_access: THREAD_ALL_ACCESS,
        flags: HandleFlags::default(),
    };
    for source in [f.caller, f.other] {
        assert_eq!(
            f.pm.duplicate_source(source, f.caller_tid, CURRENT_THREAD),
            Ok(expected)
        );
    }
}

#[test]
fn the_current_process_is_the_source_process() {
    let f = fixture();
    for source in [f.caller, f.other] {
        assert_eq!(
            f.pm.duplicate_source(source, f.caller_tid, CURRENT_PROCESS),
            Ok(DuplicateSource {
                object: HandleObject::Process(source),
                granted_access: PROCESS_ALL_ACCESS,
                flags: HandleFlags::default(),
            })
        );
    }
}

#[test]
fn an_absent_or_wide_value_never_aliases_a_table_handle() {
    let mut f = fixture();
    let event = HandleObject::Event(nt_types::ObjectId(1));
    let handle = u64::from(f.pm.insert_handle(f.caller, event, 0).unwrap());
    for value in [0, handle + 0x400, handle | 1 << 40, u64::MAX - 2] {
        assert_eq!(
            f.pm.duplicate_source(f.caller, f.caller_tid, value),
            Err(STATUS_INVALID_HANDLE),
            "{value:#x}"
        );
    }
}

#[test]
fn a_duplicate_has_the_attributes_its_caller_asks_for() {
    const PROTECT_CLOSE: u32 = 1;
    const INHERIT: u32 = 2;
    const SAME_ACCESS: u32 = 2;
    const SAME_ATTRIBUTES: u32 = 4;
    for source_attributes in 0..4 {
        let source = DuplicateSource {
            object: HandleObject::Section(7),
            granted_access: 0x4,
            flags: HandleFlags::from_object_attributes(source_attributes),
        };
        for requested in [0, PROTECT_CLOSE, INHERIT, PROTECT_CLOSE | INHERIT] {
            let plain = source.target_flags(requested, SAME_ACCESS);
            assert_eq!(plain.object_attributes(), requested);
            let same = source.target_flags(requested, SAME_ACCESS | SAME_ATTRIBUTES);
            assert_eq!(same.object_attributes(), source_attributes);
        }
        // Other attributes do not belong to a handle.
        assert_eq!(source.target_flags(0x40, 0), HandleFlags::default());
    }
}
