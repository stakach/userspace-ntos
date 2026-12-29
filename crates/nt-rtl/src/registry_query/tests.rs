use super::*;
use alloc::string::{String, ToString};
use alloc::vec;

const TOP: u64 = 0x100;
const SUB: u64 = 0x200;
const ROUTINE: u64 = 0x5000;
const REG_DWORD: u32 = 4;

#[derive(Default)]
struct Registry {
    top: Vec<(&'static str, u32, Vec<u8>)>,
    sub: Vec<(&'static str, u32, Vec<u8>)>,
    calls: Vec<(String, u32, Vec<u8>, u64, u64)>,
    closed: Vec<u64>,
    storage: Vec<Vec<u8>>,
    answer: i32,
}

unsafe fn text(address: u64) -> String {
    let mut units = Vec::new();
    let mut at = address as *const u16;
    while !at.is_null() && *at != 0 {
        units.push(*at);
        at = at.add(1);
    }
    String::from_utf16(&units).unwrap()
}

impl Registry {
    fn key(&mut self, key: u64) -> &mut Vec<(&'static str, u32, Vec<u8>)> {
        if key == TOP {
            &mut self.top
        } else {
            &mut self.sub
        }
    }
}

impl RegistrySource for Registry {
    fn open(&mut self, parent: u64, name: u64) -> Result<u64, i32> {
        assert_eq!(parent, TOP);
        (unsafe { text(name) } == "Sub")
            .then_some(SUB)
            .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)
    }
    fn close(&mut self, key: u64) {
        self.closed.push(key);
    }
    fn query(&mut self, key: u64, name: u64) -> Result<RegistryValue, i32> {
        let name = unsafe { text(name) };
        let value = self.key(key).iter().find(|value| value.0 == name);
        let (_, value_type, data) = value.ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        Ok(RegistryValue {
            name: Vec::new(),
            value_type: *value_type,
            data: data.clone(),
        })
    }
    fn enumerate(&mut self, key: u64, index: u32) -> Result<RegistryValue, i32> {
        let (name, value_type, data) = self
            .key(key)
            .get(index as usize)
            .ok_or(STATUS_NO_MORE_ENTRIES)?;
        Ok(RegistryValue {
            name: name.encode_utf16().collect(),
            value_type: *value_type,
            data: data.clone(),
        })
    }
    fn delete(&mut self, key: u64, name: u64) -> i32 {
        let name = unsafe { text(name) };
        self.key(key).retain(|value| value.0 != name);
        STATUS_SUCCESS
    }
    fn expand(&mut self, text: &[u16]) -> Result<Vec<u16>, i32> {
        let text = String::from_utf16(text)
            .unwrap()
            .replace("%Root%", "\\Windows");
        Ok(text.encode_utf16().collect())
    }
    fn allocate_string(&mut self, bytes: usize) -> u64 {
        self.storage.push(vec![0; bytes]);
        self.storage.last().unwrap().as_ptr() as u64
    }
    unsafe fn call(&mut self, routine: u64, call: &QueryCallback) -> i32 {
        assert_eq!(routine, ROUTINE);
        let data = if call.length == 0 {
            Vec::new()
        } else {
            core::slice::from_raw_parts(call.data as *const u8, call.length as usize).to_vec()
        };
        self.calls.push((
            text(call.name),
            call.value_type,
            data,
            call.context,
            call.entry_context,
        ));
        self.answer
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn bytes(text: &str) -> Vec<u8> {
    wide(text)
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

const END: QueryTableEntry = QueryTableEntry {
    query_routine: 0,
    flags: 0,
    name: 0,
    entry_context: 0,
    default_type: 0,
    default_data: 0,
    default_length: 0,
};

fn run(registry: &mut Registry, entries: &[QueryTableEntry]) -> i32 {
    let table: Vec<_> = entries.iter().copied().chain([END]).collect();
    unsafe { query_registry_values(registry, TOP, table.as_ptr(), 77) }
}

fn call(name: &[u16], flags: u32) -> QueryTableEntry {
    let name = if name.is_empty() {
        0
    } else {
        name.as_ptr() as u64
    };
    QueryTableEntry {
        query_routine: ROUTINE,
        flags,
        name,
        entry_context: 5,
        ..END
    }
}

fn put(to: u64, words: [u64; 2]) {
    unsafe { (to as *mut [u64; 2]).write(words) }
}

fn direct(name: &[u16], flags: u32, to: u64) -> QueryTableEntry {
    QueryTableEntry {
        flags: DIRECT | flags,
        name: name.as_ptr() as u64,
        entry_context: to,
        ..END
    }
}

#[test]
fn a_routine_gets_the_value_that_is_there() {
    let mut registry = Registry {
        top: vec![("Speed", REG_DWORD, vec![9, 0, 0, 0])],
        ..Registry::default()
    };
    let (speed, other) = (wide("Speed"), wide("Other"));
    assert_eq!(
        run(&mut registry, &[call(&speed, 0), call(&other, 0)]),
        STATUS_SUCCESS
    );
    // Nothing is said about a value that is neither there nor has a default.
    assert_eq!(
        registry.calls,
        [("Speed".to_string(), REG_DWORD, vec![9, 0, 0, 0], 77, 5)]
    );
    assert_eq!(
        run(&mut registry, &[call(&other, REQUIRED)]),
        STATUS_OBJECT_NAME_NOT_FOUND
    );
    assert!(registry.closed.is_empty());
}

#[test]
fn a_failing_routine_ends_the_walk() {
    let mut registry = Registry {
        answer: STATUS_NO_MEMORY,
        ..Registry::default()
    };
    assert_eq!(
        run(&mut registry, &[call(&[], NOVALUE), call(&[], NOVALUE)]),
        STATUS_NO_MEMORY
    );
    assert_eq!(registry.calls, [(String::new(), REG_NONE, vec![], 77, 5)]);
}

#[test]
fn a_subkey_is_current_until_the_top_key_is_asked_for() {
    let mut registry = Registry {
        top: vec![("Where", REG_DWORD, vec![1])],
        sub: vec![("Where", REG_DWORD, vec![2]), ("Name", REG_SZ, bytes("x"))],
        ..Registry::default()
    };
    let (sub, name) = (wide("Sub"), wide("Where"));
    let entries = [call(&sub, SUBKEY), call(&name, 0), call(&name, TOPKEY)];
    assert_eq!(run(&mut registry, &entries), STATUS_SUCCESS);
    let seen: Vec<_> = registry
        .calls
        .iter()
        .map(|call| (call.0.as_str(), call.2[0]))
        .collect();
    assert_eq!(
        seen,
        [("Where", 2), ("Name", b'x'), ("Where", 2), ("Where", 1)]
    );
    assert_eq!(registry.closed, [SUB]);

    let missing = wide("Missing");
    assert_eq!(
        run(&mut registry, &[call(&missing, SUBKEY)]),
        STATUS_OBJECT_NAME_NOT_FOUND
    );
    // Without a routine the subkey is only opened, and closed at the end.
    registry.closed.clear();
    let open = QueryTableEntry {
        query_routine: 0,
        ..call(&sub, SUBKEY)
    };
    assert_eq!(run(&mut registry, &[open]), STATUS_SUCCESS);
    assert_eq!(registry.closed, [SUB]);
}

#[test]
fn values_are_deleted_behind_the_query() {
    let mut registry = Registry {
        top: vec![
            ("a", REG_DWORD, vec![1]),
            ("b", REG_DWORD, vec![2]),
            ("c", REG_DWORD, vec![3]),
        ],
        ..Registry::default()
    };
    let name = wide("b");
    assert_eq!(run(&mut registry, &[call(&name, DELETE)]), STATUS_SUCCESS);
    assert_eq!(registry.top.len(), 2);
    assert_eq!(run(&mut registry, &[call(&[], DELETE)]), STATUS_SUCCESS);
    assert_eq!((registry.top.len(), registry.calls.len()), (0, 3));
    assert_eq!(
        run(&mut registry, &[call(&[], REQUIRED)]),
        STATUS_OBJECT_NAME_NOT_FOUND
    );
}

#[test]
fn numbers_and_their_defaults_are_stored() {
    let mut registry = Registry {
        top: vec![("Here", REG_DWORD, vec![9, 0, 0, 0])],
        ..Registry::default()
    };
    let (here, gone) = (wide("Here"), wide("Gone"));
    let (mut first, mut second, default) = (0u32, 0u32, 7u32);
    let entries = [
        direct(&here, 0, &raw mut first as u64),
        QueryTableEntry {
            default_type: REG_DWORD,
            default_data: &raw const default as u64,
            default_length: 4,
            ..direct(&gone, 0, &raw mut second as u64)
        },
    ];
    assert_eq!(run(&mut registry, &entries), STATUS_SUCCESS);
    assert_eq!((first, second), (9, 7));
}

#[test]
fn strings_go_into_the_callers_buffer_or_a_new_one() {
    let mut registry = Registry {
        top: vec![
            ("Path", REG_EXPAND_SZ, bytes("%Root%\\x")),
            ("Name", REG_SZ, bytes("abc")),
        ],
        ..Registry::default()
    };
    let (path, name, gone) = (wide("Path"), wide("Name"), wide("Gone"));
    let mut string = [0u64; 2];
    let to = string.as_mut_ptr() as u64;
    assert_eq!(run(&mut registry, &[direct(&path, 0, to)]), STATUS_SUCCESS);
    assert_eq!(
        (string[0], unsafe { text(string[1]) }),
        (20 | 22 << 16, "\\Windows\\x".into())
    );

    // The default is written without its length.
    let default = wide("PointerClass");
    let entry = QueryTableEntry {
        default_type: REG_SZ,
        default_data: default.as_ptr() as u64,
        ..direct(&gone, 0, to)
    };
    put(to, [0; 2]);
    assert_eq!(run(&mut registry, &[entry]), STATUS_SUCCESS);
    assert_eq!(
        (string[0] & 0xffff, unsafe { text(string[1]) }),
        (24, "PointerClass".into())
    );

    let mut small = [0u16; 3];
    put(to, [6 << 16, small.as_mut_ptr() as u64]);
    assert_eq!(
        run(&mut registry, &[direct(&name, 0, to)]),
        STATUS_BUFFER_TOO_SMALL
    );
    // What is not to be expanded keeps its type.
    assert_eq!(run(&mut registry, &[call(&path, NOEXPAND)]), STATUS_SUCCESS);
    assert_eq!(registry.calls[0].1, REG_EXPAND_SZ);
    assert_eq!(run(&mut registry, &[call(&path, 0)]), STATUS_SUCCESS);
    assert_eq!(registry.calls[1].1, REG_SZ);
}

#[test]
fn a_list_is_delivered_string_by_string() {
    let mut registry = Registry {
        top: vec![
            ("List", REG_MULTI_SZ, bytes("a\0bc\0")),
            ("Open", REG_MULTI_SZ, bytes("a\0b")),
        ],
        ..Registry::default()
    };
    let (list, open) = (wide("List"), wide("Open"));
    assert_eq!(
        run(&mut registry, &[call(&list, 0), call(&open, 0)]),
        STATUS_SUCCESS
    );
    let seen: Vec<_> = registry
        .calls
        .iter()
        .map(|call| (call.1, call.2.clone()))
        .collect();
    let strings = ["a", "bc", "a", "b"].map(|text| (REG_SZ, bytes(text)));
    assert_eq!(seen, strings);

    let mut both = [0u64; 4];
    let to = both.as_mut_ptr() as u64;
    assert_eq!(run(&mut registry, &[direct(&list, 0, to)]), STATUS_SUCCESS);
    let stored = unsafe { (text(both[1]), text(both[3])) };
    assert_eq!(stored, ("a".into(), "bc".into()));
    registry.calls.clear();
    assert_eq!(run(&mut registry, &[call(&list, NOEXPAND)]), STATUS_SUCCESS);
    assert_eq!(registry.calls.len(), 1);
}

#[test]
fn long_data_needs_a_buffer_that_says_its_size() {
    let data: Vec<u8> = (1..=8).collect();
    let mut registry = Registry {
        top: vec![
            ("Time", 11, data.clone()),
            ("Blob", REG_BINARY, data.clone()),
        ],
        ..Registry::default()
    };
    let (time, blob) = (wide("Time"), wide("Blob"));
    let whole = u64::from_le_bytes(data.try_into().unwrap());
    let mut buffer = [0u64; 2];
    let to = buffer.as_mut_ptr() as u64;
    assert_eq!(
        run(&mut registry, &[direct(&time, 0, to)]),
        STATUS_BUFFER_TOO_SMALL
    );
    buffer[0] = 16;
    assert_eq!(run(&mut registry, &[direct(&time, 0, to)]), STATUS_SUCCESS);
    assert_eq!(buffer, [8 | 11 << 32, whole]);
    put(to, [u64::from(-8i32 as u32), 0]);
    assert_eq!(run(&mut registry, &[direct(&time, 0, to)]), STATUS_SUCCESS);
    assert_eq!(buffer, [whole, 0]);
    put(to, [u64::from(-7i32 as u32), 0]);
    assert_eq!(
        run(&mut registry, &[direct(&blob, 0, to)]),
        STATUS_BUFFER_TOO_SMALL
    );
}

#[test]
fn the_expected_type_is_checked() {
    let mut registry = Registry {
        top: vec![("Text", REG_SZ, bytes("x"))],
        ..Registry::default()
    };
    let name = wide("Text");
    let mut string = [0u64; 2];
    let to = string.as_mut_ptr() as u64;
    let expect = |value_type: u32| QueryTableEntry {
        default_type: value_type << TYPECHECK_SHIFT,
        ..direct(&name, TYPECHECK, to)
    };
    assert_eq!(
        run(&mut registry, &[expect(REG_DWORD)]),
        STATUS_OBJECT_TYPE_MISMATCH
    );
    assert_eq!(
        run(&mut registry, &[direct(&name, NOSTRING, to)]),
        STATUS_OBJECT_TYPE_MISMATCH
    );
    assert_eq!(string, [0; 2]);
    assert_eq!(run(&mut registry, &[expect(REG_SZ)]), STATUS_SUCCESS);
}

#[test]
fn a_direct_entry_names_a_value_and_nothing_else() {
    let mut registry = Registry::default();
    let name = wide("Text");
    let mut room = 0u64;
    let to = &raw mut room as u64;
    for entry in [
        QueryTableEntry {
            name: 0,
            ..direct(&name, 0, to)
        },
        direct(&name, SUBKEY, to),
        QueryTableEntry {
            query_routine: ROUTINE,
            ..direct(&name, 0, to)
        },
        QueryTableEntry {
            name: 0,
            ..call(&name, SUBKEY)
        },
    ] {
        assert_eq!(run(&mut registry, &[entry]), STATUS_INVALID_PARAMETER);
    }
}
