//! win32k keeps the name of a File between waits, but never past its own reference (#620).
//! The table itself is tested in `nt-provider-wait`; these checks pin where it is used.
const WIN32K: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");

fn body<'a>(start: &str, end: &str) -> &'a str {
    WIN32K.split(start).nth(1).unwrap_or_else(|| panic!("{start}")).split(end).next().unwrap()
}

#[test]
fn a_reference_is_dropped_only_after_the_name() {
    let calls: Vec<_> = WIN32K.match_indices("(W32_FILE_OBJECT_DEREFERENCE_POINTER,").collect();
    assert_eq!(calls.len(), 1, "every drop of a File reference goes through one place");
    let before = &WIN32K[..calls[0].0];
    let given_up = before.rfind("give_up_named_wait_file(object)").unwrap();
    assert!(!before[given_up..].contains("\n}\n"), "in the same function");
}

#[test]
fn root_is_asked_only_for_an_unknown_name() {
    let resolve = body("unsafe fn provider_wait_object_for_dispatcher(", "\n}\n");
    let known = resolve.find(".acquire(object_body)").unwrap();
    let asked = resolve.find("W32_FILE_OBJECT_WAIT_IDENTITY").unwrap();
    let kept = resolve.find(".keep(object_body, canonical, token)").unwrap();
    assert!(known < asked && asked < kept);
}
