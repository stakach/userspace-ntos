//! A call that goes on after a wait has its Reply with the work that kept it. It can wait again,
//! also while root has no Reply to receive with: autochk's open of a volume that had just been
//! mounted ended with STATUS_INSUFFICIENT_RESOURCES.

use std::cell::Cell;
use std::sync::atomic::AtomicU64;

thread_local! { static ROOM: Cell<bool> = const { Cell::new(true) }; }
static REPLY_MAIN_SLOT: AtomicU64 = AtomicU64::new(7);
fn wait_reply_pool_has_free() -> bool { ROOM.get() }

struct ExecNtHandler { current_badge: u64, retained_reply_badge: Option<u64> }

#[path = "../../../components/ntos-executive/src/caller_reply_room.rs"]
mod caller_reply_room;

#[test]
fn a_kept_call_needs_no_other_reply_and_nobody_else_profits() {
    let mut handler = ExecNtHandler { current_badge: 29, retained_reply_badge: None };
    let can_wait = |handler: &ExecNtHandler| unsafe { handler.caller_can_wait() };
    assert!(can_wait(&handler));
    ROOM.set(false);
    assert!(!can_wait(&handler));
    let seen = handler.with_retained_reply(29, |handler| {
        let own = can_wait(handler);
        handler.current_badge = 30;
        let other = can_wait(handler);
        handler.current_badge = 29;
        (own, other)
    });
    assert_eq!(seen, (true, false));
    assert!(!can_wait(&handler), "the next call of the thread has a Reply of its own");
}

#[test]
fn a_resumed_open_asks_for_its_own_reply() {
    const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
    const QUERY: &str = include_str!("../../../components/ntos-executive/src/exec_attribute_query.rs");
    const RESUMED: &str = include_str!("../../../components/ntos-executive/src/native_file_target_open_work.rs");
    let slice = |text: &'static str, from: &str, to: &str| text.split_once(from).unwrap().1
        .split_once(to).unwrap().0;
    let create = slice(HANDLER, "unsafe fn registered_create_file(", "\n    }\n");
    let query = slice(QUERY, "unsafe fn query_mounted_attributes_on_target(", "\n    }\n");
    for body in [create, query] {
        assert!(body.contains("!self.caller_can_wait()"));
        assert!(!body.contains("wait_reply_pool_has_free()"));
    }
    let resumed = slice(RESUMED, "Phase::Resolved(resolved) => {", "Phase::ReplyReady(status) => {");
    assert!(resumed.contains("handler.with_retained_reply(work.badge, |handler|"));
}
