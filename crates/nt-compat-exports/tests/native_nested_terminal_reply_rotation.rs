//! #1091, KVM 51766631258 boot 1: a nested restore displaced its parent on Reply 83338 and
//! completed after the same dispatch had adopted Reply 83484. Admission took the current Reply,
//! but retirement still wanted the original one. The terminal could never retire: it held its
//! lane and re-armed the resume wake until the boot ended.

use std::{
    fs,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

const TERMINAL: &str = include_str!("../../../components/ntos-executive/src/component_terminal.rs");

fn function(declaration: &str) -> &'static str {
    let start = TERMINAL.find(declaration).expect("native function");
    let end = TERMINAL[start..].find("\n}\n").expect("function end");
    &TERMINAL[start..start + end + 2]
}

#[test]
fn nested_terminal_retires_on_the_reply_its_dispatch_adopted() {
    let source = r#"
        const COMPONENT_EXECUTION_LANE_CAPACITY: usize = 64;
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct Lane { index: u32, generation: u64 }
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct PeerRoute(u64);
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct LaneDispatchIdentity { lane: Lane, epoch: u64 }
        /// The real identity binds the lane's Reply, so a terminal admitted on another differs.
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct TerminalIdentity { lane: Lane, reply: u64 }
        impl TerminalIdentity { fn lane(self) -> Lane { self.lane } }
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum SharedReturn { Complete }
        struct PendingSharedReturn { reply: u64, ready: bool }
        impl PendingSharedReturn {
            fn new(_: PeerRoute, _: LaneDispatchIdentity, reply: u64, _: SharedReturn,
                ready: bool, _: Option<()>,
                _: Option<nested_restore_owner::NestedRestoreOwnerTicket>, _: Option<()>,
            ) -> Option<Self> { Some(Self { reply, ready }) }
        }
        static mut PENDING_SHARED_RETURNS:
            [Option<PendingSharedReturn>; COMPONENT_EXECUTION_LANE_CAPACITY] =
            [const { None }; COMPONENT_EXECUTION_LANE_CAPACITY];
        mod nested_restore_owner {
            use super::*;
            #[derive(Clone, Copy)]
            pub struct Scope;
            impl Scope {
                pub fn route(self) -> PeerRoute { ROUTE }
                pub fn dispatch(self) -> LaneDispatchIdentity { DISPATCH }
            }
            #[derive(Clone, Copy)]
            pub struct Key;
            impl Key {
                pub fn scope(self) -> Scope { Scope }
                #[allow(dead_code)]
                pub fn parent_reply(self) -> u64 { PARENT_REPLY }
            }
            #[derive(Clone, Copy)]
            pub struct NestedRestoreOwnerTicket;
            impl NestedRestoreOwnerTicket { pub fn key(self) -> Key { Key } }
            pub unsafe fn can_retire_terminal(
                _: NestedRestoreOwnerTicket, identity: TerminalIdentity,
            ) -> bool { identity == ADMITTED }
        }
        const LANE: Lane = Lane { index: 48, generation: 1 };
        const ROUTE: PeerRoute = PeerRoute(1152921504606847028);
        const DISPATCH: LaneDispatchIdentity = LaneDispatchIdentity { lane: LANE, epoch: 158935 };
        const PARENT_REPLY: u64 = 83338;
        const CURRENT_REPLY: u64 = 83484;
        const ADMITTED: TerminalIdentity = TerminalIdentity { lane: LANE, reply: CURRENT_REPLY };
        __RESERVE__
        unsafe fn offer(identity: TerminalIdentity, route: PeerRoute,
            dispatch: LaneDispatchIdentity) -> bool {
            reserve_nested_restore_shared_return(identity, route, dispatch, CURRENT_REPLY,
                SharedReturn::Complete, nested_restore_owner::NestedRestoreOwnerTicket)
        }
        fn main() { unsafe {
            // Another terminal, route or dispatch reserves nothing.
            assert!(!offer(TerminalIdentity { reply: PARENT_REPLY, ..ADMITTED }, ROUTE, DISPATCH));
            assert!(!offer(ADMITTED, PeerRoute(1), DISPATCH));
            assert!(!offer(ADMITTED, ROUTE, LaneDispatchIdentity { epoch: 158936, ..DISPATCH }));
            let row = &*core::ptr::addr_of!(PENDING_SHARED_RETURNS[48]);
            assert!(row.is_none());
            assert!(offer(ADMITTED, ROUTE, DISPATCH), "the admitted terminal must retire");
            let row = (&*core::ptr::addr_of!(PENDING_SHARED_RETURNS[48])).as_ref().unwrap();
            assert_eq!((row.reply, row.ready), (CURRENT_REPLY, false));
            assert!(!offer(ADMITTED, ROUTE, DISPATCH), "one reservation per lane");
        } }
    "#
    .replace(
        "__RESERVE__",
        function("unsafe fn reserve_nested_restore_shared_return("),
    );
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "nested-terminal-reply-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir(&dir).unwrap();
    let (input, binary) = (dir.join("fixture.rs"), dir.join("fixture"));
    fs::write(&input, source).unwrap();
    let compile = Command::new("rustc")
        .arg("--edition=2021")
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compile.status.success(),
        "{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(&binary).output().unwrap();
    fs::remove_dir_all(&dir).unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn a_terminal_kept_by_retirement_is_always_reported() {
    let retire = function("unsafe fn retire_acknowledged(");
    for (at, _) in retire.match_indices("return 0;") {
        let before = retire[..at].trim_end().trim_end_matches(';');
        let statement = &before[before.rfind(';').unwrap_or(0)..];
        assert!(
            statement.contains("report_retained_failure("),
            "silent refusal: {}",
            &retire[at.saturating_sub(160)..at]
        );
    }
}
