//! Boot 46640045586 received a new GUI Call after the nested service Reply was accepted.
//! Execute the native current-Reply admission and post-claim guard with exact identities.

use std::{
    fs,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

const OWNER: &str = include_str!("../../../components/ntos-executive/src/nested_restore_owner.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");

fn function(source: &str, declaration: &str) -> String {
    let start = source
        .find(declaration)
        .expect("native GUI admission function");
    let open = start + source[start..].find('{').expect("function body");
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return source[start..=open + offset].to_owned();
                }
            }
            _ => {}
        }
    }
    panic!("unterminated native GUI admission function")
}

fn ready_guard() -> &'static str {
    let start = "reply.route() != Some(ticket.key.scope().route())";
    let at = OWNER.find(start).expect("native ready GUI guard");
    let tail = &OWNER[at..];
    tail[..tail
        .find("\n            {")
        .expect("end of native ready GUI guard")]
        .trim()
}

#[test]
fn next_gui_call_uses_its_current_reply_after_the_parent_reply_was_accepted() {
    let matches_channel = function(
        PUMP,
        "pub(crate) fn matches_channel(self, channel: &PumpChannel) -> bool",
    );
    let matches_current = function(PUMP, "pub(crate) unsafe fn matches_current(");
    assert!(OWNER.contains("copyout.matches_current("));
    let source = r#"
        use std::sync::atomic::{AtomicU64, Ordering};
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct Route { badge: u64, generation: u64 }
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct Dispatch { lane: u64, generation: u64, epoch: u64 }
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct PhysicalSource { domain: u64, generation: u64, pml4: u64, tcb: u64 }
        const ROUTE: Route = Route { badge: 1152921504606847028, generation: 1 };
        const DISPATCH: Dispatch = Dispatch { lane: 48, generation: 1, epoch: 200576 };
        const SOURCE: PhysicalSource = PhysicalSource {
            domain: 9, generation: 4, pml4: 0x1000, tcb: 361137,
        };
        static CURRENT_REPLY: AtomicU64 = AtomicU64::new(79432);
        mod nt_component_suspension {
            pub mod peer_registry { pub type PeerRoute = crate::Route; }
            pub type LaneDispatchIdentity = crate::Dispatch;
        }
        mod shared_ingress { pub mod owner { pub mod runtime {
            use crate::{Dispatch, PhysicalSource, PumpChannel, Route, CURRENT_REPLY,
                DISPATCH, ROUTE, SOURCE, Ordering};
            pub fn channel_route(channel: &PumpChannel) -> Result<Option<Route>, ()> {
                Ok(channel.ingress_route)
            }
            pub fn physical_source(route: Route) -> Result<PhysicalSource, ()> {
                (route == ROUTE).then_some(SOURCE).ok_or(())
            }
            pub fn dispatch(route: Route) -> Result<Dispatch, ()> {
                (route == ROUTE).then_some(DISPATCH).ok_or(())
            }
            pub fn current_reply(route: Route) -> Result<u64, ()> {
                (route == ROUTE).then(|| CURRENT_REPLY.load(Ordering::Relaxed)).ok_or(())
            }
        } } }
        #[derive(Clone, Copy)]
        struct PumpChannel { ingress_route: Option<Route>, tcb: u64, client_pi: u64,
            client_generation: u64, pml4: u64 }
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum CaptureState { BusyNoEffect, Stale }
        #[derive(Clone, Copy)]
        struct GuiCopyoutPending { route: Route, dispatch: Dispatch, reply_cap: u64,
            tcb: u64, client_pi: u64, client_generation: u64, generation: u64,
            physical_source: PhysicalSource, capture_state: CaptureState }
        impl GuiCopyoutPending {
            __MATCHES_CHANNEL__
            __MATCHES_CURRENT__
        }
        #[derive(Clone, Copy)]
        struct Scope { route: Route, dispatch: Dispatch }
        impl Scope {
            fn route(self) -> Route { self.route }
            fn dispatch(self) -> Dispatch { self.dispatch }
        }
        struct Key { scope: Scope, parent_reply: u64 }
        impl Key {
            fn scope(&self) -> Scope { self.scope }
            fn parent_reply(&self) -> u64 { self.parent_reply }
        }
        struct Ticket { key: Key }
        #[derive(Clone, Copy)]
        struct Reply { route: Option<Route>, reply_cap: u64, tcb: u64,
            client_pi: u64, client_generation: u64 }
        impl Reply {
            fn from_pending(pending: GuiCopyoutPending) -> Self {
                Self { route: Some(pending.route), reply_cap: pending.reply_cap,
                    tcb: pending.tcb, client_pi: pending.client_pi,
                    client_generation: pending.client_generation }
            }
            fn route(self) -> Option<Route> { self.route }
            fn reply_cap(self) -> u64 { self.reply_cap }
            fn matches_channel(self, channel: &PumpChannel) -> bool {
                self.route == channel.ingress_route && self.tcb == channel.tcb
                    && self.client_pi == channel.client_pi
                    && self.client_generation == channel.client_generation
            }
        }
        struct Claim { reply_cap: u64 }
        impl Claim { fn reply_cap(&self) -> u64 { self.reply_cap } }
        fn pending_accepts(copyout: GuiCopyoutPending,
                           channel: &PumpChannel, ticket: &Ticket) -> bool {
            copyout.capture_state == CaptureState::BusyNoEffect
                && unsafe { copyout.matches_current(channel,
                    ticket.key.scope().route(), ticket.key.scope().dispatch()) }
        }
        fn claim(reply: Reply, channel: &PumpChannel, dispatch: Dispatch) -> Option<Claim> {
            let route = reply.route()?;
            (reply.matches_channel(channel)
                && shared_ingress::owner::runtime::channel_route(channel).ok().flatten()
                    == Some(route)
                && shared_ingress::owner::runtime::dispatch(route).ok() == Some(dispatch)
                && shared_ingress::owner::runtime::current_reply(route).ok()
                    == Some(reply.reply_cap()))
                .then_some(Claim { reply_cap: reply.reply_cap() })
        }
        fn ready_accepts(reply: Reply, channel: &PumpChannel, ticket: &Ticket) -> bool {
            let Some(claim) = claim(reply, channel, ticket.key.scope().dispatch())
                else { return false; };
            !(__READY_GUARD__)
        }
        fn main() {
            const OLD_REPLY: u64 = 79471;
            const NEXT_REPLY: u64 = 79432;
            let channel = PumpChannel { ingress_route: Some(ROUTE), tcb: SOURCE.tcb,
                client_pi: 22, client_generation: 17, pml4: SOURCE.pml4 };
            let ticket = Ticket { key: Key { scope: Scope { route: ROUTE,
                dispatch: DISPATCH }, parent_reply: OLD_REPLY } };
            let next = GuiCopyoutPending { route: ROUTE, dispatch: DISPATCH,
                reply_cap: NEXT_REPLY, tcb: channel.tcb, client_pi: channel.client_pi,
                client_generation: channel.client_generation, generation: 3,
                physical_source: SOURCE, capture_state: CaptureState::BusyNoEffect };
            assert_ne!(NEXT_REPLY, ticket.key.parent_reply());
            assert!(pending_accepts(next, &channel, &ticket));
            assert!(ready_accepts(Reply::from_pending(next), &channel, &ticket));
            assert!(!pending_accepts(GuiCopyoutPending { reply_cap: OLD_REPLY, ..next },
                &channel, &ticket));
            assert!(!pending_accepts(GuiCopyoutPending { reply_cap: NEXT_REPLY + 1, ..next },
                &channel, &ticket));
            assert!(!pending_accepts(GuiCopyoutPending {
                route: Route { generation: 2, ..ROUTE }, ..next }, &channel, &ticket));
            assert!(!pending_accepts(GuiCopyoutPending {
                dispatch: Dispatch { epoch: DISPATCH.epoch + 1, ..DISPATCH }, ..next },
                &channel, &ticket));
            assert!(!pending_accepts(GuiCopyoutPending {
                tcb: SOURCE.tcb + 1, ..next }, &channel, &ticket));
            assert!(!pending_accepts(GuiCopyoutPending {
                client_generation: channel.client_generation + 1, ..next },
                &channel, &ticket));
            assert!(!pending_accepts(GuiCopyoutPending {
                physical_source: PhysicalSource { generation: SOURCE.generation + 1,
                    ..SOURCE }, ..next }, &channel, &ticket));
            assert!(!pending_accepts(GuiCopyoutPending {
                capture_state: CaptureState::Stale, ..next }, &channel, &ticket));
            assert!(!ready_accepts(Reply::from_pending(GuiCopyoutPending {
                reply_cap: OLD_REPLY, ..next }), &channel, &ticket));
            assert!(!ready_accepts(Reply::from_pending(GuiCopyoutPending {
                reply_cap: NEXT_REPLY + 1, ..next }), &channel, &ticket));
            assert!(!ready_accepts(Reply::from_pending(GuiCopyoutPending {
                tcb: SOURCE.tcb + 1, ..next }), &channel, &ticket));
        }
    "#
    .replace("__MATCHES_CHANNEL__", &matches_channel)
    .replace("__MATCHES_CURRENT__", &matches_current)
    .replace("__READY_GUARD__", ready_guard());
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "nested-gui-reply-red-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir(&dir).unwrap();
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture");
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
        "fixture compile: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(&binary).output().unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(
        run.status.success(),
        "native guard failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}
