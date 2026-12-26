//! #1215: the Reply of a client that died in a win32k wait is retired by its owner. The shared
//! ingress owns the Reply of every hosted call, and a direct delete of it is refused.
//!
//! The fixture compiles the production retirement effects.

const RETURN: &str = include_str!("../../../components/ntos-executive/src/component_return.rs");
const PARKED: &str = include_str!("../../../components/ntos-executive/src/parked_reply.rs");

fn item<'a>(source: &'a str, declaration: &str) -> &'a str {
    let at = source.find(declaration).unwrap_or_else(|| panic!("missing {declaration}"));
    &source[at..at + source[at..].find("\n}\n").expect("end of item") + 3]
}

#[test]
fn an_abandoned_reply_is_cancelled_and_released_by_its_owner() {
    let source = format!(
        "{SUPPORT}\nmod parked_reply {{ use crate::*;\n{}\n{}\n}}\n{}\n{}\n{}\n{CASES}",
        item(PARKED, "pub(crate) unsafe fn validate_saved("),
        item(PARKED, "pub(crate) unsafe fn revoke("),
        item(RETURN, "fn invocation_outcome("), item(RETURN, "unsafe fn invoke("),
        item(RETURN, "unsafe fn invoke_at_ingress("));
    let directory = std::env::temp_dir().join(format!("nt-abandoned-reply-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (input, binary) = (directory.join("fixture.rs"), directory.join("fixture"));
    std::fs::write(&input, source).unwrap();
    let compiled = std::process::Command::new(std::env::var("RUSTC").unwrap_or("rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = std::process::Command::new(&binary).arg("--test-threads=1").output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(ran.status.success(), "{}{}", String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr));
}

const SUPPORT: &str = r##"
#![allow(static_mut_refs)]
use core::sync::atomic::{AtomicU64, Ordering};
#[derive(Clone, Copy, Debug, PartialEq)] enum RetirementEffect { Delete, Retype, ReleasePool }
#[derive(Clone, Copy, Debug, PartialEq)] enum RetirementOutcome {
    Acknowledged, NoEffects(u32), Indeterminate(u32) }
mod nt_fs { pub const STATUS_INVALID_HANDLE: u32 = 0xc000_0008; }
mod nt_status {
    pub struct NtStatus(i32);
    impl NtStatus { pub const UNSUCCESSFUL: Self = Self(0xc000_0001u32 as i32);
        pub fn raw(self) -> i32 { self.0 } }
}
mod nt_component_suspension { #[derive(PartialEq)] pub enum RootReplySlotState { Used } }
static REPLY_MAIN_SLOT: AtomicU64 = AtomicU64::new(1);
struct Pool; #[derive(Clone, Copy)] struct Slot(usize);
impl Slot { fn slot(self) -> usize { self.0 } }
impl Pool {
    fn find_cap(&self, cap: u64) -> Option<Slot> { Some(Slot(cap as usize)) }
    fn state(&self, slot: Slot) -> Result<nt_component_suspension::RootReplySlotState, ()> {
        if unsafe { FREED.contains(&slot.0) } { return Err(()) }
        Ok(nt_component_suspension::RootReplySlotState::Used)
    }
}
fn wait_reply_pool_ref() -> Pool { Pool }
static mut FREED: Vec<usize> = Vec::new();
static mut EFFECTS: Vec<&str> = Vec::new();
/// The ingress owns this Reply, and its Call is in this state.
const HOSTED: u64 = 40;
#[derive(PartialEq)] enum Call { Live, Busy, Cancelled, Released }
static mut CALL: Call = Call::Live;
const CAP_INIT_UNTYPED: u64 = 0; const OBJ_REPLY: u64 = 0;
unsafe fn cnode_delete_r(cap: u64) -> u64 {
    if cap == HOSTED { return u64::MAX; }
    EFFECTS.push("delete"); 0
}
unsafe fn untyped_retype_r(_: u64, _: u64, _: u64, _: u64, cap: u64) -> u64 {
    assert_ne!(cap, HOSTED); EFFECTS.push("retype"); 0
}
unsafe fn wait_reply_pool_mark_free(slot: usize) -> bool {
    assert_ne!(slot as u64, HOSTED, "a later receive checkpoint frees the ingress's Reply");
    FREED.push(slot); true
}
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    use crate::*;
    pub unsafe fn owns_hosted_reply(cap: u64) -> bool { cap == HOSTED }
    pub unsafe fn cancel_hosted(_: u64) -> Result<(), ()> {
        match CALL {
            Call::Live => { CALL = Call::Cancelled; EFFECTS.push("cancel"); Ok(()) }
            Call::Cancelled => Ok(()),
            _ => Err(()),
        }
    }
    pub unsafe fn hosted_reply_cancelled(_: u64) -> bool { CALL == Call::Cancelled }
    pub unsafe fn release_hosted_reply(_: u64) -> Result<(), ()> {
        if CALL != Call::Cancelled { return Err(()) }
        CALL = Call::Released; EFFECTS.push("release"); Ok(())
    }
} } } }
"##;

const CASES: &str = r##"
use RetirementEffect::*; use RetirementOutcome::*;
unsafe fn start(call: Call) { CALL = call; FREED.clear(); EFFECTS.clear(); }
#[test]
fn the_ingress_ends_its_own_call() { unsafe {
    start(Call::Live);
    for effect in [Delete, Retype, ReleasePool] {
        assert_eq!(invoke(effect, HOSTED), Acknowledged, "{effect:?}");
    }
    assert_eq!(EFFECTS, ["cancel", "release"]);
    // Thread termination cancels the Call before the wait's Reply is retired.
    start(Call::Cancelled);
    for effect in [Delete, Retype, ReleasePool] {
        assert_eq!(invoke(effect, HOSTED), Acknowledged, "{effect:?}");
    }
    assert_eq!(EFFECTS, ["release"]);
} }
#[test]
fn a_refusal_changes_nothing_and_may_be_repeated() { unsafe {
    start(Call::Busy);
    assert!(matches!(invoke(Delete, HOSTED), NoEffects(_)));
    assert!(matches!(invoke(Retype, HOSTED), NoEffects(_)));
    assert!(matches!(invoke(ReleasePool, HOSTED), NoEffects(_)));
    assert!(EFFECTS.is_empty() && FREED.is_empty());
    CALL = Call::Live;
    assert_eq!(invoke(Delete, HOSTED), Acknowledged);
} }
#[test]
fn a_reply_of_the_root_is_deleted_retyped_and_freed() { unsafe {
    start(Call::Live);
    for effect in [Delete, Retype, ReleasePool] {
        assert_eq!(invoke(effect, 41), Acknowledged, "{effect:?}");
    }
    assert_eq!((EFFECTS.as_slice(), FREED.as_slice()), (&["delete", "retype"][..], &[41][..]));
} }
"##;
