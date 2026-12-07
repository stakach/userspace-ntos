//! Exercise the native terminal's abandoned-client branch with an entered ARG lease.
//! An abandoned client needs no copyback, but a provider terminal still owns its stages.

use std::process::Command;

const SOURCE: &str = include_str!("../../../components/ntos-executive/src/component_terminal.rs");

fn abandoned_output_branch() -> String {
    let (_, output) = SOURCE
        .split_once("unsafe fn process_output(")
        .expect("native terminal output boundary");
    let start = output
        .find("    if continuation.return_target.is_abandoned()")
        .expect("abandoned hosted terminal branch");
    let end = output[start..]
        .find("\n    assert!(continuation.return_target.can_resume()")
        .map(|offset| start + offset)
        .expect("ordinary terminal output follows abandoned branch");
    let branch = &output[start..end];
    assert!(branch.contains("NativeReturn::Hosted(dispatch)"));
    assert!(branch.contains("win32k_bulk_mapping::complete_dispatch("));
    let function = format!(
        "unsafe fn process_abandoned_output(continuation: HostedNativeContinuation, \
         terminal: &NativeTerminal) -> Result<(), u32> {{\n{branch}\nOk(())\n}}"
    );
    syn::parse_str::<syn::ItemFn>(&function).expect("complete production abandoned branch");
    function
}

#[test]
fn abandoned_provider_terminal_retires_only_exact_owned_stages() {
    let fixture = format!("{}\n{}\n{}", MOCKS, abandoned_output_branch(), CASES);
    let directory = std::env::temp_dir().join(format!(
        "nt-native-abandoned-arg-capture-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native abandoned terminal fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "native abandoned terminal regression:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

const MOCKS: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

static INPUT_LEASE: AtomicBool = AtomicBool::new(false);
static PARKED_OUTPUT: AtomicBool = AtomicBool::new(false);
static CLIENT_WRITES: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy)]
struct Client { pi: u64, generation: u64 }

#[derive(Clone, Copy)]
struct Pending { client: Client }
impl Pending { fn client(self) -> Client { self.client } }

#[derive(Clone, Copy)]
struct ReturnTarget { abandoned: bool }
impl ReturnTarget { fn is_abandoned(self) -> bool { self.abandoned } }

#[derive(Clone, Copy)]
enum HostedContinuationDestination { Win32k, InitialThread(u64) }

#[derive(Clone, Copy)]
struct HostedNativeContinuation {
    return_target: ReturnTarget,
    destination: HostedContinuationDestination,
    pending: Pending,
}

#[derive(Clone, Copy)]
struct DispatchContext { dispatch_id: u64, client_generation: u64 }

#[derive(Clone, Copy, PartialEq, Eq)]
struct SharedPageClientIdentity { pi: u64, generation: u64 }

#[derive(Clone, Copy)]
struct SharedPageLeaseIdentity { dispatch: DispatchContext, client: SharedPageClientIdentity }

#[derive(Clone, Copy)]
pub enum DispatchReturn { HandlerReturned(u64), Refused(u64), NotEntered(u64) }

#[derive(Clone, Copy)]
struct CompletedWin32kDispatch {
    dispatch_context: Option<DispatchContext>,
    arg_client: Option<SharedPageClientIdentity>,
    dispatch_return: Option<DispatchReturn>,
    status: u64,
}
impl CompletedWin32kDispatch {
    fn arg_lease(self) -> Option<SharedPageLeaseIdentity> {
        Some(SharedPageLeaseIdentity {
            dispatch: self.dispatch_context?, client: self.arg_client?,
        })
    }
}

impl DispatchReturn {
    fn handler_value(self) -> Option<u64> {
        match self { Self::HandlerReturned(value) => Some(value), _ => None }
    }
    fn completes(self, result: u64) -> bool {
        match self {
            Self::HandlerReturned(value) | Self::NotEntered(value) => value == result,
            Self::Refused(_) => false,
        }
    }
}

#[derive(Clone, Copy)]
enum NativeReturn { Hosted(CompletedWin32kDispatch), Incomplete }

struct NativeTerminal {
    returned: NativeReturn,
    status: u64,
    rejected_repark: Option<()>,
    capture_refused: Option<()>,
    callback: Option<()>,
}

mod nt_process { pub const STATUS_INVALID_HANDLE: u32 = 0xc000_0008; }

mod nt_user_callback { pub use super::DispatchReturn; }

mod win32k_glue {
    use super::*;
    pub fn shared_page_client_identity(client: Client) -> SharedPageClientIdentity {
        SharedPageClientIdentity { pi: client.pi, generation: client.generation }
    }
}

mod win32k_bulk_mapping {
    use super::*;
    pub fn complete_dispatch(
        context: DispatchContext, _: u64, generation: u64,
        returned: Option<DispatchReturn>, result: u64,
    ) -> bool {
        context.client_generation == generation
            && returned.is_some_and(|returned| returned.completes(result))
    }
}

// Mock the native effect boundaries so this fixture observes actual calls made by
// component_terminal::process_output, rather than searching its text for names.
mod win32k_arg_capture {
    use super::*;
    pub fn can_complete_dispatch(
        dispatch_id: u64, exact: Option<SharedPageLeaseIdentity>,
        returned: Option<DispatchReturn>, result: u64,
    ) -> Result<(), u32> {
        if !INPUT_LEASE.load(Ordering::SeqCst)
            || exact.is_none_or(|identity| identity.dispatch.dispatch_id != dispatch_id)
            || !returned.is_some_and(|returned| returned.completes(result))
        { return Err(nt_process::STATUS_INVALID_HANDLE); }
        Ok(())
    }
    pub fn complete_dispatch(
        dispatch_id: u64, exact: Option<SharedPageLeaseIdentity>,
        returned: Option<DispatchReturn>, result: u64, outputs_settled: bool,
    ) -> Result<(), u32> {
        if !outputs_settled { return Err(nt_process::STATUS_INVALID_HANDLE); }
        can_complete_dispatch(dispatch_id, exact, returned, result)?;
        INPUT_LEASE.store(false, Ordering::SeqCst);
        Ok(())
    }
}

mod win32k_staged_output {
    use super::*;
    pub fn can_discard_abandoned(_: u64) -> bool { PARKED_OUTPUT.load(Ordering::SeqCst) }
    pub fn discard_abandoned(_: u64) {
        PARKED_OUTPUT.store(false, Ordering::SeqCst);
    }
}
"#;

const CASES: &str = r#"
fn terminal(returned: Option<DispatchReturn>, status: u64, generation: u64) -> NativeTerminal {
    NativeTerminal {
        returned: NativeReturn::Hosted(CompletedWin32kDispatch {
            dispatch_context: Some(DispatchContext { dispatch_id: 91, client_generation: generation }),
            arg_client: Some(SharedPageClientIdentity { pi: 8, generation }),
            dispatch_return: returned,
            status,
        }),
        status,
        rejected_repark: None,
        capture_refused: None,
        callback: None,
    }
}

fn abandoned() -> HostedNativeContinuation {
    HostedNativeContinuation {
        return_target: ReturnTarget { abandoned: true },
        destination: HostedContinuationDestination::Win32k,
        pending: Pending { client: Client { pi: 8, generation: 7 } },
    }
}

fn reset_stages() {
    INPUT_LEASE.store(true, Ordering::SeqCst);
    PARKED_OUTPUT.store(true, Ordering::SeqCst);
    CLIENT_WRITES.store(0, Ordering::SeqCst);
}

#[test]
fn exact_abandoned_terminal_retires_input_and_disposes_output_without_client_write() {
    // #670: a provider refusal before the handler is an exact terminal too.
    for returned in [DispatchReturn::HandlerReturned(17), DispatchReturn::NotEntered(17)] {
        reset_stages();
        let result = unsafe {
            process_abandoned_output(abandoned(), &terminal(Some(returned), 17, 7))
        };
        assert_eq!(result, Ok(()));
        assert!(!INPUT_LEASE.load(Ordering::SeqCst),
            "exact abandoned terminal kept an entered ARG capture lease");
        assert!(!PARKED_OUTPUT.load(Ordering::SeqCst),
            "exact abandoned terminal kept a captured output plan");
        assert_eq!(CLIENT_WRITES.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn missing_mismatched_or_uncertain_terminal_retains_both_stages() {
    for (returned, status, generation) in [
        (None, 17, 7),
        (Some(DispatchReturn::HandlerReturned(18)), 17, 7),
        (Some(DispatchReturn::Refused(17)), 17, 7),
        (Some(DispatchReturn::HandlerReturned(17)), 17, 8),
    ] {
        reset_stages();
        let result = unsafe {
            process_abandoned_output(abandoned(), &terminal(returned, status, generation))
        };
        assert_eq!(result, Err(nt_process::STATUS_INVALID_HANDLE));
        assert!(INPUT_LEASE.load(Ordering::SeqCst));
        assert!(PARKED_OUTPUT.load(Ordering::SeqCst));
        assert_eq!(CLIENT_WRITES.load(Ordering::SeqCst), 0);
    }
}
"#;
