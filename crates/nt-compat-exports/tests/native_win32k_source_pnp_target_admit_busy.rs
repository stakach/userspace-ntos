//! Execute the native PnP Admit prefix against a component-held provider-pool lock.
//! A target preflight must retain the captured packet and physical Reply on Busy.

use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use syn::{
    visit::{self, Visit},
    Expr, Item,
};

const PNP: &str =
    include_str!("../../../components/ntos-executive/src/hosted_kernel_win32k_source_pnp.rs");
const IOCTL: &str =
    include_str!("../../../components/ntos-executive/src/hosted_kernel_win32k_source_ioctl.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let first = source.find(start).expect("native source start");
    let last = source[first..].find(end).expect("native source end") + first;
    &source[first..last]
}

fn method<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect("native target capture method");
    let open = source[start..].find('{').expect("native method body") + start;
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("complete native target capture method");
}

fn fixture_source() -> String {
    let hosted_lock = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-hosted-runtime/src/hosted_pool_lock.rs");
    let target_capture = method(IOCTL, "    pub(super) unsafe fn try_capture(");
    let admit_prefix = between(
        PNP,
        "            CapturePhase::Admit => {",
        "                let status = finish_capture(",
    );
    format!(
        "#[path = {hosted_lock:?}] mod hosted_pool_lock;\n\
         {MOCKS}\n\
         mod hosted_kernel_win32k_source_ioctl {{\n\
             use super::*;\n\
             pub enum Target {{ None, Stack {{ va: u64, alias: u64, len: u64 }}, Stable(u64) }}\n\
             impl Target {{\n{target_capture}\n}}\n\
         }}\n\
         mod pnp {{\n\
             use super::*;\n\
             impl CaptureWork {{\n\
                 pub(super) unsafe fn admit(&mut self, handler: *mut ExecNtHandler) -> CaptureStep {{\n\
                     match self.phase {{\n\
{admit_prefix}\n\
                         self.transferred = Some((packet_lease, packet));\n\
                         TRANSFERS.fetch_add(1, Ordering::Relaxed);\n\
                         CaptureStep::Transferred\n\
                     }},\n\
                     _ => CaptureStep::Wait,\n\
                     }}\n\
                 }}\n\
             }}\n\
         }}\n\
         {CASE}"
    )
}

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn pnp_target_admit_retains_packet_until_pool_preflight_completes() {
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-pnp-target-admit-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture");
    std::fs::write(&input, fixture_source()).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native PnP admission fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );

    let mut child = Command::new(&binary)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("root blocked on a component-held provider-pool lock");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "native PnP admission behavior:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[derive(Default)]
struct Calls(Vec<(String, String)>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(path) = call.func.as_ref() {
            let mut parts = path.path.segments.iter().rev();
            if let (Some(method), Some(owner)) = (parts.next(), parts.next()) {
                self.0
                    .push((owner.ident.to_string(), method.ident.to_string()));
            }
        }
        visit::visit_expr_call(self, call);
    }
}

#[test]
fn pnp_admit_preflights_before_transfer_and_finish_does_not_reacquire() {
    let admit = between(
        PNP,
        "            CapturePhase::Admit => {",
        "            CapturePhase::ReadyReply => {",
    );
    let preflight = admit
        .find("Target::try_capture")
        .expect("PnP target preflight must be in the retained Admit phase");
    let transfer = admit
        .find("request_packet.take()")
        .expect("one exact request packet transfer");
    assert!(
        preflight < transfer,
        "target Busy must leave the packet with CaptureWork"
    );

    let finish = syn::parse_file(PNP)
        .expect("native PnP source parses")
        .items
        .into_iter()
        .find_map(|item| match item {
            Item::Fn(function) if function.sig.ident == "finish_capture" => Some(function),
            _ => None,
        })
        .expect("native finish_capture function");
    let mut calls = Calls::default();
    calls.visit_item_fn(&finish);
    assert!(
        !calls
            .0
            .iter()
            .any(|(owner, method)| owner == "Target"
                && (method == "capture" || method == "try_capture")),
        "finish_capture must consume its preflight target without reacquiring the pool"
    );
}

const MOCKS: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
type Route = u64;
static POOL_LOCK: AtomicU64 = AtomicU64::new(0);
static ROOT_YIELDS: AtomicU64 = AtomicU64::new(0);
static TRANSFERS: AtomicU64 = AtomicU64::new(0);
static TARGET_CAPTURES: AtomicU64 = AtomicU64::new(0);
const STATUS_INVALID_PARAMETER: i32 = -1;
const STATUS_INSUFFICIENT_RESOURCES: i32 = -2;

mod win32k_glue {
    pub fn win32k_stack_alias_for_route(_: u64, _: u64, _: u64) -> Option<u64> { None }
}
mod win32k_subsystem {
    use super::*;
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum RootPoolError {
        BusyNoEffect, InvalidIdentity, InsufficientResources, Indeterminate,
    }
    pub mod file_ioctl_target {
        use super::*;
        pub unsafe fn try_capture_root_output(
            _: u64, _: u64,
        ) -> Result<Option<u64>, RootPoolError> {
            hosted_pool_lock::try_acquire_hosted_pool_lock(
                &POOL_LOCK, hosted_pool_lock::HostedPoolLockHolder::Root,
            ).map_err(|_| RootPoolError::BusyNoEffect)?;
            TARGET_CAPTURES.fetch_add(1, Ordering::Relaxed);
            hosted_pool_lock::release_hosted_pool_lock(
                &POOL_LOCK, hosted_pool_lock::HostedPoolLockHolder::Root,
            ).unwrap();
            Ok(Some(0x8000))
        }
    }
}
struct ExecNtHandler;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CapturePhase { Admit, ReadyReply }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CaptureStep { Wait, Progress, Transferred }
#[derive(Clone, Copy)]
struct Request { iosb_va: u64 }
struct CaptureWork {
    phase: CapturePhase,
    channel: u64, route: Route, dispatch: u64, reply: u64, token: u64,
    packet_address: u64, stack_pointer: u64,
    request: Option<Request>,
    request_packet: Option<(u64, Vec<u8>)>,
    source_lease: Option<u64>, relation_lease: Option<u64>,
    transferred: Option<(u64, Vec<u8>)>,
    uncertain: bool, status: i32,
}
impl CaptureWork {
    fn fail(&mut self, status: i32) -> CaptureStep {
        self.status = status;
        self.phase = CapturePhase::ReadyReply;
        CaptureStep::Progress
    }
}
"#;

const CASE: &str = r#"
fn main() {
    let exact_packet = vec![3, 1, 4, 1, 5];
    let mut work = CaptureWork {
        phase: CapturePhase::Admit,
        channel: 7, route: 11, dispatch: 13, reply: 17, token: 19,
        packet_address: 0x6000, stack_pointer: 0x7000,
        request: Some(Request { iosb_va: 0x8000 }),
        request_packet: Some((23, exact_packet.clone())),
        source_lease: Some(29), relation_lease: Some(31),
        transferred: None, uncertain: false, status: 0,
    };
    let component = hosted_pool_lock::HostedPoolLockHolder::Component {
        stack_pointer: 0x53a0_1000,
    };
    hosted_pool_lock::try_acquire_hosted_pool_lock(&POOL_LOCK, component).unwrap();
    assert_eq!(unsafe { work.admit(1 as *mut ExecNtHandler) }, CaptureStep::Wait);
    assert_eq!(POOL_LOCK.load(Ordering::Acquire), component.word());
    assert_eq!(ROOT_YIELDS.load(Ordering::Relaxed), 0);
    assert_eq!(TRANSFERS.load(Ordering::Relaxed), 0);
    assert_eq!(TARGET_CAPTURES.load(Ordering::Relaxed), 0);
    assert_eq!(work.request_packet, Some((23, exact_packet.clone())));
    assert_eq!((work.route, work.dispatch, work.reply, work.token), (11, 13, 17, 19));
    assert_eq!((work.source_lease, work.relation_lease), (Some(29), Some(31)));
    assert!(!work.uncertain && work.transferred.is_none());

    hosted_pool_lock::release_hosted_pool_lock(&POOL_LOCK, component).unwrap();
    assert_eq!(unsafe { work.admit(1 as *mut ExecNtHandler) }, CaptureStep::Transferred);
    assert_eq!(work.transferred, Some((23, exact_packet)));
    assert!(work.request_packet.is_none());
    assert_eq!(TARGET_CAPTURES.load(Ordering::Relaxed), 1);
    assert_eq!(TRANSFERS.load(Ordering::Relaxed), 1);
    assert_eq!(ROOT_YIELDS.load(Ordering::Relaxed), 0);
}
"#;
