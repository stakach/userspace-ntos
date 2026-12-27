//! Boot 49468620636: a queued Hook callback kept lane 18's exact service wait,
//! but its enclosed receive had no durable retainer capability. The ACK and next
//! Call arrived; the queued pump stayed ChildWorkReady and found no local child.

use std::process::Command;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn function(source: &str, signature: &str) -> String {
    let start = source.find(signature).expect("production adapter");
    let body = start + source[start..].find('{').expect("function body");
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[body..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return source[start..=body + offset].to_owned(); }
            }
            _ => {}
        }
    }
    panic!("unterminated production adapter")
}

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

#[test]
fn queued_callback_retains_its_enclosed_service_receive() {
    let adapter = function(DRIVER, "unsafe fn dispatch_queued_component_target(");
    let fixture = format!("{SUPPORT}\n{adapter}\n{CASES}");
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-queued-nested-ack-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_nanos(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "queued adapter fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "queued callback lost its receive retainer:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

#[test]
fn ordinary_component_target_preparation_remains_unprivileged() {
    let ordinary = function(DRIVER, "unsafe fn prepare_hosted_component_target(");
    let caps = ordinary.split_once("caps: crate::spawn_hosts::HostCaps {")
        .expect("ordinary target caps").1
        .split_once("..crate::spawn_hosts::HostCaps::default()")
        .expect("ordinary target default caps").0;
    assert!(!caps.contains("parked_dispatch_yield"),
        "only a retained owner may carry the parked dispatch receive capability");
}

const SUPPORT: &str = r#"
const PROVIDER_CALLBACK_STACK_QWORDS: usize = 16;
#[derive(Clone, Copy)] struct DriverInstance;
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Caller(u64);
mod nt_process { pub mod native_handle { pub type NativeHandleCaller = crate::Caller; } }
mod spawn_hosts {
    #[derive(Clone, Copy)] pub struct HostCaps { pub parked_dispatch_yield: bool }
    #[derive(Clone, Copy)] pub struct PumpChannel { pub caps: HostCaps }
}
#[derive(Debug)] struct PumpResult;
#[derive(Debug)] enum HostedComponentDispatchError { Status(i32) }
mod nt_status {
    pub struct NtStatus(i32);
    impl NtStatus {
        pub const DEVICE_BUSY: Self = Self(0x8000_0011u32 as i32);
        pub fn raw(self) -> i32 { self.0 }
    }
}
#[derive(Debug)] enum QueuedComponentTargetProgress {
    Returned(Result<u64, HostedComponentDispatchError>),
    Suspended(component_scheduler::HostedPumpRestore),
}
fn prepare_hosted_component_target(
    _: usize, _: DriverInstance, _: u64, _: u64, _: [u64; 4], _: [u64; 16],
) -> Option<(spawn_hosts::PumpChannel, u64)> { Some((spawn_hosts::PumpChannel {
        caps: spawn_hosts::HostCaps { parked_dispatch_yield: false },
    }, 123)) }
fn finish_hosted_component_target(
    _: usize, _: u64, _: PumpResult,
) -> Result<u64, HostedComponentDispatchError> { Ok(0) }
mod component_scheduler {
    use super::*;
    #[derive(Debug)] pub enum HostedPumpRestore { Restored(PumpResult), Observed(bool) }
    pub fn hosted_component_pump_with_caller_child_work(
        channel: &spawn_hosts::PumpChannel, caller: Caller,
    ) -> HostedPumpRestore {
        assert_eq!(caller, Caller(7));
        HostedPumpRestore::Observed(channel.caps.parked_dispatch_yield)
    }
}
"#;

const CASES: &str = r#"
#[test]
fn durable_queue_owner_grants_only_its_saved_receive() {
    let ordinary = prepare_hosted_component_target(16, DriverInstance, 0, 0, [0; 4], [0; 16]).unwrap().0;
    assert!(!ordinary.caps.parked_dispatch_yield,
        "ordinary provider callbacks cannot inherit a queue owner's receive authority");
    match unsafe { dispatch_queued_component_target(16, DriverInstance, 0, 0, [0; 4], Caller(7)) } {
        QueuedComponentTargetProgress::Suspended(
            component_scheduler::HostedPumpRestore::Observed(true)) => {}
        other => panic!("queued callback must retain its exact service receive: {other:?}"),
    }
}
"#;
