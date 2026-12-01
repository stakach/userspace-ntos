//! Execute the production private-transport reoffer check on the host architecture.

use std::process::Command;

const NATIVE: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_private_transport.rs");

fn function(source: &str, declaration: &str) -> String {
    let start = source.find(declaration).expect("production function");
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
    panic!("unterminated production function");
}

#[test]
fn reoffer_requires_exact_result_nonce_and_physical_reply() {
    let mut source = String::from(
        r#"
        use std::sync::atomic::{AtomicBool, Ordering};
        static OFFERED: AtomicBool = AtomicBool::new(true);
        static QUERY_ERROR: AtomicBool = AtomicBool::new(false);
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct ExecutorHandle(u64);
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct LiveJobId(u64);
        impl LiveJobId { fn nonce(self) -> u64 { self.0 } }
        struct PhysicalWorkerEndpointClaim(u64);
        type RootReplyIdentity = u64;
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct ExactPassiveReceiveProof;
        impl ExactPassiveReceiveProof {
            unsafe fn after_checked_query(executor: ExecutorHandle,
                endpoint: &PhysicalWorkerEndpointClaim, reply: RootReplyIdentity,
            ) -> Option<Self> {
                (executor == ExecutorHandle(1) && endpoint.0 == 13 && reply == 12)
                    .then_some(Self)
            }
        }
        #[derive(Debug, Eq, PartialEq)]
        struct LiveNormalTerminal { job: LiveJobId, result: Option<u32> }
        impl LiveNormalTerminal {
            unsafe fn acknowledged(job: LiveJobId, result: u32,
                reply: RootReplyIdentity, _: ExactPassiveReceiveProof,
            ) -> Option<Self> {
                (reply == 12).then_some(Self { job, result: Some(result) })
            }
            unsafe fn uncertain(job: LiveJobId, reply: RootReplyIdentity) -> Option<Self> {
                (reply == 12).then_some(Self { job, result: None })
            }
        }
        mod sel4_rt {
            pub mod reply_binding {
                use super::super::{Ordering, OFFERED, QUERY_ERROR};
                pub unsafe fn query_exact_offer(
                    tcb: u64, reply: u64, endpoint: u64,
                ) -> Result<bool, ()> {
                    if QUERY_ERROR.load(Ordering::Relaxed) { return Err(()); }
                    Ok(OFFERED.load(Ordering::Relaxed)
                        && (tcb, reply, endpoint) == (11, 12, 13))
                }
            }
        }
        "#,
    );
    source.push_str("mod native_private_transport { use super::*; ");
    source.push_str(&function(NATIVE, "pub(super) fn checked_reoffer("));
    source.push_str(&function(NATIVE, "pub(super) unsafe fn checked_normal_terminal("));
    source.push_str(" } ");
    source.push_str(
        r#"
        #[test]
        fn exact_reoffer() {
            let check = |info, result, echoed| {
                native_private_transport::checked_reoffer(info, result, echoed, 2, 41, 11, 12, 13)
            };
            assert!(check(2, u32::MAX as u64, 41));
            assert!(!check(3, 0, 41));
            assert!(!check(2, u32::MAX as u64 + 1, 41));
            assert!(!check(2, 0, 42));
            assert!(!native_private_transport::checked_reoffer(2, 0, 41, 2, 41, 10, 12, 13));
            assert!(!native_private_transport::checked_reoffer(2, 0, 41, 2, 41, 11, 12, 14));
            OFFERED.store(false, Ordering::Relaxed);
            assert!(!check(2, 0, 41));
            OFFERED.store(true, Ordering::Relaxed);
            QUERY_ERROR.store(true, Ordering::Relaxed);
            assert!(!check(2, 0, 41));
        }
        #[test]
        fn terminal_requires_physical_reoffer_and_exact_job() {
            QUERY_ERROR.store(false, Ordering::Relaxed);
            OFFERED.store(true, Ordering::Relaxed);
            let endpoint = PhysicalWorkerEndpointClaim(13);
            let job = LiveJobId(41);
            let checked = unsafe { native_private_transport::checked_normal_terminal(
                ExecutorHandle(1), job, &endpoint, 12, 11, 12, 13,
                (2, 0, 41), 2,
            ) };
            assert!(checked.0);
            assert_eq!(checked.1, Some(LiveNormalTerminal { job, result: Some(0) }));
            OFFERED.store(false, Ordering::Relaxed);
            let uncertain = unsafe { native_private_transport::checked_normal_terminal(
                ExecutorHandle(1), job, &endpoint, 12, 11, 12, 13,
                (2, 0, 41), 2,
            ) };
            assert!(!uncertain.0);
            assert_eq!(uncertain.1, Some(LiveNormalTerminal { job, result: None }));
            OFFERED.store(true, Ordering::Relaxed);
            assert!(unsafe { native_private_transport::checked_normal_terminal(
                ExecutorHandle(2), job, &endpoint, 12, 11, 12, 13,
                (2, 0, 41), 2,
            ) }.1.is_none(), "a foreign worker cannot mint a checked terminal");
            QUERY_ERROR.store(false, Ordering::Relaxed);
            OFFERED.store(true, Ordering::Relaxed);
        }
        "#,
    );

    let directory =
        std::env::temp_dir().join(format!("nt-native-private-reoffer-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("reoffer.rs");
    let binary = directory.join("reoffer-tests");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "production reoffer fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "production reoffer fixture:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}
