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
    source.push_str("mod native_private_transport { use super::sel4_rt; ");
    source.push_str(&function(NATIVE, "pub(super) fn checked_reoffer("));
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
    let result = Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "production reoffer fixture:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}
