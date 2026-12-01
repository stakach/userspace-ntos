//! Execute the production worker loop with two independently parked timer CALLS rows.

use std::process::Command;

const NATIVE: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_timer_worker.rs");

fn function(source: &str, declaration: &str) -> String {
    let start = source.find(declaration).expect("native timer function");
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
    panic!("unterminated native timer function");
}

#[test]
fn one_timer_worker_handles_two_independent_due_calls_without_park_calls() {
    let mut source = String::from(
        r#"
        use std::sync::{Mutex, OnceLock};
        use std::sync::atomic::{AtomicU64, Ordering};
        const TIMER_DUE_REQUEST_INFO: u64 = (0x385 << 12) | 1;
        const TIMER_DONE_REPLY_INFO: u64 = 2;
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct PublishedTimerTicket {
            nonce: u64, queue_identity: u64, queue_sequence: u64,
            thread_generation: u64,
        }
        impl PublishedTimerTicket {
            fn from_words(nonce: u64, queue_identity: u64, queue_sequence: u64,
                thread_generation: u64) -> Self {
                Self { nonce, queue_identity, queue_sequence, thread_generation }
            }
            fn nonce(self) -> u64 { self.nonce }
            fn valid(self) -> bool {
                self.nonce != 0 && self.queue_identity != 0
                    && self.queue_sequence != 0 && self.thread_generation != 0
            }
            fn accepts_due_request(self, info: u64, word: u64, previous: Option<Self>) -> bool {
                self.valid() && info == TIMER_DUE_REQUEST_INFO && word == self.nonce
                    && previous.is_none_or(|old| old.nonce != self.nonce
                        && (old.queue_identity, old.queue_sequence)
                            != (self.queue_identity, self.queue_sequence))
            }
        }
        struct WorkerEntryArgs {
            endpoint: u64, reply: u64,
            timer_nonce: AtomicU64, timer_queue_identity: AtomicU64,
            timer_queue_sequence: AtomicU64, timer_thread_generation: AtomicU64,
        }
        static ARGS: OnceLock<&'static WorkerEntryArgs> = OnceLock::new();
        static REPLIES: Mutex<Vec<(u64, u32, u64)>> = Mutex::new(Vec::new());
        fn fault(stage: &'static [u8]) -> ! {
            panic!("unexpected worker fault: {}", String::from_utf8_lossy(stage))
        }
        mod private_transport {
            use super::*;
            pub fn receive(_: u64, _: u64) -> (u64, u64) {
                (TIMER_DUE_REQUEST_INFO, 41)
            }
            pub fn reply_receive(_: u64, _: u64, info: u64, result: u32, nonce: u64)
                -> (u64, u64) {
                let mut replies = REPLIES.lock().unwrap();
                replies.push((info, result, nonce));
                if replies.len() == 1 {
                    let args = ARGS.get().unwrap();
                    args.timer_queue_sequence.store(12, Ordering::Relaxed);
                    args.timer_thread_generation.store(14, Ordering::Relaxed);
                    args.timer_nonce.store(42, Ordering::Release);
                    (TIMER_DUE_REQUEST_INFO, 42)
                } else {
                    drop(replies);
                    panic!("fixture complete")
                }
            }
        }
    "#,
    );
    source.push_str(&function(NATIVE, "fn load_ticket("));
    source.push('\n');
    source.push_str(
        &function(NATIVE, "pub(super) fn worker_loop(")
            .replace("pub(super) fn worker_loop", "fn worker_loop"),
    );
    source.push_str(
        r#"
        #[test]
        fn independent_due_requests_complete_without_private_park() {
            let args = Box::leak(Box::new(WorkerEntryArgs {
                endpoint: 7, reply: 8,
                timer_nonce: AtomicU64::new(41),
                timer_queue_identity: AtomicU64::new(9),
                timer_queue_sequence: AtomicU64::new(11),
                timer_thread_generation: AtomicU64::new(13),
            }));
            assert!(ARGS.set(args).is_ok());
            let terminal = std::panic::catch_unwind(|| worker_loop(args));
            assert!(terminal.is_err(), "fixture ends after the second terminal");
            assert_eq!(*REPLIES.lock().unwrap(), vec![
                (TIMER_DONE_REPLY_INFO, 0, 41),
                (TIMER_DONE_REPLY_INFO, 0, 42),
            ]);
        }
    "#,
    );
    let directory =
        std::env::temp_dir().join(format!("nt-stateless-timer-worker-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("worker.rs");
    let binary = directory.join("worker_tests");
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
        "timer worker fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "timer worker fixture:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}
