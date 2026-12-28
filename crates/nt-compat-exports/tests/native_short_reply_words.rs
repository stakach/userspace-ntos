//! #1300: ntfs.sys announces a mounted volume, and its driver was halted for the answer. Root
//! answers with two words; the driver's side also required the two registers behind them to be 0.
//! A reply does not write the registers behind its length.

use std::path::{Path, PathBuf};

const NOTIFICATION: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_pnp_notification.rs");

fn sources(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

/// The five names that `let (info, w0, w1, w2, w3) = …call_on4_raw(` binds.
fn bound_names(source: &str, call: usize) -> Option<Vec<&str>> {
    let start = source[..call].rfind("let (")?;
    let (names, between) = source[start + 5..call].split_once(") =")?;
    let names: Vec<_> = names.split(',').map(str::trim).filter(|name| !name.is_empty()).collect();
    (names.len() == 5 && !between.contains(';')).then_some(names)
}

#[test]
fn only_words_that_the_reply_carries_are_checked() {
    let mut files = Vec::new();
    sources(&Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src"), &mut files);
    let mut surveyed = 0;
    for file in files {
        let source = std::fs::read_to_string(&file).unwrap();
        for (call, _) in source.match_indices("call_on4_raw(") {
            let Some(names) = bound_names(&source, call) else { continue };
            let after: String = source[call..].chars().take(900).collect();
            let after = after.split("call_on4_raw(").nth(1).unwrap();
            if names[3..].iter().any(|name| after.contains(&format!("{name} != 0"))) {
                surveyed += 1;
                assert!(
                    after.contains(&format!("{} != 4", names[0]))
                        || after.contains(&format!("{} & 0x7f != 4", names[0])),
                    "{} checks words that a shorter reply leaves undefined: {names:?}",
                    file.display(),
                );
            }
        }
    }
    assert!(surveyed > 20, "the survey found only {surveyed} callers");
}

#[test]
fn a_target_report_accepts_its_two_word_answer() {
    let report = NOTIFICATION.split_once("pub(super) extern \"win64\" fn report_target_async(")
        .unwrap().1.split_once("\n}\n").unwrap().0;
    let source = format!("{SUPPORT}\nextern \"C-unwind\" fn report_target_async({report}\n}}\n{CASES}");
    let directory = std::env::temp_dir().join(format!("nt-short-reply-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (input, binary) = (directory.join("fixture.rs"), directory.join("fixture"));
    std::fs::write(&input, source).unwrap();
    let compiled = std::process::Command::new(std::env::var("RUSTC").unwrap_or("rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = std::process::Command::new(&binary).output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(ran.status.success(), "{}{}", String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr));
}

const SUPPORT: &str = r##"
use core::ptr::write_volatile;
const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
const FSD_SERVICE_PNP_NOTIFICATION_LABEL: u64 = 0x7BF;
const OP_REPORT_TARGET: u64 = 3;
const ARG_CALLBACK: u64 = 0;
const ARG_CONTEXT: u64 = 8;
thread_local! {
    static ARGUMENT: [std::cell::Cell<u64>; 2] = const { [const { std::cell::Cell::new(0) }; 2] };
    static ANSWER: std::cell::Cell<(u64, u64, u64, u64, u64)> = const {
        std::cell::Cell::new((0, 0, 0, 0, 0)) };
}
mod hosted_lane_window { pub fn component_arg() -> u64 {
    crate::ARGUMENT.with(|page| page.as_ptr() as u64) } }
fn component_device_reply_lock() {}
unsafe fn call_on4_raw(_: u64, op: u64, pdo: u64, notification: u64, _: u64)
    -> (u64, u64, u64, u64, u64) {
    assert_eq!((op, pdo, notification), (3, 0x10, 0x20));
    ANSWER.get()
}
mod provider_bugcheck { pub unsafe fn report(code: u32, _: [u64; 4]) -> ! { panic!("{code:x}") } }
"##;

const CASES: &str = r##"
fn answered(answer: (u64, u64, u64, u64, u64)) -> std::thread::Result<i32> {
    ANSWER.set(answer);
    std::panic::catch_unwind(|| report_target_async(0x10, 0x20, 0x30, 0x40))
}

#[test]
fn the_registers_behind_the_answer_mean_nothing() {
    assert_eq!(answered((2, 0x103, 0, 0x1234, 0x5678)).unwrap(), 0x103);
    assert_eq!(answered((2, 0xC000_0010, 0, 1, 0)).unwrap(), 0xC000_0010u32 as i32);
}

#[test]
fn another_shape_halts_the_driver() {
    assert!(answered((1, 0x103, 0, 0, 0)).is_err());
    assert!(answered((2, 0x103, 7, 0, 0)).is_err());
}
"##;
