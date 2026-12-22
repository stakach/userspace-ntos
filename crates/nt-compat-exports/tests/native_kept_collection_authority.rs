//! #909: an ordinary kept selector may collect only its exact returned or settled File owner.
use std::process::Command;
const OWNERS: &str = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
const PUMP: &str = include_str!("../../nt-hosted-runtime/src/file_pump_return.rs");

fn item<'a>(source: &'a str, sig: &str) -> &'a str {
    let start = source.find(sig).expect(sig);
    let open = start + source[start..].find('{').unwrap();
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match *byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[start..=open + offset];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated {sig}");
}

#[test]
fn actual_kept_collection_never_consumes_unknown_or_running_owner() {
    let mut support = String::from(SUPPORT);
    support.push_str("\nmod nt_hosted_runtime {\n");
    let core = PUMP.split_once("#[cfg(test)]").unwrap().0;
    // The module begins with its documentation. Keep the actual crate ownership rules.
    support.push_str(core);
    support.push_str("}\n#[derive(Clone,Copy,PartialEq,Eq)]\n");
    support.push_str(
        item(OWNERS, "pub(super) struct KeptPumpSelector {")
            .replace("pub(super) ", "")
            .as_str(),
    );
    support.push('\n');
    for signature in [
        "pub(super) enum KeptCollect {",
        "pub(super) enum PumpCollect {",
        "pub(super) fn collect_kept(",
        "pub(super) fn collect_pump_returned(",
        "fn take_plain_refusal(",
    ] {
        support.push_str(item(OWNERS, signature).replace("pub(super) ", "").as_str());
        support.push('\n');
    }
    // The production refusal declaration is either the original unkeyed tuple or
    // the exact caller-key receipt after the fix. Exercise the real collector in both.
    let refusal_start = OWNERS.find("static mut PLAIN_REFUSALS:").unwrap();
    let refusal_decl =
        &OWNERS[refusal_start..refusal_start + OWNERS[refusal_start..].find(';').unwrap() + 1];
    support.push_str(refusal_decl);
    if refusal_decl.contains("Option<ExternalFileIrpPumpKey>") {
        support.push_str("\nfn record_refusal(){unsafe{(*core::ptr::addr_of_mut!(PLAIN_REFUSALS)).push((IrpId(7),Some(17),nt_status::NtStatus::DEVICE_BUSY));}}\n");
    } else if refusal_decl.contains("ExternalFileIrpPumpKey") {
        support.push_str("\nfn record_refusal(){unsafe{(*core::ptr::addr_of_mut!(PLAIN_REFUSALS)).push((IrpId(7),17,nt_status::NtStatus::DEVICE_BUSY));}}\n");
    } else {
        support.push_str("\nfn record_refusal(){unsafe{(*core::ptr::addr_of_mut!(PLAIN_REFUSALS)).push((IrpId(7),nt_status::NtStatus::DEVICE_BUSY));}}\n");
    }
    for signature in ["fn kept_row_ready(", "pub(super) fn kept_pump_ready("] {
        support.push('\n');
        support.push_str(item(OWNERS, signature).replace("pub(super) ", "").as_str());
    }
    support.push_str(CASES);
    let dir = std::env::temp_dir().join(format!(
        "ntos-kept-collection-authority-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(dir.clone());
    let src = dir.join("fixture.rs");
    let bin = dir.join("tests");
    std::fs::write(&src, support).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(src)
        .arg("-o")
        .arg(&bin)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(bin).arg("--test-threads=1").output().unwrap();
    assert!(
        result.status.success(),
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

const SUPPORT: &str = r#"
#[derive(Clone,Copy,Debug,PartialEq,Eq)]struct IrpId(u64);
type ExternalFileIrpPumpKey=u64;
type ExternalFileIrpTerminal=u64;
mod nt_status {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]pub struct NtStatus(u32);
    impl NtStatus{pub const INVALID_HANDLE:Self=Self(0xc0000008);pub const DEVICE_BUSY:Self=Self(0x80000011);}
}
#[derive(Debug,PartialEq,Eq)]enum DispatchResult{Outstanding{irp_id:IrpId},Returned(u64)}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]enum Flight{PumpSuspended,PumpReturned,Dispatch,Idle,Blocked}
struct Row{flight:Flight,plain_pump:Option<nt_hosted_runtime::KeptFilePump<ExternalFileIrpPumpKey,ExternalFileIrpTerminal>>}
static mut ROW:Option<Row>=None;
static mut RETIRED:u64=0;
fn find(irp_id:IrpId)->Option<u64>{(irp_id==IrpId(7)&&unsafe{(&*core::ptr::addr_of!(ROW)).is_some()}).then_some(7)}
fn row(id:u64)->&'static mut Row {assert_eq!(id,7);unsafe{(&mut *core::ptr::addr_of_mut!(ROW)).as_mut().unwrap()}}
fn retire_returned_terminal(id:u64,irp_id:IrpId,terminal:u64)->DispatchResult{
    assert_eq!((id,irp_id,row(id).flight),(7,IrpId(7),Flight::Dispatch));
    unsafe{*core::ptr::addr_of_mut!(RETIRED)+=1;*core::ptr::addr_of_mut!(ROW)=None;}
    DispatchResult::Returned(terminal)
}
fn reset(value:Option<Row>){unsafe{
    *core::ptr::addr_of_mut!(ROW)=value;*core::ptr::addr_of_mut!(RETIRED)=0;
    (*core::ptr::addr_of_mut!(PLAIN_REFUSALS)).clear();
}}
fn selector(key:u64)->Option<KeptPumpSelector>{Some(KeptPumpSelector{irp_id:IrpId(7),key})}
"#;

const CASES: &str = r#"
use nt_hosted_runtime::KeptFilePump;
fn retained(selector:&Option<KeptPumpSelector>,key:u64){assert_eq!(selector.as_ref().map(|s|s.key),Some(key));}
fn ready(selector:&Option<KeptPumpSelector>)->bool{kept_pump_ready(selector.expect("exact selector"))}
#[test]fn suspended_exact_waits_until_owned_return(){
    reset(Some(Row{flight:Flight::PumpSuspended,plain_pump:Some(KeptFilePump::Suspended(17))}));
    let mut s=selector(17);assert!(!ready(&s));assert!(matches!(collect_kept(&mut s),KeptCollect::Pending));retained(&s,17);
    row(7).flight=Flight::PumpReturned;row(7).plain_pump=Some(KeptFilePump::Returned(17,42));
    assert!(ready(&s));
    assert!(matches!(collect_kept(&mut s),KeptCollect::Collected(Ok(DispatchResult::Returned(42)))));
    assert!(s.is_none());assert_eq!(unsafe{*core::ptr::addr_of!(RETIRED)},1);
}
#[test]fn running_dispatch_cannot_look_like_settled_pending(){
    reset(Some(Row{flight:Flight::Dispatch,plain_pump:Some(KeptFilePump::Suspended(17))}));
    let mut s=selector(17);assert!(!ready(&s));assert!(matches!(collect_kept(&mut s),KeptCollect::Pending));retained(&s,17);
    assert!(matches!(row(7).plain_pump,Some(KeptFilePump::Suspended(17))));
    row(7).flight=Flight::Idle;assert!(ready(&s));
    assert!(matches!(collect_kept(&mut s),KeptCollect::Collected(Ok(DispatchResult::Outstanding{irp_id:IrpId(7)}))));
    assert!(s.is_none()&&row(7).plain_pump.is_none());
}
#[test]fn fenced_exact_owner_is_outstanding_and_not_an_imaginary_terminal(){
    reset(Some(Row{flight:Flight::Blocked,plain_pump:Some(KeptFilePump::Suspended(17))}));
    let mut s=selector(17);assert!(ready(&s));
    assert!(matches!(collect_kept(&mut s),KeptCollect::Collected(Ok(DispatchResult::Outstanding{irp_id:IrpId(7)}))));
    assert!(s.is_none()&&row(7).plain_pump.is_none());assert_eq!(unsafe{*core::ptr::addr_of!(RETIRED)},0);
}
#[test]fn mismatch_cannot_erase_caller_or_take_return(){
    reset(Some(Row{flight:Flight::PumpReturned,plain_pump:Some(KeptFilePump::Returned(17,42))}));
    let mut s=selector(18);assert!(!ready(&s));assert!(matches!(collect_kept(&mut s),KeptCollect::Pending));retained(&s,18);
    assert!(matches!(row(7).plain_pump,Some(KeptFilePump::Returned(17,42))));
    assert_eq!(unsafe{*core::ptr::addr_of!(RETIRED)},0);
}
#[test]fn absent_unknown_row_is_not_certified_unentered(){
    reset(None);let mut s=selector(17);assert!(!ready(&s));assert!(matches!(collect_kept(&mut s),KeptCollect::Pending));retained(&s,17);
}
#[test]fn certified_no_entry_belongs_to_its_original_selector(){
    reset(None);record_refusal();let mut foreign=selector(18);assert!(!ready(&foreign));
    assert!(matches!(collect_kept(&mut foreign),KeptCollect::Pending));retained(&foreign,18);
    let mut exact=selector(17);assert!(ready(&exact));assert!(matches!(collect_kept(&mut exact),KeptCollect::Collected(Err(nt_status::NtStatus::DEVICE_BUSY))));
    assert!(exact.is_none());let mut stale=selector(17);assert!(matches!(collect_kept(&mut stale),KeptCollect::Pending));retained(&stale,17);
}
"#;
