//! Measure the actual exact overlay Key statistics route after the non-overlay
//! authority checks. The real overlay and statistics bodies run against owned data.
//! CM, mounted mutable Hive and read-only Regf authorities have independent tests.
use std::process::Command;
const READS:&str=include_str!("../../../components/ntos-executive/src/exec_registry_reads.rs");
const HANDLER:&str=include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const ROOT:&str=include_str!("../../../components/ntos-executive/src/main.rs");
const OVERLAY:&str=include_str!("../../nt-hive-core/src/overlay.rs");
fn item<'a>(source:&'a str,marker:&str,end:&str)->&'a str {
    let start=source.find(marker).expect(marker);
    let stop=start+source[start..].find(end).expect(marker)+end.len();
    &source[start..stop]
}
fn method<'a>(source:&'a str,marker:&str)->&'a str{item(source,marker,"\n    }")}
fn root_constant(name:&str)->&str {item(ROOT,name,";")}
#[test]
fn exact_overlay_metadata_census_visits_each_slot_once() {
    let overlay=OVERLAY.split_once("\n#[cfg(test)]\nmod tests {").unwrap().0;
    // Count actual iterator visits in the copied overlay. The existing #890
    // immediate-child counter is reused; measure value slots and old path lookup calls.
    assert!(overlay.contains("k.values.iter().filter(|v| !v.deleted).nth(i)"));
    let overlay=overlay.replace(".values.iter()", ".values.iter().inspect(|_| { crate::VALUE_PROBES.fetch_add(1,std::sync::atomic::Ordering::Relaxed); })")
        .replace("pub fn find(&self, canon: &str) -> Option<usize> {", "pub fn find(&self, canon: &str) -> Option<usize> {\ncrate::FIND_CALLS.fetch_add(1,std::sync::atomic::Ordering::Relaxed);");
    let mut fixture=format!("{SUPPORT}\nmod overlay {{ {overlay}\n pub fn reset_probes() {{ IMMEDIATE_CHILD_PROBES.with(|p|p.set(0)); }} pub fn child_probes()->usize {{ IMMEDIATE_CHILD_PROBES.with(|p|p.get()) }} }}\n");
    for name in ["const OVERLAY_KEY_TAG:","const OVERLAY_KEY_MAX:"] {fixture.push_str(root_constant(name));fixture.push('\n');}
    for signature in ["fn overlay_key_idx("] { fixture.push_str(item(ROOT,signature,"\n}"));fixture.push('\n'); }
    fixture.push_str("#[derive(Clone, Copy, Default)]\n");
    fixture.push_str(item(HANDLER,"pub(crate) struct RegistryKeyStats {","\n}"));fixture.push('\n');
    fixture.push_str(item(HANDLER,"pub(crate) struct RegistrySubkeyEntry {","\n}"));fixture.push('\n');
    fixture.push_str("impl RegistryKeyStats {\n");
    for signature in ["fn written_at(","fn add_subkey(","fn add_value("]{fixture.push_str(method(HANDLER,signature));fixture.push('\n');}
    fixture.push_str("}\n"); fixture.push_str(item(HANDLER,"fn utf16le_byte_len(","\n}"));fixture.push('\n');
    let stats=method(READS,"pub(crate) fn registry_key_stats(");
    // Keep the actual path below the already-proved non-overlay authority branches.
    let tail=stats.split_once("if self.base_hive(target).is_some() {\n            return self.base_key_stats_exact(target);\n        }").unwrap().1;
    fixture.push_str("impl ExecNtHandler {\nfn registry_key_stats(&self,target:KeyRef)->Result<RegistryKeyStats,u32> {");
    fixture.push_str(tail);fixture.push('\n');
    // Exact overlay branches of both actual enumeration helpers, with non-overlay
    // authorities deliberately excluded in this test. No synthetic overlay lookup.
    let subkey=method(READS,"pub(crate) fn registry_subkey_by_index(");
    let branch=subkey.split_once("if let Some(overlay) = overlay_key_idx(target) {").unwrap().1
        .split_once("\n        if is_virtual_registry_key(target)").unwrap().0;
    let signature=subkey.split_once('{').unwrap().0;
    fixture.push_str(signature);fixture.push_str("{ if let Some(overlay) = overlay_key_idx(target) {");
    fixture.push_str(branch);fixture.push_str("\nErr(STATUS_INVALID_HANDLE) }\n");
    let value=method(READS,"pub(crate) fn registry_value_by_index_with<R>(");
    let branch=value.split_once("if let Some(overlay) = overlay_key_idx(target) {").unwrap().1
        .split_once("\n        if let Some(key) = self.mutable_key_handle(target)").unwrap().0;
    fixture.push_str(value.split_once('{').unwrap().0);
    fixture.push_str("{ if let Some(overlay) = overlay_key_idx(target) {");
    fixture.push_str(branch);fixture.push_str("\nErr(STATUS_INVALID_HANDLE) }\n}\n");
    fixture.push_str(CASES);
    let dir=std::env::temp_dir().join(format!("ntos-overlay-stats-{}-{}",std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let source=dir.join("fixture.rs");let binary=dir.join("fixture-tests");
    std::fs::write(&source,fixture).unwrap();
    let compiled=Command::new(std::env::var_os("RUSTC").unwrap_or_else(||"rustc".into()))
        .args(["--edition=2021","--test","-Awarnings"]).arg(source).arg("-o").arg(&binary).output().unwrap();
    let run=compiled.status.success().then(||Command::new(&binary).arg("--test-threads=1").output().unwrap());
    let _=std::fs::remove_dir_all(dir);
    assert!(compiled.status.success(),"actual overlay stats compile:\n{}",String::from_utf8_lossy(&compiled.stderr));
    let run=run.unwrap();
    assert!(run.status.success(),"actual overlay stats:\n{}\n{}",String::from_utf8_lossy(&run.stdout),String::from_utf8_lossy(&run.stderr));
}
const SUPPORT:&str=r#"
extern crate alloc;
use std::sync::atomic::{AtomicUsize,Ordering};
pub type WriteClock=fn()->u64;
// Unused link parsing effects are outside this exact metadata fixture.
pub enum SymbolicLinkError { NoTarget }
pub const SYMBOLIC_LINK_VALUE:&str="SymbolicLinkValue";
pub fn parse_symbolic_link_value(_:u32,_:&[u8])->Result<String,SymbolicLinkError>{panic!("not link resolution")}
pub fn reparse_with_rest<'a>(_:String,_:impl Iterator<Item=&'a str>)->Result<String,SymbolicLinkError>{panic!("not link resolution")}
pub fn renamed_path(_:&str,_:&str,_:&str)->Result<Option<String>,std::collections::TryReserveError>{panic!("not a rename")}
static VALUE_PROBES:AtomicUsize=AtomicUsize::new(0);
static FIND_CALLS:AtomicUsize=AtomicUsize::new(0);
const STATUS_INVALID_HANDLE:u32=0xc0000008;
type KeyRef=u32;
type ResolvedHiveValue=u64;
struct ExecNtHandler{overlay:overlay::RegistryOverlay}
"#;
const CASES:&str=r#"
const PARENT:&str=r"\registry\machine\overlay";
fn fixture()->(ExecNtHandler,KeyRef,KeyRef){
    let mut overlay=overlay::RegistryOverlay::new().stamped_by(||700);
    let parent=overlay.create(PARENT).0;
    overlay.create(r"\registry\machine\other");
    for index in 0..48 {
        let path=if index==47 {alloc::format!(r"{PARENT}\longer-𝄞")} else {alloc::format!(r"{PARENT}\c{index:02}")};
        let child=overlay.create(&path).0;
        if index==47 {assert!(overlay.set_key_class(child,Some("wide𝄞")));}
        if index==5 {assert!(overlay.set_key_class(child,Some("detached must not contribute")));}
        if index==6 {assert!(overlay.set_key_class(child,Some("")));}
    }
    overlay.create(r"\registry\machine\overlay\c00\grandchild");
    let old_path=alloc::format!(r"{PARENT}\c05");
    let stale=overlay.find(&old_path).unwrap();
    assert_eq!(overlay.detach_subtree(&old_path),1);
    let new=overlay.create_secured_owned(old_path,true,Some("new".into()),b"descriptor".to_vec()).unwrap();
    assert_ne!(stale,new);
    for index in 0..32 {
        let name=if index==31 {"Value𝄞".into()} else {alloc::format!("v{index:02}")};
        assert!(overlay.set_value(parent,&name,1,if index==31 {&[0;17]} else {&[1,2]}));
    }
    assert!(overlay.set_value(parent,"",1,&[0]));
    assert!(overlay.set_value(parent,"excluded-long-value",1,&[0;40]));
    assert!(overlay.delete_value(parent,"excluded-long-value"));
    assert!(overlay.delete_value(parent,"v05"));
    assert!(overlay.set_value(parent,"V05",1,&[0;9]));
    (ExecNtHandler{overlay},OVERLAY_KEY_TAG|parent as u32,OVERLAY_KEY_TAG|stale as u32)
}
fn counts(stats:RegistryKeyStats)->[u32;6] {
    [stats.subkeys,stats.max_subkey_name_bytes,stats.max_subkey_class_bytes,
        stats.values,stats.max_value_name_bytes,stats.max_value_data_bytes]
}
#[test]
fn exact_stats_preserve_borrowed_metadata_and_count_traversals(){
    let (handler,parent,_)=fixture();let live=handler.overlay.live_len();
    overlay::reset_probes(); VALUE_PROBES.store(0,Ordering::Relaxed); FIND_CALLS.store(0,Ordering::Relaxed);
    let stats=handler.registry_key_stats(parent).unwrap();
    let children=overlay::child_probes(); let values=VALUE_PROBES.load(Ordering::Relaxed);
    let lookups=FIND_CALLS.load(Ordering::Relaxed);
    assert_eq!(counts(stats),[48,18,12,33,14,17]);
    assert_eq!(stats.last_write_time,700);
    let child=handler.registry_subkey_by_index(parent,0,false).unwrap().unwrap();
    assert_eq!((child.stats.last_write_time,child.stats.values),(700,0));
    assert_eq!((children,values,lookups),(live,34,0),
        "the copied actual metadata iterators must account for each visited slot exactly once");
}
#[test]
fn detached_and_unknown_exact_keys_remain_invalid(){
    let (handler,_,stale)=fixture();
    assert_eq!(handler.registry_key_stats(stale).err(),Some(STATUS_INVALID_HANDLE));
    assert_eq!(handler.registry_key_stats(OVERLAY_KEY_TAG+1000).err(),Some(STATUS_INVALID_HANDLE));
}
#[test]
fn literal_overlay_root_keeps_preexisting_path_based_behavior(){
    let mut handler=ExecNtHandler{overlay:overlay::RegistryOverlay::new()};
    let index=handler.overlay.create("\\").0;
    let target=OVERLAY_KEY_TAG|index as u32;
    assert_eq!(counts(handler.registry_key_stats(target).unwrap()),[0;6]);
    handler.overlay.create(r"\leaf");
    // The old overlay enumerator reconstructs a doubled separator at a literal root.
    // Keep the optimization scoped to ordinary exact overlay paths.
    assert_eq!(handler.registry_key_stats(target).err(),Some(STATUS_INVALID_HANDLE));
}
#[test]
fn empty_live_overlay_key_returns_zero_metadata(){
    let mut handler=ExecNtHandler{overlay:overlay::RegistryOverlay::new()};
    let key=handler.overlay.create(PARENT).0;
    assert_eq!(counts(handler.registry_key_stats(OVERLAY_KEY_TAG|key as u32).unwrap()),[0;6]);
}
"#;
