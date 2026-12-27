//! #1300: file system filters import these exports. A missing one keeps the driver from loading.

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const ECP: &str = include_str!("../../../components/ntos-executive/src/hosted_driver_fsrtl_ecp.rs");
const CONTEXT: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_fsrtl_context.rs");

/// What the shipped `fltmgr.sys` imports from the two groups.
const IMPORTED: &[&str] = &[
    "FsRtlAcknowledgeEcp",
    "FsRtlAllocateExtraCreateParameter",
    "FsRtlAllocateExtraCreateParameterFromLookasideList",
    "FsRtlAllocateExtraCreateParameterList",
    "FsRtlDeleteExtraCreateParameterLookasideList",
    "FsRtlFindExtraCreateParameter",
    "FsRtlFreeExtraCreateParameter",
    "FsRtlFreeExtraCreateParameterList",
    "FsRtlGetEcpListFromIrp",
    "FsRtlGetNextExtraCreateParameter",
    "FsRtlInitExtraCreateParameterLookasideList",
    "FsRtlInsertExtraCreateParameter",
    "FsRtlInsertPerFileContext",
    "FsRtlInsertPerStreamContext",
    "FsRtlIsEcpAcknowledged",
    "FsRtlIsEcpFromUserMode",
    "FsRtlLookupPerFileContext",
    "FsRtlLookupPerStreamContextInternal",
    "FsRtlPrepareToReuseEcp",
    "FsRtlRemoveExtraCreateParameter",
    "FsRtlSetEcpListIntoIrp",
];

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| panic!("{signature} exists"));
    let body = &source[start..];
    &body[..body.find("\n}\n").expect("function ends at column zero")]
}

#[test]
fn each_import_is_bound_once() {
    for module in ["hosted_driver_fsrtl_ecp", "hosted_driver_fsrtl_context"] {
        assert_eq!(LAUNCH.matches(&format!("{module}::bind(reg);")).count(), 1, "{module}");
    }
    for name in IMPORTED {
        let quoted = format!("\"{name}\"");
        let bound = [ECP, CONTEXT, LAUNCH].map(|source| source.matches(&quoted).count());
        assert_eq!(bound.iter().sum::<usize>(), 1, "{name}");
    }
}

/// The free callbacks belong to the driver and may take the same lock again.
#[test]
fn a_drivers_callback_runs_after_its_context_left_the_list() {
    let free_all = body(CONTEXT, "unsafe fn free_all(");
    assert!(free_all.contains("while let Some(context) = take()"));
    assert!(!free_all.contains("locked("));
    let free = body(ECP, "unsafe extern \"win64\" fn free(");
    assert!(free.find("ecp::release(context)").unwrap() < free.find("call_hosted_pe(").unwrap());
}

#[test]
fn only_a_create_irp_takes_a_parameter_list_and_only_one() {
    let set = body(ECP, "unsafe extern \"win64\" fn list_into_irp(");
    assert!(set.contains("!is_create(irp) || !ecp::is_list(list) || read_unaligned(slot) != 0"));
    assert!(body(ECP, "unsafe fn is_create(").contains("major::IRP_MJ_CREATE"));
}
