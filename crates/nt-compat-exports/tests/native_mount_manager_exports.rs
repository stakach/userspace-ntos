//! Kernel exports the mount manager imports, each bound to its own implementation.

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

const BOUND: &[(&str, &str, &str)] = &[
    (
        "KeAreAllApcsDisabled",
        "hosted_driver_apc_region",
        include_str!("../../../components/ntos-executive/src/hosted_driver_apc_region.rs"),
    ),
    (
        "IoSetThreadHardErrorMode",
        "hosted_driver_thread_hard_errors",
        include_str!("../../../components/ntos-executive/src/hosted_driver_thread_hard_errors.rs"),
    ),
    (
        "PsGetThreadHardErrorsAreDisabled",
        "hosted_driver_thread_hard_errors",
        include_str!("../../../components/ntos-executive/src/hosted_driver_thread_hard_errors.rs"),
    ),
    (
        "PsSetThreadHardErrorsAreDisabled",
        "hosted_driver_thread_hard_errors",
        include_str!("../../../components/ntos-executive/src/hosted_driver_thread_hard_errors.rs"),
    ),
    (
        "IoSetCompletionRoutineEx",
        "hosted_driver_unload_safe_completion",
        include_str!(
            "../../../components/ntos-executive/src/hosted_driver_unload_safe_completion.rs"
        ),
    ),
    (
        "RtlCreateRegistryKey",
        "hosted_rtl_registry_create",
        include_str!("../../../components/ntos-executive/src/hosted_rtl_registry_create.rs"),
    ),
    (
        "IoSetSystemPartition",
        "hosted_rtl_registry_create",
        include_str!("../../../components/ntos-executive/src/hosted_rtl_registry_create.rs"),
    ),
    (
        "ZwOpenEvent",
        "hosted_driver_named_objects",
        include_str!("../../../components/ntos-executive/src/hosted_driver_named_objects.rs"),
    ),
    (
        "ZwOpenSymbolicLinkObject",
        "hosted_driver_named_objects",
        include_str!("../../../components/ntos-executive/src/hosted_driver_named_objects.rs"),
    ),
    (
        "ZwQuerySymbolicLinkObject",
        "hosted_driver_named_objects",
        include_str!("../../../components/ntos-executive/src/hosted_driver_named_objects.rs"),
    ),
    (
        "ObQueryNameString",
        "hosted_driver_named_objects",
        include_str!("../../../components/ntos-executive/src/hosted_driver_named_objects.rs"),
    ),
    (
        "ZwQueryDirectoryFile",
        "hosted_driver_zw_file_information",
        include_str!("../../../components/ntos-executive/src/hosted_driver_zw_file_information.rs"),
    ),
    (
        "ZwQueryVolumeInformationFile",
        "hosted_driver_zw_file_information",
        include_str!("../../../components/ntos-executive/src/hosted_driver_zw_file_information.rs"),
    ),
    (
        "ZwSetInformationFile",
        "hosted_driver_zw_file_information",
        include_str!("../../../components/ntos-executive/src/hosted_driver_zw_file_information.rs"),
    ),
    (
        "RtlCreateSystemVolumeInformationFolder",
        "hosted_driver_zw_file_information",
        include_str!("../../../components/ntos-executive/src/hosted_driver_zw_file_information.rs"),
    ),
];

#[test]
fn each_export_is_bound_in_the_driver_table() {
    for (export, module, source) in BOUND {
        assert!(
            source.contains(&format!("\"{export}\"")),
            "{export} is not bound"
        );
        assert!(
            LAUNCH.contains(&format!("    {module}::bind(reg);")),
            "{module} is not part of the driver table"
        );
    }
}
