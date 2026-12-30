//! A card's driver first asks for the size of its resource list with a length of zero (#1444).

mod compiled_module;

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

#[test]
fn a_length_of_zero_asks_for_the_size() {
    let start = LAUNCH.find("unsafe fn provider_marshal_resource_list(").unwrap();
    let end = start + LAUNCH[start..].find("\n}\n").unwrap() + 3;
    let module = format!("use super::*;\npub {}", &LAUNCH[start..end]);
    compiled_module::run("ndis-resource-query", &[], SUPPORT, &module, CASES);
}

const SUPPORT: &str = r#"
pub use std::ptr::read_unaligned;
#[derive(Default)] pub struct ProviderMarshalState { pub resource_projection_required: bool, pub cell: Option<(u64, u64)> }
#[derive(Clone, Copy)] pub struct DriverInstance;
#[derive(Clone, Copy)] pub struct HostedProviderMarshalWindow;
pub const STATUS_INVALID_PARAMETER: i32 = -1;
pub unsafe fn provider_marshal_source_to_exec(_: &ProviderMarshalState, _: usize, _: DriverInstance, at: u64, bytes: u64) -> Option<u64> {
    assert_eq!(bytes, 4);
    (at != 0).then_some(at)
}
pub unsafe fn provider_marshal_inout_cell(
    state: &mut ProviderMarshalState, _: usize, _: DriverInstance, _: HostedProviderMarshalWindow, at: u64, bytes: u64,
) -> Result<u64, i32> {
    state.cell = Some((at, bytes));
    Ok(0x9000)
}
"#;

const CASES: &str = r#"
#[test]
fn the_library_gets_a_buffer_only_for_a_length() {
    let ask = |list: u64, length: u32| unsafe {
        let mut state = ProviderMarshalState::default();
        let result = module::provider_marshal_resource_list(
            &mut state, 0, DriverInstance, HostedProviderMarshalWindow, list, &length as *const u32 as u64,
        );
        (result, state.cell)
    };
    assert_eq!(ask(0x1000, 0), (Ok(0), None), "the driver names a place that is not to be used");
    assert_eq!(ask(0, 0), (Ok(0), None));
    assert_eq!(ask(0, 8), (Err(STATUS_INVALID_PARAMETER), None));
    assert_eq!(ask(0x1000, 0x58), (Ok(0x9000), Some((0x1000, 0x58))));
}
"#;
