use nt_pnp_manager::{device_is_present, present_relative, DeviceState};

const OLD_CPU: &str = r"ACPI\AuthenticAMD_-_AMD64_FAMILY_25_MODEL_1_STEPPING_1\_0";

#[test]
fn a_registry_entry_that_no_bus_reports_is_not_a_device() {
    assert!(!device_is_present(OLD_CPU, true, None));
    assert!(!device_is_present(OLD_CPU, true, Some(DeviceState::Removed)));
    for state in [DeviceState::Enumerated, DeviceState::Started, DeviceState::Failed] {
        assert!(device_is_present(OLD_CPU, true, Some(state)));
    }
}

#[test]
fn the_devices_of_the_root_enumerator_are_there_because_their_key_is() {
    for instance in [r"HTREE\ROOT\0", r"ROOT\BASICDISPLAY\0000", r"root\legacy\0000"] {
        assert!(device_is_present(instance, true, None));
        assert!(!device_is_present(instance, false, None));
    }
    assert!(!device_is_present(r"ROOTED\X\0", true, None));
}

const PARENT: u32 = 1;
const CHILD: u32 = 2;
const SIBLING: u32 = 3;
/// The keys below the root, in order; the lower-case ones are not present.
const KEYS: [&str; 5] = ["a", "B", "c", "d", "E"];

fn relative(relation: u32, of: &str) -> Result<String, u32> {
    let next = match relation {
        PARENT => return Ok("ROOT".into()),
        CHILD => 0,
        _ => KEYS.iter().position(|key| *key == of).unwrap() + 1,
    };
    KEYS.get(next).map(|key| (*key).into()).ok_or(0xC000_000E)
}

fn walk(relation: u32, of: &str) -> Result<String, u32> {
    present_relative(of, relation, SIBLING, relative,
        |instance| Ok(instance.chars().all(|c| c.is_ascii_uppercase())))
}

#[test]
fn a_walk_over_the_tree_passes_over_what_is_not_present() {
    assert_eq!(walk(CHILD, "ROOT").as_deref(), Ok("B"));
    assert_eq!(walk(SIBLING, "B").as_deref(), Ok("E"));
    assert_eq!(walk(SIBLING, "E"), Err(0xC000_000E));
    assert_eq!(walk(PARENT, "B").as_deref(), Ok("ROOT"));
}

#[test]
fn a_failed_presence_check_ends_the_walk_with_its_error() {
    let result = present_relative("B", SIBLING, SIBLING, relative, |_| Err(7));
    assert_eq!(result, Err(7));
}
