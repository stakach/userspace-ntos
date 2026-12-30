//! `KeSetTargetProcessorDpc` and its `Ex` form. The driver framework looks the first one up by name
//! and asserts that it is there (#1382).

mod compiled_module;

const MODULE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_processor_mask.rs");
const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

const SUPPORT: &str = r#"
use std::ptr::{read_unaligned, write_unaligned};
use std::sync::atomic::{AtomicU64, Ordering};
static SYSTEM_PROCESSOR_COUNT: AtomicU64 = AtomicU64::new(4);
const KDPC_SIZE: u64 = 0x40;
const KDPC_TYPE_OFFSET: u64 = 0;
const KDPC_NUMBER_OFFSET: u64 = 2;
const KDPC_OBJECT_TYPE: u8 = 19;
const KDPC_THREADED_OBJECT_TYPE: u8 = 24;
const STATUS_SUCCESS: i32 = 0;
const STATUS_INVALID_PARAMETER: i32 = 0xC000_000D_u32 as i32;
mod nt_kernel_exec { pub mod processor_topology {
    pub fn processor_number_for_index(count: u64, index: u32) -> Option<u32> {
        (u64::from(index) < count).then_some(index << 16)
    }
    pub fn dpc_number_for_target(count: u64, encoded: u32) -> Option<u16> {
        (encoded & 0xffff == 0 && u64::from(encoded >> 16) < count).then_some(64 + (encoded >> 16) as u16)
    }
} }
mod provider_bugcheck {
    pub unsafe fn report(code: u32, _: [u64; 4]) -> ! { std::panic::panic_any(code) }
}
"#;

const CASES: &str = r#"
#[cfg(test)]
mod cases {
    use super::*;

    #[test]
    fn both_forms_mark_the_same_target() {
        for processor in 0..4u32 {
            let (mut plain, mut ex) = ([0u16; 32], [0u16; 32]);
            (plain[0], ex[0]) = (19, 19);
            module::set_target_processor_dpc(plain.as_mut_ptr() as u64, processor as i8);
            let number = processor << 16;
            assert_eq!(module::set_target_processor_dpc_ex(ex.as_mut_ptr() as u64, &number as *const _ as u64), 0);
            assert_eq!(plain, ex);
            assert_eq!(plain[1], 64 + processor as u16);
        }
    }

    #[test]
    fn a_processor_that_is_not_there_is_fatal() {
        for number in [4i8, -1] {
            let result = std::panic::catch_unwind(|| {
                let mut dpc = [0u16; 32];
                dpc[0] = 19;
                module::set_target_processor_dpc_or_stop(dpc.as_mut_ptr() as u64, number);
            });
            assert_eq!(*result.unwrap_err().downcast::<u32>().unwrap(), 0xc4);
        }
    }
}
"#;

#[test]
fn a_dpc_gets_its_target_processor() {
    let start = MODULE.find("/// `NTSTATUS KeSetTargetProcessorDpcEx").unwrap();
    let end = MODULE.find("/// `ULONG KeGetCurrentProcessorNumberEx").unwrap();
    let module = format!("use super::*;\n{}", &MODULE[start..end])
        .replace("pub(super)", "pub")
        .replace("crate::", "super::");
    compiled_module::run("target-processor-dpc", &[], SUPPORT, &module, CASES);
}

#[test]
fn the_routines_that_the_framework_insists_on_can_be_looked_up() {
    for name in ["KeQueryActiveProcessors", "KeSetTargetProcessorDpc", "RtlGetVersion"] {
        assert!(LAUNCH.contains(&format!("\"{name}\"")), "missing {name}");
    }
}
