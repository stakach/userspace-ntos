//! #620: the copy and fill routines that drivers and win32k import, for every small length,
//! alignment and overlap. Runs the production routines.

mod compiled_module;

const SHARED: &str = include_str!("../../../components/ntos-executive/src/ntoskrnl_shared.rs");

#[test]
fn copies_and_fills_write_exactly_the_bytes_asked_for() {
    let start = SHARED.find("pub extern \"win64\" fn s_memcpy(").unwrap();
    let end = SHARED.find("/// `SIZE_T RtlCompareMemory(").unwrap();
    compiled_module::run("driver-memory-copies", &[], "", &SHARED[start..end], CASES);
}

const CASES: &str = r##"
const SIZE: usize = 96;

fn pattern() -> Vec<u8> { (0..SIZE as u8).map(|byte| byte ^ 0xa5).collect() }

#[test]
fn an_overlapping_move_reads_every_byte_before_it_is_overwritten() {
    for routine in [module::s_memmove, module::s_memcpy] {
        for (from, to) in (0..24).flat_map(|from| (0..24).map(move |to| (from, to))) {
            for length in 0..=64 {
                let mut memory = pattern();
                let mut expected = pattern();
                expected.copy_within(from..from + length, to);
                let base = memory.as_mut_ptr() as u64;
                let destination = base + to as u64;
                assert_eq!(routine(destination, base + from as u64, length as u64), destination);
                assert_eq!(memory, expected, "{length} bytes from {from} to {to}");
            }
        }
    }
}

#[test]
fn a_fill_takes_the_low_byte_of_its_value() {
    for start in 0..16 {
        for length in 0..=64 {
            let mut memory = pattern();
            let mut expected = pattern();
            expected[start..start + length].fill(0x7f);
            let destination = memory.as_mut_ptr() as u64 + start as u64;
            assert_eq!(module::s_memset(destination, 0xffff_ff7f, length as u64), destination);
            assert_eq!(memory, expected);
        }
    }
}
"##;
