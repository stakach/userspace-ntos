//! Privileged instructions a hosted driver lane may execute. The byte sequences are those of the
//! shipped `acpi.sys` when it enters a sleep state: `cli`, `wbinvd`, the PM1 write, `sti`.

use nt_kernel_exec::x86_cr8::{decode_cr8_read, decode_cr8_write};
use nt_kernel_exec::x86_lane_instruction::LaneInstruction;

fn registers() -> [u64; 20] {
    core::array::from_fn(|index| 0x1000 + index as u64)
}

#[test]
fn interrupt_flag_and_cache_write_back_change_only_the_instruction_pointer() {
    for (bytes, len) in [
        (&[0xfa, 0x0f, 0x09, 0x89][..], 1),
        (&[0xfb, 0x85, 0xf6, 0x89][..], 1),
        (&[0x0f, 0x09, 0x31, 0xc0][..], 2),
    ] {
        let instruction = LaneInstruction::decode(bytes).unwrap();
        let mut after = registers();
        assert_eq!(instruction.project(&mut after, 9), Some((1, None)));
        let mut expected = registers();
        expected[0] += len;
        assert_eq!(after, expected);
    }
}

#[test]
fn cr8_accesses_keep_their_own_decoding() {
    let read = [0x44, 0x0f, 0x20, 0xc0];
    let write = [0x44, 0x0f, 0x22, 0xc0];
    assert!(decode_cr8_read(&read).is_some() && decode_cr8_write(&write).is_some());
    let mut after = registers();
    assert_eq!(LaneInstruction::decode(&read).unwrap().project(&mut after, 2), Some((0b1001, None)));
    assert_eq!((after[0], after[3]), (0x1004, 2));
    after[3] = 15;
    assert_eq!(LaneInstruction::decode(&write).unwrap().project(&mut after, 2), Some((1, Some(15))));
}

#[test]
fn anything_else_stays_a_fault() {
    for bytes in [
        &[0x0f, 0x08, 0x90, 0x90][..], // invd would throw memory contents away
        &[0xf4, 0x90, 0x90, 0x90][..], // hlt
        &[0x0f, 0x30, 0x90, 0x90][..], // wrmsr
        &[0x0f, 0x22, 0xd8, 0x90][..], // mov cr3, rax
        &[0xcc, 0xfa, 0x90, 0x90][..],
        &[0x0f][..],
        &[][..],
    ] {
        assert!(LaneInstruction::decode(bytes).is_none(), "{bytes:x?}");
    }
    let mut end = registers();
    end[0] = u64::MAX;
    assert_eq!(LaneInstruction::decode(&[0xfa]).unwrap().project(&mut end, 0), None);
    assert_eq!(end[0], u64::MAX);
}
