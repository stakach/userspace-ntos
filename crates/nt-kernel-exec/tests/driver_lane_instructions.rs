//! Privileged instructions a hosted driver lane may execute. The byte sequences are those of the
//! shipped `acpi.sys` when it enters a sleep state: `cli`, `wbinvd`, the PM1 write, `sti`, with a
//! check of the interrupt flag (`pushf; pop rax; test eax, 0x200`) in between.

use nt_kernel_exec::x86_cr8::{decode_cr8_read, decode_cr8_write};
use nt_kernel_exec::x86_lane_instruction::{interrupts_off, LaneEffect, LaneInstruction};

const TRAP: u64 = 0x100;
const INTERRUPT: u64 = 0x200;

fn registers() -> [u64; 20] {
    let mut registers = core::array::from_fn(|index| 0x1000 + index as u64);
    registers[1] = 0x8000;
    registers[2] = 0x246; // IF, ZF, PF
    registers
}

fn no_stack(_: u64) -> Option<u64> { panic!("the stack is not read") }

fn run(bytes: &[u8], registers: &mut [u64; 20]) -> LaneEffect {
    LaneInstruction::decode(bytes).unwrap().project(registers, 9, no_stack).unwrap()
}

#[test]
fn the_interrupt_flag_instructions_change_only_that_flag() {
    let mut lane = registers();
    assert!(!interrupts_off(&lane));
    assert_eq!(run(&[0xfa, 0x0f, 0x09, 0x89], &mut lane).register_mask, 0b101);
    let mut expected = registers();
    expected[0] += 1;
    expected[2] |= TRAP;
    assert_eq!(lane, expected);
    assert!(interrupts_off(&lane));

    assert_eq!(run(&[0x0f, 0x09, 0x31, 0xc0], &mut lane).register_mask, 0b1);
    expected[0] += 2;
    assert_eq!(lane, expected);

    assert_eq!(run(&[0xfb, 0x85, 0xf6, 0x89], &mut lane).register_mask, 0b101);
    expected[0] += 1;
    expected[2] &= !TRAP;
    assert_eq!(lane, expected);
}

#[test]
fn a_driver_that_turned_interrupts_off_sees_them_off() {
    let mut lane = registers();
    run(&[0xfa], &mut lane);
    let push = LaneInstruction::decode_stepped(&[0x9c, 0x58, 0xa9, 0x00]).unwrap();
    let effect = push.project(&mut lane, 0, no_stack).unwrap();
    assert_eq!(effect, LaneEffect { register_mask: 0b11, irql: None, store: Some((0x7ff8, 0x46)) });
    assert_eq!((lane[0], lane[1]), (0x1002, 0x7ff8));
    assert!(interrupts_off(&lane));
}

#[test]
fn restoring_the_flags_restores_the_interrupt_flag() {
    for (saved, off) in [(0x46, true), (0x246, false), (0x346, false), (0x146, true)] {
        let mut lane = registers();
        run(&[0xfa], &mut lane);
        let pop = LaneInstruction::decode_stepped(&[0x9d]).unwrap();
        let effect = pop.project(&mut lane, 0, |address| {
            assert_eq!(address, 0x8000);
            Some(saved)
        }).unwrap();
        assert_eq!(effect, LaneEffect { register_mask: 0b111, ..Default::default() });
        assert_eq!((lane[0], lane[1], interrupts_off(&lane)), (0x1002, 0x8008, off));
        assert_eq!(lane[2] & !(TRAP | INTERRUPT), 0x46);
    }
}

#[test]
fn an_unreadable_stack_changes_nothing() {
    let mut lane = registers();
    let before = lane;
    assert!(LaneInstruction::PopFlags.project(&mut lane, 0, |_| None).is_none());
    lane[1] = 0;
    assert!(LaneInstruction::PushFlags.project(&mut lane, 0, no_stack).is_none());
    lane[1] = before[1];
    assert_eq!(lane, before);
}

#[test]
fn cr8_accesses_keep_their_own_decoding() {
    let read = [0x44, 0x0f, 0x20, 0xc0];
    let write = [0x44, 0x0f, 0x22, 0xc0];
    assert!(decode_cr8_read(&read).is_some() && decode_cr8_write(&write).is_some());
    let mut lane = registers();
    let effect = LaneInstruction::decode(&read).unwrap().project(&mut lane, 2, no_stack).unwrap();
    assert_eq!((effect.register_mask, effect.irql), (0b1001, None));
    assert_eq!((lane[0], lane[3]), (0x1004, 2));
    lane[3] = 15;
    let effect = LaneInstruction::decode(&write).unwrap().project(&mut lane, 2, no_stack).unwrap();
    assert_eq!((effect.register_mask, effect.irql), (1, Some(15)));
}

#[test]
fn anything_else_stays_a_fault() {
    for bytes in [
        &[0x0f, 0x08, 0x90, 0x90][..], // invd would throw memory contents away
        &[0xf4, 0x90, 0x90, 0x90][..], // hlt
        &[0x0f, 0x30, 0x90, 0x90][..], // wrmsr
        &[0x0f, 0x22, 0xd8, 0x90][..], // mov cr3, rax
        &[0xcc, 0xfa, 0x90, 0x90][..],
        &[0x9c, 0x58, 0x90, 0x90][..], // pushf does not fault
        &[0x0f][..],
        &[][..],
    ] {
        assert!(LaneInstruction::decode(bytes).is_none(), "{bytes:x?}");
    }
    for bytes in [&[0xfa][..], &[0xfb], &[0x0f, 0x09], &[0x90], &[]] {
        assert!(LaneInstruction::decode_stepped(bytes).is_none(), "{bytes:x?}");
    }
    let mut end = registers();
    end[0] = u64::MAX;
    let before = end;
    assert_eq!(LaneInstruction::ClearInterruptFlag.project(&mut end, 0, no_stack), None);
    assert_eq!(end, before);
}
