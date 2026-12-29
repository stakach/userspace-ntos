use super::*;

const STACK: u64 = 0x20_0000;

fn live() -> [u64; 20] {
    let mut live = core::array::from_fn(|index| 0xaa00 + index as u64);
    live[RSP] = STACK;
    live[R8] = STACK + RETURN_ADDRESS as u64;
    live[18] = 0;
    live[19] = 0;
    live
}

/// Every word of the stub's frame holds its own offset.
fn frame() -> NativeCallFrame {
    NativeCallFrame::capture::<()>(&live(), |address, bytes| {
        assert_eq!((address, bytes.len()), (STACK, 192));
        for (index, word) in bytes.chunks_exact_mut(8).enumerate() {
            word.copy_from_slice(&(0x1000 + index as u64 * 8).to_le_bytes());
        }
        Ok(())
    })
    .unwrap()
    .unwrap()
}

fn change(registers: &[(usize, u64)]) -> LegacyContextRestore {
    let mut change = LegacyContextRestore {
        registers: [0; 20],
        register_mask: 0,
        floating_point: None,
        debug: None,
    };
    for &(index, value) in registers {
        change.registers[index] = value;
        change.register_mask |= 1 << index;
    }
    change
}

#[test]
fn a_thread_outside_the_stub_has_no_frame_and_is_not_read() {
    let mut other = live();
    other[R8] += 8;
    let refuse = |_: u64, _: &mut [u8]| -> Result<(), u32> { panic!("read") };
    assert!(NativeCallFrame::capture(&other, refuse).unwrap().is_none());
    other[RSP] = u64::MAX;
    assert!(NativeCallFrame::capture(&other, refuse).unwrap().is_none());
    assert_eq!(NativeCallFrame::capture(&live(), |_, _| Err(7)).unwrap_err(), 7);
}

#[test]
fn the_caller_sees_its_own_registers() {
    let caller = frame().application();
    assert_eq!(caller[RIP], 0x1000 + 184);
    assert_eq!(caller[RSP], STACK + 192);
    // rdi, rsi, r15, r12 and r13, in the order the stub pushed them.
    assert_eq!([8, 7, 17, 14, 15].map(|index| caller[index]), [176, 168, 160, 152, 144].map(|at| 0x1000 + at));
    // The arguments rcx, rdx, r8, r9.
    assert_eq!([5, 6, 10, 11].map(|index| caller[index]), [0x1000, 0x1008, 0x1010, 0x1018]);
    assert_eq!([RBX, RBP, R14].map(|index| caller[index]), [RBX, RBP, R14].map(|index| live()[index]));
}

#[test]
fn a_change_that_keeps_the_place_leaves_the_answer_to_the_service() {
    let frame = frame();
    let caller = frame.application();
    // A debugger writes back everything it read, with rbx and rsi changed.
    let mut all = change(&core::array::from_fn::<_, 18, _>(|index| (index, caller[index])));
    all.registers[RBX] = 1;
    all.registers[7] = 2;
    let NativeCallEdit::Returns { pushed_va, pushed, install } = frame.edit(&all) else {
        panic!("the thread stays in the service");
    };
    assert_eq!(pushed_va, STACK + 144);
    let words: [u64; 5] = core::array::from_fn(|slot| captured_u64(&pushed, slot as u64 * 8));
    assert_eq!(words, [0x1000 + 144, 0x1000 + 152, 0x1000 + 160, 2, 0x1000 + 176]);
    assert_eq!(install.register_mask, UNTOUCHED);
    assert_eq!(install.registers[RBX], 1);

    let NativeCallEdit::Returns { install, .. } = frame.edit(&change(&[(3, 9)])) else {
        panic!("the thread stays in the service");
    };
    assert_eq!(install.register_mask, 0);
}

#[test]
fn a_change_of_place_takes_the_thread_out_of_the_service() {
    let frame = frame();
    for moved in [RIP, RSP] {
        let NativeCallEdit::Leaves(install) = frame.edit(&change(&[(moved, 0x5000), (3, 9)])) else {
            panic!("the thread leaves the service");
        };
        assert_eq!(install.register_mask, (1 << 18) - 1);
        for index in 0..18 {
            let expected = match index {
                3 => 9,
                index if index == moved => 0x5000,
                index => frame.application()[index],
            };
            assert_eq!(install.registers[index], expected, "register {index}");
        }
    }
}
