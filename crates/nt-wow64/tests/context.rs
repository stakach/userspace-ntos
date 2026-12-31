use nt_thread_start::AMD64_CONTEXT_SIZE;
use nt_wow64::context::*;
use nt_wow64::{CpuArea, I386Context, Plain};

/// ST0 = 1.0 and ST1 = 0.0 pushed on an empty stack: top is 6, physical registers 6 and 7.
fn fx_with_two_values() -> [u8; 512] {
    let mut fx = [0; 512];
    fx[0..2].copy_from_slice(&0x027Fu16.to_le_bytes());
    fx[2..4].copy_from_slice(&(6u16 << 11).to_le_bytes());
    fx[4] = 0b1100_0000;
    fx[6..8].copy_from_slice(&0x05E8u16.to_le_bytes());
    fx[8..12].copy_from_slice(&0x0040_1000u32.to_le_bytes());
    fx[12..14].copy_from_slice(&0x23u16.to_le_bytes());
    fx[16..20].copy_from_slice(&0x0012_FF00u32.to_le_bytes());
    fx[20..22].copy_from_slice(&0x2Bu16.to_le_bytes());
    fx[24..28].copy_from_slice(&0x1F80u32.to_le_bytes());
    fx[32..42].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0x80, 0xFF, 0x3F]);
    // XMM0
    fx[160..176].fill(0x77);
    fx
}

fn process_start(entry: u32, peb: u32, stack_base: u32) -> I386Context {
    let mut context = [0xEE; AMD64_CONTEXT_SIZE];
    write_first_thread_context(&mut context, entry, peb, stack_base);
    assert_eq!(context[0x38..0x3A], [0x23, 0]);
    I386Context::from_amd64(&context).thread_start()
}

#[test]
fn a_process_starts_at_its_entry_with_flat_segments() {
    let context = process_start(0x0040_12A0, 0x7FFD_E000, 0x0013_0000);
    assert_eq!((context.eip, context.eax), (0x0040_12A0, 0x0040_12A0));
    assert_eq!((context.ebx, context.esp), (0x7FFD_E000, 0x0013_0000));
    assert_eq!(context.context_flags, 0x0001_002F);
    assert_eq!((context.seg_cs, context.seg_fs), (0x23, 0x53));
    assert_eq!(
        [
            context.seg_ds,
            context.seg_es,
            context.seg_ss,
            context.seg_gs
        ],
        [0x2B; 4]
    );
    assert_eq!(context.eflags, 0x200);
    assert_eq!(context.extended_registers[0..2], [0x7F, 0x02]);
    assert_eq!(context.extended_registers[24..28], [0x80, 0x1F, 0, 0]);
    assert_eq!(context.float_save.control_word as u16, 0x027F);
    assert_eq!(context.float_save.tag_word, 0xFFFF_FFFF);
}

#[test]
fn a_new_thread_keeps_its_registers_but_not_privileged_flags() {
    let mut supplied = I386Context::zeroed();
    supplied.eip = 0x7709_1000;
    supplied.ecx = 5;
    supplied.eflags = 0x0001_3346; // RF, IOPL 3, TF, IF, ZF, PF
    supplied.seg_cs = 0x1B;
    supplied.debug_registers[5] = 0x401;
    let context = supplied.thread_start();
    assert_eq!((context.eip, context.ecx), (0x7709_1000, 5));
    assert_eq!(context.eflags, 0x3200);
    assert_eq!(context.seg_cs, 0x23);
    assert_eq!(context.debug_registers, [0; 6]);
}

#[test]
fn only_the_named_groups_are_copied() {
    let mut source = process_start(1, 2, 3);
    source.edi = 4;
    source.debug_registers = [5; 6];
    source.ebp = 6;

    let mut target = I386Context::zeroed();
    target.copy_groups(&source, CONTEXT_I386_CONTROL);
    assert_eq!((target.eip, target.esp, target.ebp), (1, 3, 6));
    assert_eq!(target.seg_cs, 0x23);
    assert_eq!((target.eax, target.edi, target.seg_ds), (0, 0, 0));

    target.copy_groups(&source, CONTEXT_I386_INTEGER | CONTEXT_I386_SEGMENTS);
    assert_eq!((target.eax, target.ebx, target.edi), (1, 2, 4));
    assert_eq!(target.seg_ds, 0x2B);
    assert_eq!(target.debug_registers, [0; 6]);
    assert_eq!(target.float_save.control_word, 0);

    // The architecture bit alone names no group.
    target.copy_groups(&source, 0x10);
    assert_eq!(target.debug_registers, [0; 6]);
    target.copy_groups(&source, CONTEXT_I386_DEBUG_REGISTERS);
    assert_eq!(target.debug_registers, [5; 6]);
    assert_eq!(
        target.context_flags, 0,
        "the flags belong to each context's owner"
    );
}

#[test]
fn the_fsave_form_has_full_tags_in_physical_order() {
    let save = float_save_of(&fx_with_two_values());
    // Physical 7 is ST1 (zero, 1), physical 6 is ST0 (valid, 0), the rest are empty (3).
    assert_eq!(save.tag_word as u16, 0b01_00_11_11_11_11_11_11);
    assert_eq!(save.status_word as u16, 6 << 11);
    assert_eq!(save.error_offset, 0x0040_1000);
    assert_eq!(save.error_selector, 0x05E8_0023);
    assert_eq!(save.data_offset, 0x0012_FF00);
    assert_eq!(save.data_selector as u16, 0x2B);
    assert_eq!(
        save.register_area[..10],
        [0, 0, 0, 0, 0, 0, 0, 0x80, 0xFF, 0x3F]
    );
}

#[test]
fn infinities_and_denormals_are_special() {
    let mut fx = fx_with_two_values();
    fx[40..42].copy_from_slice(&0x7FFFu16.to_le_bytes()); // ST0: infinity
    fx[48] = 1; // ST1: denormal
    assert_eq!(
        float_save_of(&fx).tag_word as u16,
        0b10_10_11_11_11_11_11_11
    );
}

#[test]
fn both_floating_point_forms_stay_one_state() {
    let fx = fx_with_two_values();
    let mut source = I386Context::zeroed();
    source.extended_registers = fx;
    let mut target = I386Context::zeroed();
    target.copy_groups(&source, CONTEXT_I386_EXTENDED_REGISTERS);
    assert_eq!(target.extended_registers, fx);
    assert_eq!(target.float_save, float_save_of(&fx));

    // The old form changes the x87 part and leaves SSE alone.
    let mut other = I386Context::zeroed();
    other.extended_registers[160..176].fill(0x11);
    other.extended_registers[24..28].copy_from_slice(&0x1FC0u32.to_le_bytes());
    other.copy_groups(&target, CONTEXT_I386_FLOATING_POINT);
    assert_eq!(other.extended_registers[..24], fx[..24]);
    assert_eq!(other.extended_registers[32..160], fx[32..160]);
    assert_eq!(other.extended_registers[160..176], [0x11; 16]);
    assert_eq!(other.extended_registers[24..26], [0xC0, 0x1F]);
}

#[test]
fn the_cpu_area_is_aligned_at_the_top_of_the_stack() {
    let area = CpuArea::new(process_start(0x40_1000, 0x7FFD_E000, 0x13_0000));
    let bytes = area.as_bytes();
    assert_eq!(bytes[..4], [0, 0, 0x4C, 0x01]);
    assert_eq!(bytes[4 + 0xB8..4 + 0xBC], 0x40_1000u32.to_le_bytes());
    assert_eq!(CpuArea::address(0x8_0000), Some(0x8_0000 - 0x2E0));
    assert_eq!(CpuArea::address(0x100), None);
    assert_eq!(CpuArea::from_bytes(bytes), Some(area));
    assert_eq!(CpuArea::from_bytes(&bytes[1..]), None);
}

fn running() -> [u8; AMD64_CONTEXT_SIZE] {
    let mut native = [0u8; AMD64_CONTEXT_SIZE];
    for (index, byte) in native.iter_mut().enumerate() {
        *byte = index as u8 | 1;
    }
    native[0x38..0x3A].copy_from_slice(&0x23u16.to_le_bytes());
    native
}

#[test]
fn the_registers_of_a_running_thread_survive_a_round_trip() {
    let before = I386Context::of_running_thread(&running());
    assert_eq!(before.seg_cs, 0x23);
    let mut native = running();
    before.store_in(&mut native, CONTEXT_I386_FULL);
    assert_eq!(I386Context::of_running_thread(&native), before);
    // R8 to R15 are live in 32-bit code: wow64cpu.dll keeps its own state there.
    assert_eq!(native[0xB8..0xF8], running()[0xB8..0xF8]);
}

#[test]
fn a_change_asks_for_the_native_groups_that_hold_the_changed_registers() {
    let native_groups = |flags| {
        let mut native = running();
        I386Context::zeroed().store_in(&mut native, flags);
        u32::from_le_bytes(native[0x30..0x34].try_into().unwrap())
    };
    // EBP is an integer register in the AMD64 form.
    assert_eq!(native_groups(CONTEXT_I386_CONTROL), 0x10_0003);
    assert_eq!(native_groups(CONTEXT_I386_SEGMENTS), 0x10_0000);
    assert_eq!(native_groups(CONTEXT_I386_FLOATING_POINT), 0x10_0008);
    assert_eq!(native_groups(CONTEXT_I386_EXTENDED_REGISTERS), 0x10_0008);
    assert_eq!(native_groups(CONTEXT_I386_DEBUG_REGISTERS), 0x10_0010);
}

#[test]
fn a_query_returns_only_the_groups_it_asked_for() {
    let context = I386Context::of_running_thread(&running());
    let answer = context.requested(CONTEXT_I386_CONTROL);
    assert_eq!(answer.context_flags, CONTEXT_I386_CONTROL);
    assert_eq!((answer.eip, answer.ebp), (context.eip, context.ebp));
    assert_eq!((answer.eax, answer.seg_fs), (0, 0));
    assert_eq!(answer.extended_registers, [0; 512]);
    let answer = context.requested(CONTEXT_I386_FLOATING_POINT);
    assert_eq!(answer.float_save, context.float_save);
    assert_eq!(answer.extended_registers, [0; 512]);
}
