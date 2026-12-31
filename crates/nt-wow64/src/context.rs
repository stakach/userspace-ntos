//! The i386 `CONTEXT`.

use core::mem::{offset_of, size_of};

use nt_thread_start::{
    initialize_amd64_user_context, AMD64_CONTEXT_SIZE, CONTEXT_RAX_OFFSET, CONTEXT_RBP_OFFSET,
    CONTEXT_RBX_OFFSET, CONTEXT_RCX_OFFSET, CONTEXT_RDI_OFFSET, CONTEXT_RDX_OFFSET,
    CONTEXT_RIP_OFFSET, CONTEXT_RSI_OFFSET, CONTEXT_RSP_OFFSET,
};

use crate::Plain;

pub const CONTEXT_I386: u32 = 0x0001_0000;
pub const CONTEXT_I386_CONTROL: u32 = CONTEXT_I386 | 0x01;
pub const CONTEXT_I386_INTEGER: u32 = CONTEXT_I386 | 0x02;
pub const CONTEXT_I386_SEGMENTS: u32 = CONTEXT_I386 | 0x04;
pub const CONTEXT_I386_FLOATING_POINT: u32 = CONTEXT_I386 | 0x08;
pub const CONTEXT_I386_DEBUG_REGISTERS: u32 = CONTEXT_I386 | 0x10;
pub const CONTEXT_I386_EXTENDED_REGISTERS: u32 = CONTEXT_I386 | 0x20;
const CONTEXT_I386_ALL: u32 = CONTEXT_I386 | 0x3F;
pub const CONTEXT_I386_FULL: u32 =
    CONTEXT_I386_CONTROL | CONTEXT_I386_INTEGER | CONTEXT_I386_SEGMENTS;

/// The groups of the AMD64 `CONTEXT`. EBP is a control register in the i386 form and an integer
/// register in this one.
const NATIVE_CONTEXT_AMD64: u32 = 0x0010_0000;
const NATIVE_CONTEXT_CONTROL: u32 = 0x0010_0001;
const NATIVE_CONTEXT_INTEGER: u32 = 0x0010_0002;
const NATIVE_CONTEXT_FLOATING_POINT: u32 = 0x0010_0008;
pub const NATIVE_CONTEXT_DEBUG_REGISTERS: u32 = 0x0010_0010;
pub const NATIVE_CONTEXT_ALL: u32 = 0x0010_001F;

/// The selectors of 32-bit user mode. `wow64cpu.dll` has them built in.
pub const CODE_SELECTOR: u32 = 0x23;
pub const DATA_SELECTOR: u32 = 0x2B;
pub const TEB_SELECTOR: u32 = 0x53;

/// Offsets of `CONTEXT.SegCs` and `CONTEXT.EFlags`.
const AMD64_CODE_SELECTOR: usize = 0x38;
const AMD64_EFLAGS: usize = 0x44;
/// Offsets of `CONTEXT.ContextFlags`, `MxCsr`, `SegDs`, `SegSs`, `Dr0` and `FltSave`.
const AMD64_CONTEXT_FLAGS: usize = 0x30;
const AMD64_MXCSR: usize = 0x34;
const AMD64_DATA_SELECTORS: usize = 0x3A;
const AMD64_STACK_SELECTOR: usize = 0x42;
const AMD64_DEBUG_REGISTERS: usize = 0x48;
const AMD64_FLOAT_SAVE: usize = 0x100;

const INITIAL_CONTROL_WORD: u16 = 0x027F;
const INITIAL_MXCSR: u32 = 0x1F80;
const EFLAGS_INTERRUPT: u32 = 0x0200;
/// The I/O privilege level, which a new thread keeps from its creator's CONTEXT.
const EFLAGS_IOPL: u32 = 0x3000;

const FX_CONTROL_WORD: usize = 0;
const FX_STATUS_WORD: usize = 2;
const FX_TAG_WORD: usize = 4;
const FX_OPCODE: usize = 6;
const FX_INSTRUCTION_POINTER: usize = 8;
const FX_CODE_SELECTOR: usize = 12;
const FX_DATA_POINTER: usize = 16;
const FX_DATA_SELECTOR: usize = 20;
const FX_MXCSR: usize = 24;
const FX_REGISTERS: usize = 32;
const FX_REGISTER_STRIDE: usize = 16;
const X87_REGISTER_BYTES: usize = 10;

/// `FLOATING_SAVE_AREA`: the x87 state in `FNSAVE` form.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FloatingSaveArea {
    pub control_word: u32,
    pub status_word: u32,
    pub tag_word: u32,
    pub error_offset: u32,
    pub error_selector: u32,
    pub data_offset: u32,
    pub data_selector: u32,
    pub register_area: [u8; 80],
    pub cr0_npx_state: u32,
}

/// The i386 `CONTEXT`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct I386Context {
    pub context_flags: u32,
    /// `Dr0`–`Dr3`, `Dr6`, `Dr7`.
    pub debug_registers: [u32; 6],
    pub float_save: FloatingSaveArea,
    pub seg_gs: u32,
    pub seg_fs: u32,
    pub seg_es: u32,
    pub seg_ds: u32,
    pub edi: u32,
    pub esi: u32,
    pub ebx: u32,
    pub edx: u32,
    pub ecx: u32,
    pub eax: u32,
    pub ebp: u32,
    pub eip: u32,
    pub seg_cs: u32,
    pub eflags: u32,
    pub esp: u32,
    pub seg_ss: u32,
    /// The x87 and SSE state in `FXSAVE` form.
    pub extended_registers: [u8; 512],
}

const _: () = assert!(size_of::<FloatingSaveArea>() == 0x70);
const _: () = assert!(offset_of!(I386Context, debug_registers) == 0x04);
const _: () = assert!(offset_of!(I386Context, float_save) == 0x1C);
const _: () = assert!(offset_of!(I386Context, seg_gs) == 0x8C);
const _: () = assert!(offset_of!(I386Context, edi) == 0x9C);
const _: () = assert!(offset_of!(I386Context, eax) == 0xB0);
const _: () = assert!(offset_of!(I386Context, eip) == 0xB8);
const _: () = assert!(offset_of!(I386Context, seg_ss) == 0xC8);
const _: () = assert!(offset_of!(I386Context, extended_registers) == 0xCC);
const _: () = assert!(size_of::<I386Context>() == 0x2CC);

// SAFETY: `repr(C)`, u32 fields and byte arrays whose sizes are multiples of 4: no padding.
unsafe impl Plain for I386Context {}
// SAFETY: the same.
unsafe impl Plain for FloatingSaveArea {}

/// The `CONTEXT` with which `NtCreateThread` makes the first thread of a WOW64 process: `Eax` and
/// `Eip` hold the image's entry point and `Ebx` the PEB, as the 32-bit `LdrInitializeThunk`
/// expects.
pub fn write_first_thread_context(
    context: &mut [u8; AMD64_CONTEXT_SIZE],
    entry: u32,
    peb32: u32,
    stack_base: u32,
) {
    initialize_amd64_user_context(context, u64::from(entry), 0, u64::from(stack_base));
    put_u16(context, AMD64_CODE_SELECTOR, CODE_SELECTOR as u16);
    put_u32(context, CONTEXT_RAX_OFFSET as usize, entry);
    put_u32(context, CONTEXT_RBX_OFFSET as usize, peb32);
    put_u32(context, CONTEXT_RSP_OFFSET as usize, stack_base);
}

impl I386Context {
    /// The 32-bit registers in the AMD64 `CONTEXT` of a thread to create. Its code selector says
    /// that they belong to 32-bit code; nothing else of the 64-bit form has a meaning there.
    pub fn from_amd64(context: &[u8; AMD64_CONTEXT_SIZE]) -> Self {
        let register = |offset: u64| get_u32(context, offset as usize);
        Self {
            edi: register(CONTEXT_RDI_OFFSET),
            esi: register(CONTEXT_RSI_OFFSET),
            ebx: register(CONTEXT_RBX_OFFSET),
            edx: register(CONTEXT_RDX_OFFSET),
            ecx: register(CONTEXT_RCX_OFFSET),
            eax: register(CONTEXT_RAX_OFFSET),
            ebp: register(CONTEXT_RBP_OFFSET),
            eip: register(CONTEXT_RIP_OFFSET),
            esp: register(CONTEXT_RSP_OFFSET),
            eflags: get_u32(context, AMD64_EFLAGS),
            ..Self::zeroed()
        }
    }

    /// The registers of a thread that runs 32-bit code, from its complete AMD64 `CONTEXT`.
    pub fn of_running_thread(context: &[u8; AMD64_CONTEXT_SIZE]) -> Self {
        let selector = |offset: usize| u32::from(get_u16(context, offset));
        let mut own = Self {
            seg_cs: selector(AMD64_CODE_SELECTOR),
            seg_ss: selector(AMD64_STACK_SELECTOR),
            seg_ds: selector(AMD64_DATA_SELECTORS),
            seg_es: selector(AMD64_DATA_SELECTORS + 2),
            seg_fs: selector(AMD64_DATA_SELECTORS + 4),
            seg_gs: selector(AMD64_DATA_SELECTORS + 6),
            ..Self::from_amd64(context)
        };
        for (index, register) in own.debug_registers.iter_mut().enumerate() {
            *register = get_u32(context, AMD64_DEBUG_REGISTERS + index * 8);
        }
        own.extended_registers
            .copy_from_slice(&context[AMD64_FLOAT_SAVE..AMD64_FLOAT_SAVE + 512]);
        own.float_save = float_save_of(&own.extended_registers);
        own
    }

    /// Put the registers into the complete AMD64 `CONTEXT` of a thread that runs 32-bit code, and
    /// ask there for the groups that contain those in `flags`. The selectors stay.
    pub fn store_in(&self, context: &mut [u8; AMD64_CONTEXT_SIZE], flags: u32) {
        let group = |own: u32, native: u32| {
            if flags & own & !CONTEXT_I386 != 0 {
                native
            } else {
                0
            }
        };
        let native = group(
            CONTEXT_I386_CONTROL | CONTEXT_I386_INTEGER,
            NATIVE_CONTEXT_CONTROL | NATIVE_CONTEXT_INTEGER,
        ) | group(
            CONTEXT_I386_FLOATING_POINT | CONTEXT_I386_EXTENDED_REGISTERS,
            NATIVE_CONTEXT_FLOATING_POINT,
        ) | group(CONTEXT_I386_DEBUG_REGISTERS, NATIVE_CONTEXT_DEBUG_REGISTERS);
        put_u32(context, AMD64_CONTEXT_FLAGS, NATIVE_CONTEXT_AMD64 | native);
        if get_u16(context, AMD64_CODE_SELECTOR) == 0 {
            put_u16(context, AMD64_CODE_SELECTOR, CODE_SELECTOR as u16);
        }
        put_u32(context, AMD64_EFLAGS, self.eflags);
        for (offset, value) in [
            (CONTEXT_RDI_OFFSET, self.edi),
            (CONTEXT_RSI_OFFSET, self.esi),
            (CONTEXT_RBX_OFFSET, self.ebx),
            (CONTEXT_RDX_OFFSET, self.edx),
            (CONTEXT_RCX_OFFSET, self.ecx),
            (CONTEXT_RAX_OFFSET, self.eax),
            (CONTEXT_RBP_OFFSET, self.ebp),
            (CONTEXT_RIP_OFFSET, self.eip),
            (CONTEXT_RSP_OFFSET, self.esp),
        ] {
            put_u32(context, offset as usize, value);
            put_u32(context, offset as usize + 4, 0);
        }
        for (index, register) in self.debug_registers.iter().enumerate() {
            put_u32(context, AMD64_DEBUG_REGISTERS + index * 8, *register);
            put_u32(context, AMD64_DEBUG_REGISTERS + index * 8 + 4, 0);
        }
        put_u32(
            context,
            AMD64_MXCSR,
            get_u32(&self.extended_registers, FX_MXCSR),
        );
        context[AMD64_FLOAT_SAVE..AMD64_FLOAT_SAVE + 512].copy_from_slice(&self.extended_registers);
    }

    /// Only the register groups in `flags`, as a query returns them.
    pub fn requested(&self, flags: u32) -> Self {
        let groups = CONTEXT_I386 | flags & (CONTEXT_I386_ALL & !CONTEXT_I386);
        let mut answer = Self::zeroed();
        answer.context_flags = groups;
        answer.copy_groups(self, groups);
        if groups & CONTEXT_I386_FLOATING_POINT != CONTEXT_I386_FLOATING_POINT {
            answer.float_save = Plain::zeroed();
        }
        if groups & CONTEXT_I386_EXTENDED_REGISTERS != CONTEXT_I386_EXTENDED_REGISTERS {
            answer.extended_registers = [0; 512];
        }
        answer
    }

    /// The registers for a thread that is to call `routine` with `argument`, on a stack that ends
    /// at `stack_base`. `RtlUserThreadStart` takes both in registers. Only user mode knows where
    /// that is, so `eip` stays 0 until [`crate::CpuArea::enter_at`].
    pub fn calling(routine: u32, argument: u32, stack_base: u32) -> Self {
        let mut context = <Self as Plain>::zeroed();
        context.eax = routine;
        context.ebx = argument;
        context.esp = stack_base - 16;
        context.thread_start()
    }

    /// The context a new thread gets for the one its creator supplied: flat segments, a clean
    /// floating-point state and no privileged flags.
    pub fn thread_start(mut self) -> Self {
        self.context_flags =
            CONTEXT_I386_FULL | CONTEXT_I386_FLOATING_POINT | CONTEXT_I386_EXTENDED_REGISTERS;
        self.debug_registers = [0; 6];
        self.seg_cs = CODE_SELECTOR;
        self.seg_ds = DATA_SELECTOR;
        self.seg_es = DATA_SELECTOR;
        self.seg_ss = DATA_SELECTOR;
        self.seg_gs = DATA_SELECTOR;
        self.seg_fs = TEB_SELECTOR;
        self.eflags = (self.eflags & EFLAGS_IOPL) | EFLAGS_INTERRUPT;
        self.extended_registers = [0; 512];
        put_u16(
            &mut self.extended_registers,
            FX_CONTROL_WORD,
            INITIAL_CONTROL_WORD,
        );
        put_u32(&mut self.extended_registers, FX_MXCSR, INITIAL_MXCSR);
        self.float_save = float_save_of(&self.extended_registers);
        self
    }

    /// Copy the register groups that `flags` names from `source`.
    ///
    /// The two floating-point groups describe one state. Setting either changes both forms, so a
    /// later reader of the other form sees it.
    pub fn copy_groups(&mut self, source: &Self, flags: u32) {
        let wants = |group: u32| flags & group == group;
        if wants(CONTEXT_I386_CONTROL) {
            self.ebp = source.ebp;
            self.eip = source.eip;
            self.esp = source.esp;
            self.seg_cs = source.seg_cs;
            self.seg_ss = source.seg_ss;
            self.eflags = source.eflags;
        }
        if wants(CONTEXT_I386_INTEGER) {
            self.edi = source.edi;
            self.esi = source.esi;
            self.ebx = source.ebx;
            self.edx = source.edx;
            self.ecx = source.ecx;
            self.eax = source.eax;
        }
        if wants(CONTEXT_I386_SEGMENTS) {
            self.seg_gs = source.seg_gs;
            self.seg_fs = source.seg_fs;
            self.seg_es = source.seg_es;
            self.seg_ds = source.seg_ds;
        }
        if wants(CONTEXT_I386_DEBUG_REGISTERS) {
            self.debug_registers = source.debug_registers;
        }
        if wants(CONTEXT_I386_EXTENDED_REGISTERS) {
            self.extended_registers = source.extended_registers;
            self.float_save = float_save_of(&self.extended_registers);
        } else if wants(CONTEXT_I386_FLOATING_POINT) {
            self.float_save = source.float_save;
            store_float_save(&mut self.extended_registers, &self.float_save);
        }
    }
}

/// The `FNSAVE` form of the x87 part of an `FXSAVE` image.
pub fn float_save_of(fx: &[u8; 512]) -> FloatingSaveArea {
    let status = get_u16(fx, FX_STATUS_WORD);
    let mut register_area = [0; 80];
    for (index, register) in register_area
        .as_chunks_mut::<X87_REGISTER_BYTES>()
        .0
        .iter_mut()
        .enumerate()
    {
        let start = FX_REGISTERS + index * FX_REGISTER_STRIDE;
        register.copy_from_slice(&fx[start..start + X87_REGISTER_BYTES]);
    }
    FloatingSaveArea {
        // FNSAVE stores the words with their upper halves set.
        control_word: 0xFFFF_0000 | u32::from(get_u16(fx, FX_CONTROL_WORD)),
        status_word: 0xFFFF_0000 | u32::from(status),
        tag_word: 0xFFFF_0000 | u32::from(full_tag_word(fx[FX_TAG_WORD], status, &register_area)),
        error_offset: get_u32(fx, FX_INSTRUCTION_POINTER),
        error_selector: u32::from(get_u16(fx, FX_CODE_SELECTOR))
            | u32::from(get_u16(fx, FX_OPCODE)) << 16,
        data_offset: get_u32(fx, FX_DATA_POINTER),
        data_selector: 0xFFFF_0000 | u32::from(get_u16(fx, FX_DATA_SELECTOR)),
        register_area,
        cr0_npx_state: 0,
    }
}

/// Replace the x87 part of an `FXSAVE` image. The SSE state and `MXCSR` stay.
pub fn store_float_save(fx: &mut [u8; 512], save: &FloatingSaveArea) {
    put_u16(fx, FX_CONTROL_WORD, save.control_word as u16);
    put_u16(fx, FX_STATUS_WORD, save.status_word as u16);
    // One bit per register instead of two; both tag words are in physical register order.
    fx[FX_TAG_WORD] = (0..8)
        .filter(|register| save.tag_word >> (register * 2) & 3 != 3)
        .fold(0, |tags, register| tags | 1 << register);
    put_u16(fx, FX_OPCODE, (save.error_selector >> 16) as u16 & 0x07FF);
    put_u32(fx, FX_INSTRUCTION_POINTER, save.error_offset);
    put_u16(fx, FX_CODE_SELECTOR, save.error_selector as u16);
    put_u32(fx, FX_DATA_POINTER, save.data_offset);
    put_u16(fx, FX_DATA_SELECTOR, save.data_selector as u16);
    for (index, register) in save
        .register_area
        .as_chunks::<X87_REGISTER_BYTES>()
        .0
        .iter()
        .enumerate()
    {
        let start = FX_REGISTERS + index * FX_REGISTER_STRIDE;
        fx[start..start + X87_REGISTER_BYTES].copy_from_slice(register);
    }
}

/// Classify the registers an `FXSAVE` tag byte marks in use: valid 0, zero 1, special 2, empty 3.
/// The tags are in physical order and the registers in stack order, from the top in `status`.
fn full_tag_word(in_use: u8, status: u16, registers: &[u8; 80]) -> u16 {
    let top = usize::from(status >> 11 & 7);
    (0..8usize).fold(0, |tags, physical| {
        let tag = if in_use & 1 << physical == 0 {
            3
        } else {
            let start = (physical + 8 - top) % 8 * X87_REGISTER_BYTES;
            let register = &registers[start..start + X87_REGISTER_BYTES];
            let exponent = u16::from_le_bytes([register[8], register[9]]) & 0x7FFF;
            let integer_bit = register[7] & 0x80 != 0;
            match exponent {
                0 if register[..8] == [0; 8] => 1,
                0 | 0x7FFF => 2,
                _ if integer_bit => 0,
                _ => 2,
            }
        };
        tags | tag << (physical * 2)
    })
}

fn get_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn get_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from(get_u16(bytes, offset)) | u32::from(get_u16(bytes, offset + 2)) << 16
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
