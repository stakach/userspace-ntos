//! `INS` and `OUTS` of a hosted driver: a card without DMA moves its frames with them.

use super::*;
use nt_kernel_exec::x86_io::{PortIoDirection, StringPortIoInstruction, StringPortProgress};

const DIRECTION_FLAG: u64 = 1 << 10;
// Where `seL4_UserContext` keeps them.
const RFLAGS: usize = 2;
const RCX: usize = 5;
const RSI: usize = 7;
const RDI: usize = 8;

/// What one fault moves at most, so that a long transfer does not keep root from other work.
const UNITS_PER_FAULT: u64 = 1024;

const PAGE: u64 = 0x1000;

/// Root's address for the driver memory at `address`.
unsafe fn memory(shared_va: u64, address: u64, bytes: u64) -> Option<u64> {
    if let Some((instance, inst)) =
        instance_by_shared_va(shared_va).or_else(|| hosted_class_irp_lane::instance_for_shared(shared_va))
    {
        return hosted_driver_component_object_exec_va(instance, inst, address, bytes);
    }
    let (instance, inst) = hosted_irq_instance_by_shared_va(shared_va)?;
    component_to_exec_va_for_instance(instance, inst, address, bytes)
        .or_else(|| interrupt_lane_stack(shared_va, address, bytes))
}

unsafe fn interrupt_lane_stack(shared_va: u64, address: u64, bytes: u64) -> Option<u64> {
    let lane = hosted_irq_lanes()?.iter().find(|lane| lane.exec_shared_va == shared_va)?;
    translate_component_range(
        address,
        bytes,
        FSD_WORKER_VADDR,
        FSD_WORKER_STACK_FRAMES * 0x1000,
        lane.exec_arena_va.checked_sub(FSD_IRQ_LANE_ARENA_OFFSET)?,
    )
}

unsafe fn move_unit(
    port_cap: u64, port: u16, direction: PortIoDirection, width_bits: u8, at: u64,
) -> bool {
    let error = match (direction, width_bits) {
        (PortIoDirection::Read, 8) => {
            let (value, error) = crate::io_in8_r(port_cap, port);
            if error == 0 { write_unaligned(at as *mut u8, value); }
            error
        }
        (PortIoDirection::Read, 16) => {
            let (value, error) = crate::io_in16_r(port_cap, port);
            if error == 0 { write_unaligned(at as *mut u16, value); }
            error
        }
        (PortIoDirection::Read, _) => {
            let (value, error) = crate::io_in32_r(port_cap, port);
            if error == 0 { write_unaligned(at as *mut u32, value); }
            error
        }
        (PortIoDirection::Write, 8) => crate::io_out8(port_cap, port, read_unaligned(at as *const u8)),
        (PortIoDirection::Write, 16) => crate::io_out16(port_cap, port, read_unaligned(at as *const u16)),
        (PortIoDirection::Write, _) => crate::io_out32(port_cap, port, read_unaligned(at as *const u32)),
    };
    error == 0
}

/// Run the instruction at `ip` with the driver's registers. Returns where the driver goes on: at
/// the same instruction while units are left. `None` when not one unit could be moved.
pub(crate) unsafe fn transfer(
    shared_va: u64,
    port_cap: u64,
    port: u16,
    instruction: StringPortIoInstruction,
    ip: u64,
    registers: &mut [u64; 20],
) -> Option<u64> {
    let next = ip + u64::from(instruction.len);
    let pointer = match instruction.direction {
        PortIoDirection::Read => RDI,
        PortIoDirection::Write => RSI,
    };
    let start = StringPortProgress {
        count: if instruction.repeat { registers[RCX] } else { 1 },
        address: registers[pointer],
    };
    if start.count == 0 {
        return Some(next);
    }
    let bytes = u64::from(instruction.width_bits / 8);
    // The last page looked up, as the driver sees it and as root does.
    let mut page = None;
    let end = instruction.advance(
        start,
        registers[RFLAGS] & DIRECTION_FLAG != 0,
        UNITS_PER_FAULT,
        |address| {
            let offset = address % PAGE;
            let at = match page {
                Some((base, root)) if base == address - offset && offset + bytes <= PAGE => root + offset,
                _ => {
                    let Some(at) = memory(shared_va, address, bytes) else { return false };
                    if at % PAGE == offset {
                        page = Some((address - offset, at - offset));
                    }
                    at
                }
            };
            move_unit(port_cap, port, instruction.direction, instruction.width_bits, at)
        },
    );
    if end == start {
        return None;
    }
    registers[pointer] = end.address;
    if instruction.repeat {
        registers[RCX] = end.count;
    }
    Some(if end.count == 0 { next } else { ip })
}
