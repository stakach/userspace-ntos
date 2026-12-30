//! Small decoder for the privileged x86 port-I/O instructions reflected by a hosted-driver #GP.
//!
//! This deliberately recognizes only the architecturally relevant `IN`/`OUT` and `INS`/`OUTS`
//! forms. It is not a general x86 decoder.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortIoDirection {
    Read,
    Write,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortIoPort {
    Dx,
    Immediate(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortIoInstruction {
    pub direction: PortIoDirection,
    pub port: PortIoPort,
    pub width_bits: u8,
    pub len: u8,
}

impl PortIoInstruction {
    pub const fn width_bytes(self) -> u8 {
        self.width_bits / 8
    }
}

/// Decode one x86-64 `IN` or `OUT` instruction, including the operand-size override used by the
/// 16-bit forms. A REX prefix is accepted because it is semantically inert for these accumulator
/// and `DX` operands, but it must appear in the architecturally valid position after legacy
/// prefixes.
pub fn decode_port_io_instruction(bytes: &[u8]) -> Option<PortIoInstruction> {
    let mut index = 0usize;
    let mut operand_16 = false;
    if bytes.get(index) == Some(&0x66) {
        operand_16 = true;
        index += 1;
    }
    if bytes
        .get(index)
        .is_some_and(|byte| (0x40..=0x4f).contains(byte))
    {
        index += 1;
    }

    let opcode = *bytes.get(index)?;
    index += 1;
    let (direction, port, width_bits) = match opcode {
        0xec => (PortIoDirection::Read, PortIoPort::Dx, 8),
        0xed => (
            PortIoDirection::Read,
            PortIoPort::Dx,
            if operand_16 { 16 } else { 32 },
        ),
        0xee => (PortIoDirection::Write, PortIoPort::Dx, 8),
        0xef => (
            PortIoDirection::Write,
            PortIoPort::Dx,
            if operand_16 { 16 } else { 32 },
        ),
        0xe4 => (
            PortIoDirection::Read,
            PortIoPort::Immediate(*bytes.get(index)?),
            8,
        ),
        0xe5 => (
            PortIoDirection::Read,
            PortIoPort::Immediate(*bytes.get(index)?),
            if operand_16 { 16 } else { 32 },
        ),
        0xe6 => (
            PortIoDirection::Write,
            PortIoPort::Immediate(*bytes.get(index)?),
            8,
        ),
        0xe7 => (
            PortIoDirection::Write,
            PortIoPort::Immediate(*bytes.get(index)?),
            if operand_16 { 16 } else { 32 },
        ),
        _ => return None,
    };
    if matches!(port, PortIoPort::Immediate(_)) {
        index += 1;
    }
    Some(PortIoInstruction {
        direction,
        port,
        width_bits,
        len: index as u8,
    })
}

/// An `INS` or `OUTS` instruction: the port is in `DX`, the memory at `RDI` or `RSI`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StringPortIoInstruction {
    pub direction: PortIoDirection,
    pub width_bits: u8,
    /// With a `REP` prefix `RCX` counts the units.
    pub repeat: bool,
    pub len: u8,
}

pub fn decode_string_port_io_instruction(bytes: &[u8]) -> Option<StringPortIoInstruction> {
    let mut index = 0usize;
    let (mut operand_16, mut repeat) = (false, false);
    loop {
        match *bytes.get(index)? {
            0x66 if !operand_16 => operand_16 = true,
            // INS and OUTS set no flags to compare, so both repeat prefixes mean the same.
            0xf2 | 0xf3 if !repeat => repeat = true,
            _ => break,
        }
        index += 1;
    }
    if (0x40..=0x4f).contains(bytes.get(index)?) {
        index += 1;
    }
    let (direction, byte) = match *bytes.get(index)? {
        0x6c => (PortIoDirection::Read, true),
        0x6d => (PortIoDirection::Read, false),
        0x6e => (PortIoDirection::Write, true),
        0x6f => (PortIoDirection::Write, false),
        _ => return None,
    };
    let width_bits = match (byte, operand_16) {
        (true, _) => 8,
        (false, true) => 16,
        (false, false) => 32,
    };
    Some(StringPortIoInstruction { direction, width_bits, repeat, len: index as u8 + 1 })
}

/// How far a string transfer has come: what `RCX` and `RDI` or `RSI` hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StringPortProgress {
    pub count: u64,
    pub address: u64,
}

impl StringPortIoInstruction {
    /// Move at most `limit` units, each through `unit(address)`, and stop at the first one that
    /// cannot be moved. The instruction can be interrupted between any two units: it is over when
    /// the count is zero, and goes on from the returned state otherwise.
    pub fn advance(
        self,
        mut progress: StringPortProgress,
        descending: bool,
        limit: u64,
        mut unit: impl FnMut(u64) -> bool,
    ) -> StringPortProgress {
        let width = u64::from(self.width_bits / 8);
        for _ in 0..limit.min(progress.count) {
            if !unit(progress.address) {
                break;
            }
            progress.count -= 1;
            progress.address = if descending {
                progress.address.wrapping_sub(width)
            } else {
                progress.address.wrapping_add(width)
            };
        }
        progress
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn string(
        direction: PortIoDirection,
        width_bits: u8,
        repeat: bool,
        len: u8,
    ) -> Option<StringPortIoInstruction> {
        Some(StringPortIoInstruction { direction, width_bits, repeat, len })
    }

    #[test]
    fn decodes_the_string_forms() {
        use PortIoDirection::*;
        for (bytes, expected) in [
            (&[0x6c][..], string(Read, 8, false, 1)),
            (&[0xf3, 0x6c], string(Read, 8, true, 2)),
            (&[0xf3, 0x66, 0x6d], string(Read, 16, true, 3)),
            (&[0x66, 0xf3, 0x6d], string(Read, 16, true, 3)),
            (&[0xf3, 0x6d], string(Read, 32, true, 2)),
            (&[0xf3, 0x6e], string(Write, 8, true, 2)),
            (&[0xf3, 0x66, 0x48, 0x6f], string(Write, 16, true, 4)),
            (&[0xf3, 0x6f], string(Write, 32, true, 2)),
            (&[0xf3], None),
            (&[0x66, 0xed], None),
            (&[0xf3, 0xa4], None),
        ] {
            assert_eq!(decode_string_port_io_instruction(bytes), expected, "{bytes:x?}");
        }
    }

    #[test]
    fn a_string_transfer_moves_every_unit_in_order() {
        let words = decode_string_port_io_instruction(&[0xf3, 0x66, 0x6d]).unwrap();
        let mut seen = [0; 3];
        let mut next = 0;
        let start = StringPortProgress { count: 3, address: 0x1000 };
        let end = words.advance(start, false, 100, |address| {
            seen[next] = address;
            next += 1;
            true
        });
        assert_eq!(end, StringPortProgress { count: 0, address: 0x1006 });
        assert_eq!(seen, [0x1000, 0x1002, 0x1004]);
        let end = words.advance(start, true, 100, |_| true);
        assert_eq!(end, StringPortProgress { count: 0, address: 0xffa });
    }

    #[test]
    fn a_string_transfer_goes_on_where_it_stopped() {
        let bytes = decode_string_port_io_instruction(&[0xf3, 0x6e]).unwrap();
        let start = StringPortProgress { count: 5, address: 0x20 };
        let halfway = bytes.advance(start, false, 2, |_| true);
        assert_eq!(halfway, StringPortProgress { count: 3, address: 0x22 });
        assert_eq!(bytes.advance(halfway, false, 9, |address| address < 0x23),
            StringPortProgress { count: 2, address: 0x23 });
        assert_eq!(bytes.advance(halfway, false, 9, |_| false), halfway);
    }

    #[test]
    fn decodes_dx_byte_word_and_dword_forms() {
        assert_eq!(
            decode_port_io_instruction(&[0xec]),
            Some(PortIoInstruction {
                direction: PortIoDirection::Read,
                port: PortIoPort::Dx,
                width_bits: 8,
                len: 1,
            })
        );
        assert_eq!(
            decode_port_io_instruction(&[0x66, 0xef]),
            Some(PortIoInstruction {
                direction: PortIoDirection::Write,
                port: PortIoPort::Dx,
                width_bits: 16,
                len: 2,
            })
        );
        assert_eq!(
            decode_port_io_instruction(&[0xed]),
            Some(PortIoInstruction {
                direction: PortIoDirection::Read,
                port: PortIoPort::Dx,
                width_bits: 32,
                len: 1,
            })
        );
    }

    #[test]
    fn decodes_immediate_port_and_rex_forms() {
        assert_eq!(
            decode_port_io_instruction(&[0xe6, 0x71]),
            Some(PortIoInstruction {
                direction: PortIoDirection::Write,
                port: PortIoPort::Immediate(0x71),
                width_bits: 8,
                len: 2,
            })
        );
        assert_eq!(
            decode_port_io_instruction(&[0x66, 0x40, 0xe5, 0xcf]),
            Some(PortIoInstruction {
                direction: PortIoDirection::Read,
                port: PortIoPort::Immediate(0xcf),
                width_bits: 16,
                len: 4,
            })
        );
    }

    #[test]
    fn rejects_truncated_and_unrelated_instructions() {
        assert_eq!(decode_port_io_instruction(&[]), None);
        assert_eq!(decode_port_io_instruction(&[0x66]), None);
        assert_eq!(decode_port_io_instruction(&[0xe4]), None);
        assert_eq!(decode_port_io_instruction(&[0x90]), None);
        assert_eq!(decode_port_io_instruction(&[0xf3, 0xec]), None);
    }
}
