//! The system environment of a PC. Its firmware keeps one ARC variable, `LastKnownGood`, as a
//! flag in the CMOS of the real-time clock.

use crate::{
    cmos_read, cmos_write, finish_cmos, ClockError, ClockProviderRegistry, PcCmosProvider, PortIo,
    ProviderDescriptor, RTC_STATUS_B,
};

const LAST_KNOWN_GOOD: &str = "LastKnownGood";
const LAST_KNOWN_GOOD_FLAG: u8 = 1;

/// The machine has no such variable, the value is not one it can hold, or the device failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VariableUnavailable;

impl From<ClockError> for VariableUnavailable {
    fn from(_: ClockError) -> Self {
        Self
    }
}

impl ClockProviderRegistry {
    /// The value of a variable. NT reads a set flag as `FALSE`, although it sets it for `TRUE`.
    pub fn environment_variable<T: PortIo>(
        &self,
        io: &mut T,
        name: &[u16],
    ) -> Result<&'static str, VariableUnavailable> {
        let provider = self.variable_owner(name)?;
        let flags = cmos_read(io, provider, RTC_STATUS_B)?;
        finish_cmos(io, provider)?;
        Ok(if flags & LAST_KNOWN_GOOD_FLAG != 0 {
            "FALSE"
        } else {
            "TRUE"
        })
    }

    pub fn set_environment_variable<T: PortIo>(
        &self,
        io: &mut T,
        name: &[u16],
        value: &[u16],
    ) -> Result<(), VariableUnavailable> {
        let provider = self.variable_owner(name)?;
        let set = if is_text(value, "TRUE") {
            true
        } else if is_text(value, "FALSE") {
            false
        } else {
            return Err(VariableUnavailable);
        };
        let flags = cmos_read(io, provider, RTC_STATUS_B)?;
        let flags = if set {
            flags | LAST_KNOWN_GOOD_FLAG
        } else {
            flags & !LAST_KNOWN_GOOD_FLAG
        };
        cmos_write(io, provider, RTC_STATUS_B, flags)?;
        finish_cmos(io, provider)?;
        Ok(())
    }

    fn variable_owner(&self, name: &[u16]) -> Result<PcCmosProvider, VariableUnavailable> {
        if !is_text(name, LAST_KNOWN_GOOD) {
            return Err(VariableUnavailable);
        }
        let record = self.active().and_then(|identity| self.record(identity));
        let ProviderDescriptor::PcCmos(provider) = record.ok_or(VariableUnavailable)?.descriptor;
        Ok(provider)
    }
}

/// The same ASCII text in any case.
fn is_text(units: &[u16], text: &str) -> bool {
    units.len() == text.len()
        && units.iter().zip(text.bytes()).all(|(&unit, byte)| {
            u8::try_from(unit).is_ok_and(|unit| unit.eq_ignore_ascii_case(&byte))
        })
}

/// What `NtQuerySystemEnvironmentValue` answers for a value and a buffer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VariableAnswer {
    /// The text with its terminator, or `None` when it does not fit.
    pub text: Option<alloc::vec::Vec<u8>>,
    /// The text's bytes, without the terminator. It is reported either way.
    pub length: u32,
}

pub fn answer_variable(value: &str, buffer_length: usize) -> VariableAnswer {
    let length = value.len() * 2;
    let text = (length + 2 <= buffer_length).then(|| {
        value
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    });
    VariableAnswer {
        text,
        length: length as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{provider, FakeIo};
    use alloc::vec::Vec;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn machine() -> (ClockProviderRegistry, FakeIo) {
        let mut registry = ClockProviderRegistry::new();
        registry.register(provider(None)).unwrap();
        (registry, FakeIo::bcd_time())
    }

    #[test]
    fn last_known_good_is_a_flag_in_the_clock_whatever_the_case_of_its_name() {
        let (registry, mut io) = machine();
        let clear = io.registers[RTC_STATUS_B as usize];
        let read = |io: &mut FakeIo| registry.environment_variable(io, &wide("LASTKNOWNGOOD"));
        assert_eq!(read(&mut io), Ok("TRUE"));
        registry
            .set_environment_variable(&mut io, &wide("LastKnownGood"), &wide("true"))
            .unwrap();
        assert_eq!(io.registers[RTC_STATUS_B as usize], clear | 1);
        assert_eq!(read(&mut io), Ok("FALSE"));
        registry
            .set_environment_variable(&mut io, &wide("LastKnownGood"), &wide("FALSE"))
            .unwrap();
        assert_eq!(io.registers[RTC_STATUS_B as usize], clear);
    }

    #[test]
    fn other_names_and_values_are_refused_without_touching_the_device() {
        let (registry, mut io) = machine();
        let before = io.registers;
        for name in ["", "LastKnownGoo", "LastKnownGoodX", "COUNTDOWN"] {
            assert!(registry.environment_variable(&mut io, &wide(name)).is_err());
            assert!(registry
                .set_environment_variable(&mut io, &wide(name), &wide("TRUE"))
                .is_err());
        }
        let name = wide("LastKnownGood");
        for value in ["", "1", "TRUEX"] {
            assert!(registry
                .set_environment_variable(&mut io, &name, &wide(value))
                .is_err());
        }
        assert_eq!(io.registers, before);
        assert_eq!(io.last_capability, None);
    }

    #[test]
    fn a_machine_without_the_device_or_with_a_failing_one_has_no_variables() {
        let (registry, mut io) = machine();
        let name = wide("LastKnownGood");
        assert!(ClockProviderRegistry::new()
            .environment_variable(&mut io, &name)
            .is_err());
        io.fail_capability = Some(44);
        assert!(registry.environment_variable(&mut io, &name).is_err());
    }

    #[test]
    fn the_text_needs_room_for_its_terminator_but_does_not_count_it() {
        assert_eq!(
            answer_variable("TRUE", 10),
            VariableAnswer {
                text: Some(b"T\0R\0U\0E\0\0\0".to_vec()),
                length: 8
            }
        );
        assert_eq!(
            answer_variable("TRUE", 9),
            VariableAnswer {
                text: None,
                length: 8
            }
        );
    }
}
