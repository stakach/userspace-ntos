/// Who controls the resource bank of the lane that an interrupt-time provider call enters.
///
/// A driver can call its provider while the provider's own lane is suspended inside a call to
/// that driver: NDIS runs a miniport's interrupt handler, and the handler indicates its frames
/// back to NDIS. The suspended parent cannot look at the bank until the nested call has ended,
/// so the call may put its own device there if the parent's is put back before that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostedIrqTargetBank<Device> {
    /// The call began the lane's transaction and prepares the bank for itself.
    Owned,
    /// A suspended parent on the same lane prepared the bank, and it serves this call as it is.
    Borrowed,
    /// The call prepares the bank for its own device. The parent had `replaced` there.
    Lent { replaced: Option<Device> },
}

impl<Device: Copy + Eq> HostedIrqTargetBank<Device> {
    /// The bank for a call about `device` that nests in a parent whose device is `held`.
    pub fn nested(held: Option<Device>, device: Option<Device>) -> Self {
        if device.is_none() || device == held {
            Self::Borrowed
        } else {
            Self::Lent { replaced: held }
        }
    }

    /// Whether the call writes its device into the bank before it enters.
    pub fn is_prepared_by_call(self) -> bool {
        self != Self::Borrowed
    }
}

#[cfg(test)]
mod tests {
    use super::HostedIrqTargetBank as Bank;

    #[test]
    fn a_nested_call_uses_the_bank_as_it_is_for_the_same_device_or_none() {
        for (held, device) in [(Some(7), Some(7)), (Some(7), None), (None, None)] {
            let bank = Bank::nested(held, device);
            assert_eq!(bank, Bank::Borrowed);
            assert!(!bank.is_prepared_by_call());
        }
    }

    #[test]
    fn a_nested_call_for_another_device_remembers_what_it_replaced() {
        for held in [None, Some(8)] {
            let bank = Bank::nested(held, Some(7));
            assert_eq!(bank, Bank::Lent { replaced: held });
            assert!(bank.is_prepared_by_call());
        }
        assert!(Bank::<u64>::Owned.is_prepared_by_call());
    }
}
