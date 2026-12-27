/// Who controls the resource bank of the lane that an interrupt-time provider call enters.
///
/// A driver can call its provider while the provider's own lane is suspended inside a call to
/// that driver: NDIS runs a miniport's interrupt handler, and the handler indicates its frames
/// back to NDIS. The suspended parent still owns the bank, so such a call only borrows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostedIrqTargetBank<Device> {
    /// The call began the lane's transaction and prepares the bank for itself.
    Owned,
    /// A suspended parent on the same lane holds the bank, with this device projected into it.
    Borrowed { projected: Option<Device> },
}

impl<Device: Copy + Eq> HostedIrqTargetBank<Device> {
    pub fn is_owned(self) -> bool {
        self == Self::Owned
    }

    /// Whether a call for `device` can run with the bank as it is. A borrowed bank is never
    /// rewritten, so it serves only the device it already holds, or a call that needs none.
    pub fn admits(self, device: Option<Device>) -> bool {
        match self {
            Self::Owned => true,
            Self::Borrowed { projected } => device.is_none() || device == projected,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::HostedIrqTargetBank as Bank;

    #[test]
    fn an_owned_bank_serves_every_call() {
        for device in [None, Some(7)] {
            assert!(Bank::<u64>::Owned.admits(device));
        }
        assert!(Bank::<u64>::Owned.is_owned());
    }

    #[test]
    fn a_borrowed_bank_serves_its_own_device_or_none() {
        let bank = Bank::Borrowed { projected: Some(7) };
        assert!(!bank.is_owned());
        assert!(bank.admits(None));
        assert!(bank.admits(Some(7)));
        assert!(!bank.admits(Some(8)));
    }

    #[test]
    fn a_borrowed_bank_without_a_device_serves_no_device() {
        let bank = Bank::<u64>::Borrowed { projected: None };
        assert!(bank.admits(None));
        assert!(!bank.admits(Some(7)));
    }
}
