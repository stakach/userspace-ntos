//! Typed result of one observed win32k dispatch.
//!
//! Callers must destructure this enum. Adding a retained physical result will then require
//! every caller to choose its Reply disposition explicitly, without tuple conversion.

use nt_user_callback::SharedPageProvisionalIdentity;

/// The exact pre-provider boundary that refused a fresh shared publication.
/// Neither variant means a provider call or caller Reply was completed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Win32kPreEntryBusyStage {
    FreshPublication,
    PageReservation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Win32kPreEntryBusyReceipt {
    pub identity: SharedPageProvisionalIdentity,
    pub stage: Win32kPreEntryBusyStage,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Win32kDispatchOutcome {
    Known { value: u64, completed: bool },
}

impl From<(u64, bool)> for Win32kDispatchOutcome {
    fn from((value, completed): (u64, bool)) -> Self {
        Self::Known { value, completed }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Win32kDispatchWithReceipt {
    pub outcome: Win32kDispatchOutcome,
    pub dispatch_return: Option<nt_user_callback::DispatchReturn>,
    /// Emitted only before request publication by the two no-effect Busy branches.
    pub pre_entry_busy: Option<Win32kPreEntryBusyReceipt>,
}

impl Win32kDispatchWithReceipt {
    /// This is only a precondition for an exact physical Call handback. The root
    /// must also cancel its own pre-entry reservations and validate the retained
    /// original Reply/admission ticket before a fresh Receive.
    pub fn no_effect_busy_for(
        self,
        expected: SharedPageProvisionalIdentity,
        provider_entered: bool,
        dispatch_context_present: bool,
    ) -> Option<Win32kPreEntryBusyStage> {
        let receipt = self.pre_entry_busy?;
        if receipt.identity == expected
            && !provider_entered
            && !dispatch_context_present
            && self.dispatch_return.is_none()
            && matches!(self.outcome, Win32kDispatchOutcome::Known {
                value, completed: false,
            } if value == nt_process::STATUS_DEVICE_BUSY as u64)
        {
            Some(receipt.stage)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Win32kProcessCreateResult {
    /// Shared publication refused this request before any Win32k provider entry.
    BusyNoEffect,
    NotEntered(u32),
    Returned(u32),
    /// The physical dispatch has a retained callback or wait.
    Suspended,
    Indeterminate(u32),
}

impl Win32kDispatchOutcome {
    pub fn process_create(self, entered: bool, suspended: bool) -> Win32kProcessCreateResult {
        match self {
            Self::Known { value, completed: true } =>
                Win32kProcessCreateResult::Returned(value as u32),
            Self::Known { .. } if suspended => Win32kProcessCreateResult::Suspended,
            Self::Known { value, .. } if entered =>
                Win32kProcessCreateResult::Indeterminate(value as u32),
            Self::Known { value, .. } => Win32kProcessCreateResult::NotEntered(value as u32),
        }
    }
}
