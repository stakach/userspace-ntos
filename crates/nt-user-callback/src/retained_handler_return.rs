//! A genuine win32k handler return retained across a nested root service call.

use crate::{DispatchReturn, DispatchReturnError, DispatchReturnReceipt};

/// The provider-visible request and callback owner. Root authenticates the physical lane,
/// TCB, and Reply independently; none of those capabilities are inferred from these fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderPageIdentity {
    pub dispatch_id: u64,
    pub ssn: u64,
    pub client_pi: u32,
    pub process_id: u64,
    pub process_generation: u64,
    pub thread_id: u64,
    pub client_badge: u64,
    pub provider_domain: u64,
    pub provider_generation: u64,
}

/// The receipt emitted when the foreign handler actually returned. It is not reconstructed
/// later from a transport result and cannot be consumed twice.
pub struct RetainedHandlerReturn {
    owner: ProviderPageIdentity,
    receipt: Option<DispatchReturnReceipt>,
}

impl RetainedHandlerReturn {
    pub fn from_handler_return(
        owner: ProviderPageIdentity,
        receipt: DispatchReturnReceipt,
        result: u64,
    ) -> Result<Self, DispatchReturnError> {
        if owner.dispatch_id == 0 || owner.provider_generation == 0
        {
            return Err(DispatchReturnError::Correlation);
        }
        match receipt.authenticate(owner.dispatch_id, owner.ssn, result, true)? {
            DispatchReturn::HandlerReturned(_) => Ok(Self {
                owner,
                receipt: Some(receipt),
            }),
            DispatchReturn::Refused(_) | DispatchReturn::NotEntered(_) => {
                Err(DispatchReturnError::InvalidDisposition)
            }
        }
    }

    /// The provider refused this dispatch before entering its handler. The refusal is
    /// published under the same exact-page rule as a handler return.
    pub fn not_entered(owner: ProviderPageIdentity, status: u32) -> Result<Self, DispatchReturnError> {
        if owner.dispatch_id == 0 || owner.provider_generation == 0 {
            return Err(DispatchReturnError::Correlation);
        }
        Ok(Self {
            owner,
            receipt: Some(DispatchReturnReceipt::not_entered(owner.dispatch_id, owner.ssn, status)),
        })
    }

    /// Consume only after the exact parent page is current again. A nested child or a changed
    /// provider generation keeps the genuine receipt on this provider stack.
    pub fn take_for_terminal_page(
        &mut self,
        current: ProviderPageIdentity,
    ) -> Option<DispatchReturnReceipt> {
        if current != self.owner {
            return None;
        }
        self.receipt.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parent() -> ProviderPageIdentity {
        ProviderPageIdentity {
            dispatch_id: 2787,
            ssn: 0x1008,
            client_pi: 5,
            process_id: 300,
            process_generation: 7,
            thread_id: 383042,
            client_badge: 0x45,
            provider_domain: 9,
            provider_generation: 4,
        }
    }

    fn returned(owner: ProviderPageIdentity) -> (RetainedHandlerReturn, DispatchReturnReceipt) {
        let receipt = DispatchReturnReceipt::handler_returned(owner.dispatch_id, owner.ssn, 1);
        (RetainedHandlerReturn::from_handler_return(owner, receipt, 1).unwrap(), receipt)
    }

    #[test]
    fn nested_child_page_cannot_consume_genuine_parent_handler_return() {
        let owner = parent();
        let (mut saved, receipt) = returned(owner);
        let child = ProviderPageIdentity { dispatch_id: 2808, ..owner };
        assert_eq!(saved.take_for_terminal_page(child), None);
        assert_eq!(saved.take_for_terminal_page(owner), Some(receipt));
        assert_eq!(saved.take_for_terminal_page(owner), None, "publication is one-shot");
    }

    #[test]
    fn foreign_page_identity_cannot_publish_parent_return() {
        let owner = parent();
        for current in [
            ProviderPageIdentity { ssn: owner.ssn + 1, ..owner },
            ProviderPageIdentity { client_pi: owner.client_pi + 1, ..owner },
            ProviderPageIdentity { process_id: owner.process_id + 1, ..owner },
            ProviderPageIdentity { process_generation: owner.process_generation + 1, ..owner },
            ProviderPageIdentity { provider_generation: owner.provider_generation + 1, ..owner },
            ProviderPageIdentity { provider_domain: owner.provider_domain + 1, ..owner },
            ProviderPageIdentity { thread_id: owner.thread_id + 1, ..owner },
            ProviderPageIdentity { client_badge: owner.client_badge + 1, ..owner },
        ] {
            let (mut saved, receipt) = returned(owner);
            assert_eq!(saved.take_for_terminal_page(current), None);
            assert_eq!(saved.take_for_terminal_page(owner), Some(receipt));
        }
    }

    #[test]
    fn value_or_refusal_without_handler_provenance_cannot_create_retained_return() {
        let owner = parent();
        let foreign = DispatchReturnReceipt::handler_returned(owner.dispatch_id + 1, owner.ssn, 1);
        assert!(matches!(
            RetainedHandlerReturn::from_handler_return(owner, foreign, 1),
            Err(DispatchReturnError::Correlation),
        ));
        let refused = DispatchReturnReceipt::refused(owner.dispatch_id, owner.ssn, 1);
        assert!(matches!(
            RetainedHandlerReturn::from_handler_return(owner, refused, 1),
            Err(DispatchReturnError::InvalidDisposition),
        ));
    }

    #[test]
    fn executive_origin_with_zero_hosted_generation_keeps_exact_handler_return() {
        let owner = ProviderPageIdentity {
            client_pi: 0,
            process_id: 0,
            process_generation: 0,
            thread_id: 0,
            client_badge: 0,
            ..parent()
        };
        let (mut saved, receipt) = returned(owner);
        assert_eq!(saved.take_for_terminal_page(owner), Some(receipt));
    }
}

#[cfg(test)]
mod not_entered_tests {
    use super::*;

    #[test]
    fn a_never_entered_dispatch_publishes_its_refusal_once_on_its_own_page() {
        let owner = ProviderPageIdentity {
            dispatch_id: 42145, ssn: 0x11d9, client_pi: 24, process_id: 612,
            process_generation: 3, thread_id: 668, client_badge: 0x51,
            provider_domain: 9, provider_generation: 4,
        };
        let mut saved = RetainedHandlerReturn::not_entered(owner, 0xC000_000D).unwrap();
        let child = ProviderPageIdentity { dispatch_id: owner.dispatch_id + 1, ..owner };
        assert_eq!(saved.take_for_terminal_page(child), None);
        let receipt = saved.take_for_terminal_page(owner).unwrap();
        assert_eq!(
            receipt.authenticate(owner.dispatch_id, owner.ssn, 0xC000_000D, true),
            Ok(DispatchReturn::NotEntered(0xC000_000D)),
        );
        assert_eq!(saved.take_for_terminal_page(owner), None, "publication is one-shot");
        assert!(RetainedHandlerReturn::not_entered(
            ProviderPageIdentity { dispatch_id: 0, ..owner }, 1).is_err());
    }
}
