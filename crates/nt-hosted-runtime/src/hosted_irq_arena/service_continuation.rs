//! Move-only owner of a running class service whose admission had no effect.
//!
//! The physical route and Reply are supplied by the executive as one comparable witness.
//! This type never infers that a status is safe to retry: only the root branch that observed
//! a pre-entry refusal may construct it. The arena service remains Running until root completes
//! the exact token; this owner prevents a retry from changing that token or its physical owner.

use super::{HostedIrqServiceCommand, HostedIrqServiceCursor, HostedIrqServiceKind,
    HostedIrqTransactionClass};

pub struct HostedIrqServiceContinuation<W> {
    cursor: HostedIrqServiceCursor,
    command: HostedIrqServiceCommand,
    physical: W,
}

pub struct HostedIrqReadyService<W>(HostedIrqServiceContinuation<W>);

impl<W> HostedIrqServiceContinuation<W> {
    /// Call only after the ClassServiceRequest admission returned a certified no-effect Busy,
    /// before a class callback or any output publication. A raw Busy status is insufficient.
    pub fn retain_no_effect(
        cursor: HostedIrqServiceCursor,
        command: HostedIrqServiceCommand,
        physical: W,
    ) -> Option<Self> {
        let lane = cursor.lane();
        (cursor.transaction().class == HostedIrqTransactionClass::Dpc
            && command.kind == HostedIrqServiceKind::ClassServiceRequest
            && command.valid()
            && command.grant.owner_domain_id == lane.domain_id
            && command.grant.owner_domain_cookie == lane.domain_cookie
            && command.grant.grant_generation == lane.lane_generation
            && command.authority_cookie == command.target_domain_cookie)
            .then_some(Self { cursor, command, physical })
    }
}

impl<W: Eq> HostedIrqServiceContinuation<W> {
    /// Observe whether the retained owner names this exact live service witness. This
    /// check neither consumes the owner nor permits the caller to execute the service.
    pub fn matches(
        &self,
        cursor: HostedIrqServiceCursor,
        command: HostedIrqServiceCommand,
        physical: &W,
    ) -> bool {
        self.cursor == cursor && self.command == command && &self.physical == physical
    }

    /// A mismatch returns the move-only owner intact. The executive separately revalidates
    /// the live arena command, route and Reply before using the returned execution permit.
    pub fn try_resume(
        self,
        cursor: HostedIrqServiceCursor,
        command: HostedIrqServiceCommand,
        physical: W,
    ) -> Result<HostedIrqReadyService<W>, Self> {
        if self.matches(cursor, command, &physical) {
            Ok(HostedIrqReadyService(self))
        } else {
            Err(self)
        }
    }
}

impl<W> HostedIrqReadyService<W> {
    /// Retain the same owner after another certified no-effect admission refusal.
    pub fn defer_no_effect(self) -> HostedIrqServiceContinuation<W> {
        self.0
    }

    pub fn into_parts(self) -> (HostedIrqServiceCursor, HostedIrqServiceCommand, W) {
        (self.0.cursor, self.0.command, self.0.physical)
    }
}
