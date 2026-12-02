//! Exact root-owned target IRP dispatch and projected packet authority.

use super::*;

/// Result of the target lane's IRP dispatch, including whether the MajorFunction was entered.
/// Until the worker supplies an authenticated disposition, the root must retain every owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedIrqIrpTargetReply {
    NoEntry { status: i32 },
    EnteredTerminal { status: i32, information: u64 },
    EnteredPending,
    Uncertain,
}

/// Set by the worker at the provider call boundary, never inferred from NTSTATUS.
#[repr(u64)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedIrqIrpTargetDisposition {
    NoEntry = 1,
    EnteredTerminal = 2,
    EnteredPending = 3,
    Uncertain = 4,
}

impl HostedIrqIrpTargetReply {
    pub fn encode(
        status: i32,
        information: u64,
        disposition: HostedIrqIrpTargetDisposition,
    ) -> HostedIrqArenaResult {
        HostedIrqArenaResult {
            status, faulted: false, value_count: 2,
            values: [information, disposition as u64, 0, 0],
        }
    }

    pub fn decode(result: HostedIrqArenaResult) -> Self {
        if result.faulted || result.value_count != 2
            || result.values[2..].iter().any(|word| *word != 0)
        {
            return Self::Uncertain;
        }
        match result.values[1] {
            1 if result.status < 0 && result.values[0] == 0 =>
                Self::NoEntry { status: result.status },
            2 if result.status as u32 != 0x103 =>
                Self::EnteredTerminal { status: result.status, information: result.values[0] },
            3 if result.status as u32 == 0x103 && result.values[0] == 0 =>
                Self::EnteredPending,
            _ => Self::Uncertain,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedIrqProjectedBindReply {
    Refused(i32),
    Bound { ticket: u64, generation: u64 },
    Malformed,
}

impl HostedIrqProjectedBindReply {
    pub fn decode(result: HostedIrqArenaResult) -> Self {
        if result.faulted {
            return Self::Malformed;
        }
        if result.status != 0 {
            return if result.value_count == 0 && result.values.iter().all(|word| *word == 0) {
                Self::Refused(result.status)
            } else {
                Self::Malformed
            };
        }
        if result.value_count != 2 || result.values[0] == 0 || result.values[1] == 0
            || result.values[2..].iter().any(|word| *word != 0)
        {
            return Self::Malformed;
        }
        Self::Bound { ticket: result.values[0], generation: result.values[1] }
    }
}

/// A target dispatch's root-retained authorization for one projected IRP packet.
///
/// The root creates this from its active dispatch and source-owned projection, then keeps it in
/// the target dispatch row. A lane command may only present the three packet claims; constructing
/// a grant from those command words would make component memory an authority source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedIrqProjectedTargetGrant {
    lane: HostedIrqLaneIdentity,
    transaction: HostedIrqTransaction,
    parent: HostedIrqArenaToken,
    claims: [u64; 3],
}

impl HostedIrqProjectedTargetGrant {
    fn new(
        lane: HostedIrqLaneIdentity,
        transaction: HostedIrqTransaction,
        parent: HostedIrqArenaToken,
        claims: [u64; 3],
    ) -> Option<Self> {
        (HostedIrqLaneIdentity::new(lane.domain_id, lane.domain_cookie, lane.lane_generation)
            == Some(lane)
            && transaction.lane_generation == lane.lane_generation
            && transaction.transaction != 0
            && transaction.transaction != TRANSACTION_PUBLISHING
            && parent.valid()
            && parent.direction == HostedIrqLaneDirection::Dispatch
            && parent.lane_generation == lane.lane_generation
            && parent.transaction == transaction.transaction
            && claims.iter().all(|claim| *claim != 0))
            .then_some(Self { lane, transaction, parent, claims })
    }

    pub fn matches(self, cursor: HostedIrqServiceCursor, command: HostedIrqServiceCommand) -> bool {
        command.kind == HostedIrqServiceKind::BindProjectedIrp
            && command.valid()
            && self.lane == cursor.lane()
            && self.transaction == cursor.transaction()
            && self.parent == cursor.parent()
            && command.arguments[..3] == self.claims
    }
}

/// Source registration identity carried by a root-owned target IRP dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedIrqIrpSourceIdentity {
    pub source_domain_id: u64,
    pub source_domain_cookie: u64,
    pub source_ticket_id: u64,
    pub source_ticket_generation: u64,
    pub source_irp: u64,
}

impl HostedIrqIrpSourceIdentity {
    pub fn new(
        source_domain_id: u64,
        source_domain_cookie: u64,
        source_ticket_id: u64,
        source_ticket_generation: u64,
        source_irp: u64,
    ) -> Option<Self> {
        (source_domain_id != 0 && source_domain_cookie != 0 && source_ticket_id != 0
            && source_ticket_generation != 0 && source_irp != 0)
            .then_some(Self {
                source_domain_id, source_domain_cookie, source_ticket_id,
                source_ticket_generation, source_irp,
            })
    }
}

#[derive(Debug)]
pub struct HostedIrqIrpDispatchOwner {
    lane: HostedIrqLaneIdentity,
    transaction: HostedIrqTransaction,
    source: HostedIrqIrpSourceIdentity,
    canonical_irp_id: u64,
    grant: HostedIrqGrantIdentity,
    dispatch: HostedIrqArenaToken,
    bound_claims: Option<[u64; 3]>,
    projected_ticket: Option<(u64, u64)>,
}

impl HostedIrqIrpDispatchOwner {
    pub const fn source(&self) -> HostedIrqIrpSourceIdentity { self.source }
    pub const fn canonical_irp_id(&self) -> u64 { self.canonical_irp_id }
    pub const fn grant(&self) -> HostedIrqGrantIdentity { self.grant }
    pub const fn dispatch(&self) -> HostedIrqArenaToken { self.dispatch }

    pub fn record_projected_packet(
        &mut self,
        cursor: HostedIrqServiceCursor,
        claims: [u64; 3],
        ticket: u64,
        generation: u64,
    ) -> bool {
        if self.bound_claims != Some(claims) || self.projected_ticket.is_some()
            || cursor.lane() != self.lane || cursor.transaction() != self.transaction
            || cursor.parent() != self.dispatch || ticket == 0 || generation == 0
        {
            return false;
        }
        self.projected_ticket = Some((ticket, generation));
        true
    }

    pub fn permits_projected_graph_release(
        &self,
        cursor: HostedIrqServiceCursor,
        grant: HostedIrqGrantIdentity,
        ticket: u64,
        generation: u64,
    ) -> bool {
        self.projected_ticket == Some((ticket, generation))
            && cursor.lane() == self.lane
            && cursor.transaction() == self.transaction
            && cursor.parent() == self.dispatch
            && grant == self.grant
    }

    pub fn permits_projected_pin_query(
        &self,
        cursor: HostedIrqServiceCursor,
        grant: HostedIrqGrantIdentity,
        claims: [u64; 3],
    ) -> bool {
        self.projected_ticket.is_some()
            && self.bound_claims == Some(claims)
            && cursor.lane() == self.lane
            && cursor.transaction() == self.transaction
            && cursor.parent() == self.dispatch
            && grant == self.grant
    }

    /// Lookup claims for a later physical terminal. The caller must revalidate
    /// these against the source ledger and current pool generation before effects.
    pub fn recorded_projected_packet(&self) -> Option<([u64; 3], u64, u64)> {
        let claims = self.bound_claims?;
        let (ticket, generation) = self.projected_ticket?;
        Some((claims, ticket, generation))
    }

    pub fn bind_validated_packet(
        &mut self,
        cursor: HostedIrqServiceCursor,
        claims: [u64; 3],
    ) -> Option<HostedIrqProjectedTargetGrant> {
        if self.bound_claims.is_some()
            || cursor.lane() != self.lane
            || cursor.transaction() != self.transaction
            || cursor.parent() != self.dispatch
            || claims[1] != self.canonical_irp_id
        {
            return None;
        }
        let grant = HostedIrqProjectedTargetGrant::new(
            self.lane, self.transaction, self.dispatch, claims,
        )?;
        self.bound_claims = Some(claims);
        Some(grant)
    }
}

/// A root table row keeps its concrete source, target-bank, requestor and invocation owners
/// together after the IRQ session returns. An exact source acknowledgement is the sole terminal
/// path that can return those owners for physical release.
#[must_use = "retain concrete IRP owners until exact terminal acknowledgement"]
pub struct HostedIrqRetainedIrp<O> {
    dispatch: HostedIrqIrpDispatchOwner,
    forward_token: core::num::NonZeroU64,
    owners: O,
    target_terminal: bool,
    target_pending: bool,
    target_no_entry: bool,
    source_terminal: bool,
    pending_acked: bool,
    held_acked: bool,
    held_terminal_verified: bool,
    pending_source_terminal_verified: bool,
    terminal_acked: bool,
    uncertain: bool,
}

impl<O> HostedIrqRetainedIrp<O> {
    pub fn new(
        dispatch: HostedIrqIrpDispatchOwner,
        forward_token: core::num::NonZeroU64,
        owners: O,
    ) -> Self {
        Self {
            dispatch, forward_token, owners,
            target_terminal: false, target_pending: false, target_no_entry: false,
            source_terminal: false,
            pending_acked: false, held_acked: false,
            held_terminal_verified: false, pending_source_terminal_verified: false,
            terminal_acked: false,
            uncertain: false,
        }
    }

    pub fn dispatch(&self) -> &HostedIrqIrpDispatchOwner { &self.dispatch }
    pub fn dispatch_mut(&mut self) -> &mut HostedIrqIrpDispatchOwner { &mut self.dispatch }
    pub fn owners(&self) -> &O { &self.owners }
    pub fn owners_mut(&mut self) -> &mut O { &mut self.owners }
    pub fn forward_token(&self) -> core::num::NonZeroU64 { self.forward_token }

    pub fn slot_key(&self) -> HostedIrqRetainedIrpSlotKey {
        HostedIrqRetainedIrpSlotKey {
            source: self.dispatch.source,
            canonical_irp_id: self.dispatch.canonical_irp_id,
            lane: self.dispatch.lane,
            transaction: self.dispatch.transaction,
            dispatch: self.dispatch.dispatch,
            forward_token: self.forward_token,
        }
    }

    /// A worker's grant is accepted only while its exact root-published dispatch is the
    /// service's active parent. The grant value by itself never authorizes a lane service.
    pub fn permits_service(
        &self,
        cursor: HostedIrqServiceCursor,
        grant: HostedIrqGrantIdentity,
    ) -> bool {
        !self.uncertain
            && cursor.lane() == self.dispatch.lane
            && cursor.transaction() == self.dispatch.transaction
            && cursor.parent() == self.dispatch.dispatch
            && grant == self.dispatch.grant
    }

    pub fn observe_target_terminal(&mut self, dispatch: HostedIrqArenaToken) -> bool {
        if self.uncertain || self.target_terminal || self.target_pending || self.target_no_entry
            || dispatch != self.dispatch.dispatch() {
            return false;
        }
        self.target_terminal = true;
        true
    }

    /// A transport return of STATUS_PENDING is an exact target observation, not completion.
    /// The source's phase-3 ACK may be admitted only after this transition.
    pub fn observe_target_pending(&mut self, dispatch: HostedIrqArenaToken) -> bool {
        if self.uncertain || self.target_terminal || self.target_pending || self.target_no_entry
            || dispatch != self.dispatch.dispatch()
        {
            return false;
        }
        self.target_pending = true;
        true
    }

    /// Only a retained Pending target without a prior terminal or uncertain
    /// effect can be considered by the root's bounded completion scan.
    pub fn awaits_verified_late_terminal(&self) -> bool {
        self.target_pending && !self.target_terminal && !self.target_no_entry
            && !self.uncertain
    }

    /// The root may publish a later source terminal only after the source lane
    /// acknowledged its initial Pending return and the target truly completed.
    pub fn awaits_pending_source_publication(&self) -> bool {
        self.target_pending && self.target_terminal && self.pending_acked
            && !self.source_terminal && !self.target_no_entry && !self.uncertain
    }

    /// The delayed source completion lane may run only after the exact target
    /// terminal has been copied to the source and its initial Pending receipt
    /// was acknowledged. This is eligibility, not proof of native completion.
    pub fn awaits_pending_source_completion(&self) -> bool {
        self.target_pending && self.target_terminal && self.pending_acked
            && self.source_terminal && !self.held_acked && !self.terminal_acked
            && !self.target_no_entry && !self.uncertain
    }

    /// Phase 4 reports that a source completion callback held the IRP. The
    /// later local IoCompleteRequest must be independently verified before a
    /// phase-2 ACK can release the retained row.
    pub fn awaits_verified_held_source_terminal(&self) -> bool {
        self.target_terminal && self.source_terminal
            && (!self.target_pending || self.pending_acked)
            && self.held_acked && !self.held_terminal_verified
            && !self.terminal_acked && !self.target_no_entry && !self.uncertain
    }

    pub fn held_source_requires_lane_ack(&self) -> bool {
        self.target_pending && self.held_acked
    }

    /// A Pending target's source completion worker returned Terminal, but that
    /// return alone does not prove its native local finish has run. The root
    /// must independently verify the exact source packet before phase 2.
    pub fn awaits_verified_pending_source_terminal(&self) -> bool {
        self.awaits_pending_source_completion() && !self.pending_source_terminal_verified
    }

    pub fn observe_verified_pending_source_terminal(
        &mut self,
        source: HostedIrqIrpSourceIdentity,
        token: u64,
    ) -> bool {
        if !self.awaits_verified_pending_source_terminal()
            || source != self.dispatch.source()
            || token != self.forward_token.get()
        {
            return false;
        }
        self.pending_source_terminal_verified = true;
        true
    }

    /// Admit one independently verified native terminal for an MPR-held source.
    /// The caller must authenticate the physical source receipt before invoking
    /// this transition; a matching numeric token alone is not completion proof.
    pub fn observe_verified_held_source_terminal(
        &mut self,
        source: HostedIrqIrpSourceIdentity,
        token: u64,
    ) -> bool {
        if !self.awaits_verified_held_source_terminal()
            || source != self.dispatch.source()
            || token != self.forward_token.get()
        {
            return false;
        }
        self.held_terminal_verified = true;
        true
    }

    /// Record a later terminal only after the root has independently verified the
    /// physical packet's terminal receipt. These values bind that receipt to the
    /// retained source and projected target; they do not themselves prove completion.
    pub fn observe_verified_late_target_terminal(
        &mut self,
        dispatch: HostedIrqArenaToken,
        source: HostedIrqIrpSourceIdentity,
        claims: [u64; 3],
        ticket: u64,
        generation: u64,
    ) -> bool {
        if self.uncertain || !self.target_pending
            || self.target_terminal || self.target_no_entry || self.source_terminal
            || self.terminal_acked || dispatch != self.dispatch.dispatch()
            || source != self.dispatch.source()
            || self.dispatch.bound_claims != Some(claims)
            || self.dispatch.projected_ticket != Some((ticket, generation))
        {
            return false;
        }
        self.target_terminal = true;
        true
    }

    /// The root has acknowledged the exact target page's typed NoEntry result. No provider
    /// MajorFunction ran, so this permits a separate no-effect cleanup without a source ACK.
    pub fn observe_target_no_entry(&mut self, dispatch: HostedIrqArenaToken) -> bool {
        if self.uncertain || self.target_terminal || self.target_pending || self.target_no_entry
            || self.source_terminal || dispatch != self.dispatch.dispatch()
        {
            return false;
        }
        self.target_no_entry = true;
        true
    }

    pub fn retire_no_entry(self) -> Result<O, Self> {
        if self.uncertain || !self.target_no_entry || self.source_terminal
            || self.pending_acked || self.held_acked || self.terminal_acked
        {
            return Err(self);
        }
        Ok(self.owners)
    }

    pub fn publish_source_terminal(&mut self, source: HostedIrqIrpSourceIdentity) -> bool {
        if self.uncertain || self.target_no_entry || !self.target_terminal || self.source_terminal
            || (self.target_pending && !self.pending_acked)
            || source != self.dispatch.source()
        {
            return false;
        }
        self.source_terminal = true;
        true
    }

    pub fn acknowledge_source(
        &mut self, source: HostedIrqIrpSourceIdentity, token: u64, phase: u8,
    ) -> bool {
        if self.uncertain || self.target_no_entry || self.terminal_acked
            || source != self.dispatch.source() || token != self.forward_token.get()
        {
            return false;
        }
        match phase {
            2 if self.target_terminal && self.source_terminal
                && (!self.target_pending || self.pending_acked)
                && (!self.target_pending || self.held_acked
                    || self.pending_source_terminal_verified)
                && (!self.held_acked || self.held_terminal_verified) => {
                self.terminal_acked = true;
                true
            }
            3 if self.target_pending && !self.pending_acked => {
                self.pending_acked = true;
                true
            }
            4 if !self.held_acked && self.source_terminal => {
                self.held_acked = true;
                true
            }
            _ => false,
        }
    }

    pub fn retain_uncertain(&mut self) { self.uncertain = true; }

    pub fn retire(self) -> Result<O, Self> {
        if self.uncertain || self.target_no_entry || !self.terminal_acked {
            return Err(self);
        }
        Ok(self.owners)
    }
}

/// Exact lookup key retained while a root callback temporarily moves its row
/// out of the table. Only an existing row can mint this key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedIrqRetainedIrpSlotKey {
    source: HostedIrqIrpSourceIdentity,
    canonical_irp_id: u64,
    lane: HostedIrqLaneIdentity,
    transaction: HostedIrqTransaction,
    dispatch: HostedIrqArenaToken,
    forward_token: core::num::NonZeroU64,
}

/// The root may move a row through a nested callback, but its table slot must
/// continue to reserve the exact source and target identities until restoration.
pub enum HostedIrqRetainedIrpSlot<O> {
    Vacant,
    Resident(HostedIrqRetainedIrp<O>),
    InFlight(HostedIrqRetainedIrpSlotKey),
}

impl<O> HostedIrqRetainedIrpSlot<O> {
    pub const fn vacant() -> Self { Self::Vacant }
    pub fn new(row: HostedIrqRetainedIrp<O>) -> Self { Self::Resident(row) }
    pub fn is_vacant(&self) -> bool { matches!(self, Self::Vacant) }
    pub fn is_in_flight(&self) -> bool { matches!(self, Self::InFlight(_)) }
    pub fn row(&self) -> Option<&HostedIrqRetainedIrp<O>> {
        if let Self::Resident(row) = self { Some(row) } else { None }
    }
    fn key(&self) -> Option<HostedIrqRetainedIrpSlotKey> {
        match self {
            Self::Vacant => None,
            Self::Resident(row) => Some(row.slot_key()),
            Self::InFlight(key) => Some(*key),
        }
    }
    pub fn take(&mut self) -> Option<HostedIrqRetainedIrp<O>> {
        match core::mem::replace(self, Self::Vacant) {
            Self::Resident(row) => {
                *self = Self::InFlight(row.slot_key());
                Some(row)
            }
            other => { *self = other; None }
        }
    }
    pub fn restore(&mut self, row: HostedIrqRetainedIrp<O>) -> Result<(), HostedIrqRetainedIrp<O>> {
        if !matches!(self, Self::InFlight(key) if *key == row.slot_key()) {
            return Err(row);
        }
        *self = Self::Resident(row);
        Ok(())
    }
    pub fn retire(&mut self, row: HostedIrqRetainedIrp<O>)
        -> Result<O, HostedIrqRetainedIrp<O>> {
        if !matches!(self, Self::InFlight(key) if *key == row.slot_key()) {
            return Err(row);
        }
        let owners = row.retire()?;
        *self = Self::Vacant;
        Ok(owners)
    }
    pub fn retire_no_entry(&mut self, row: HostedIrqRetainedIrp<O>)
        -> Result<O, HostedIrqRetainedIrp<O>> {
        if !matches!(self, Self::InFlight(key) if *key == row.slot_key()) {
            return Err(row);
        }
        let owners = row.retire_no_entry()?;
        *self = Self::Vacant;
        Ok(owners)
    }
    pub fn matches_source(&self, source: HostedIrqIrpSourceIdentity,
        token: u64) -> bool {
        self.key().is_some_and(|key| key.source == source && key.forward_token.get() == token)
    }
    pub fn matches_source_identity(&self, source: HostedIrqIrpSourceIdentity) -> bool {
        self.key().is_some_and(|key| key.source == source)
    }
    pub fn matches_source_lane(&self, lane: HostedIrqLaneIdentity, irp: u64,
        token: u64) -> bool {
        self.key().is_some_and(|key| key.source.source_domain_id == lane.domain_id
            && key.source.source_domain_cookie == lane.domain_cookie
            && key.source.source_irp == irp && key.forward_token.get() == token)
    }
    pub fn matches_canonical(&self, canonical_irp_id: u64) -> bool {
        self.key().is_some_and(|key| key.canonical_irp_id == canonical_irp_id)
    }
    pub fn matches_target(&self, cursor: HostedIrqServiceCursor) -> bool {
        self.key().is_some_and(|key| key.dispatch == cursor.parent()
            && key.lane == cursor.lane() && key.transaction == cursor.transaction())
    }
}

impl HostedIrqDispatchPage {
    /// Publish the target only with an exact source registration and observed source IRQL.
    /// The returned move-only owner is the sole mint path for a projected target grant.
    pub fn root_publish_irp(
        &self,
        control: &HostedIrqArenaControl,
        identity: HostedIrqLaneIdentity,
        transaction: HostedIrqTransaction,
        depth: u8,
        command: HostedIrqDispatchCommand,
        source: HostedIrqIrpSourceIdentity,
        canonical_irp_id: u64,
        source_entry_irql: u8,
    ) -> Result<HostedIrqIrpDispatchOwner, HostedIrqArenaError> {
        if command.kind != HostedIrqDispatchKind::IrpDispatch
            || canonical_irp_id == 0
            || command.work_id != canonical_irp_id
            || source_entry_irql > 2
            || command.entry_irql != source_entry_irql
            || control.current_irql(identity)? > source_entry_irql
            || HostedIrqIrpSourceIdentity::new(
                source.source_domain_id, source.source_domain_cookie,
                source.source_ticket_id, source.source_ticket_generation, source.source_irp,
            ) != Some(source)
        {
            return Err(HostedIrqArenaError::InvalidCommand);
        }
        let dispatch = self.root_publish_command(
            control, identity, transaction, depth, command, true,
        )?;
        Ok(HostedIrqIrpDispatchOwner {
            lane: identity, transaction, source, canonical_irp_id,
            grant: command.grant, dispatch, bound_claims: None, projected_ticket: None,
        })
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn irp_target_reply_requires_explicit_major_function_entry_disposition() {
        let reply = |status, disposition, information| HostedIrqArenaResult {
            status, faulted: false, value_count: 2,
            values: [information, disposition, 0, 0],
        };
        assert_eq!(HostedIrqIrpTargetReply::decode(reply(-1073741811, 1, 0)),
            HostedIrqIrpTargetReply::NoEntry { status: -1073741811 });
        assert_eq!(HostedIrqIrpTargetReply::decode(reply(0, 2, 7)),
            HostedIrqIrpTargetReply::EnteredTerminal { status: 0, information: 7 });
        assert_eq!(HostedIrqIrpTargetReply::decode(reply(0x103, 3, 0)),
            HostedIrqIrpTargetReply::EnteredPending);
        for unproved in [
            reply(0, 4, 0),
            reply(0, 0, 0),
            HostedIrqArenaResult { faulted: true, ..reply(0, 2, 7) },
            HostedIrqArenaResult { value_count: 1, ..reply(0, 2, 7) },
            reply(0, 1, 1),
            reply(0x103, 2, 0),
            reply(0, 3, 0),
        ] {
            assert_eq!(HostedIrqIrpTargetReply::decode(unproved),
                HostedIrqIrpTargetReply::Uncertain);
        }
    }

    #[test]
    fn projected_bind_refusal_is_not_a_malformed_ticket_reply() {
        let refused = HostedIrqArenaResult {
            status: -1073741816, faulted: false, value_count: 0, values: [0; 4],
        };
        assert_eq!(HostedIrqProjectedBindReply::decode(refused),
            HostedIrqProjectedBindReply::Refused(refused.status));
        let bound = HostedIrqArenaResult {
            status: 0, faulted: false, value_count: 2, values: [17, 19, 0, 0],
        };
        assert_eq!(HostedIrqProjectedBindReply::decode(bound),
            HostedIrqProjectedBindReply::Bound { ticket: 17, generation: 19 });
        for malformed in [
            HostedIrqArenaResult { value_count: 0, ..bound },
            HostedIrqArenaResult { values: [0, 19, 0, 0], ..bound },
            HostedIrqArenaResult { value_count: 2, ..refused },
            HostedIrqArenaResult { faulted: true, ..refused },
        ] {
            assert_eq!(HostedIrqProjectedBindReply::decode(malformed),
                HostedIrqProjectedBindReply::Malformed);
        }
    }

    fn identity() -> HostedIrqLaneIdentity {
        HostedIrqLaneIdentity::new(7, 9, 11).unwrap()
    }

    fn grant() -> HostedIrqGrantIdentity {
        HostedIrqGrantIdentity::new(7, 9, 19, 23).unwrap()
    }

    fn config() -> HostedIrqArenaConfig {
        HostedIrqArenaConfig {
            identity: identity(), component_kpcr_va: 0x4000,
            stack_low: 0x8000, stack_high: 0x28_000, high_irql: 15,
        }
    }

    fn active_control() -> HostedIrqArenaControl {
        let control = HostedIrqArenaControl::new(config()).unwrap();
        control.worker_mark_ready(identity()).unwrap();
        control.root_activate(identity()).unwrap();
        control
    }

    fn dispatch(kind: HostedIrqDispatchKind) -> HostedIrqDispatchCommand {
        HostedIrqDispatchCommand {
            kind, work_id: 29, routine: 0x1000, object: 0x2000,
            context: 0x3000, entry_irql: 2, synchronize_irql: 2,
            grant: grant(), argument_count: 3,
            arguments: [1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    fn service() -> HostedIrqServiceCommand {
        HostedIrqServiceCommand {
            kind: HostedIrqServiceKind::ProviderImport,
            service_id: 31, target_domain_id: 37, target_domain_cookie: 41,
            authority_cookie: 43, grant: grant(),
            argument_count: HOSTED_IRQ_ARENA_ARGUMENT_CAP as u8,
            arguments: [47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101],
        }
    }

    fn retained_owner() -> (HostedIrqRetainedIrp<(u64, u64, u64)>,
        HostedIrqIrpSourceIdentity, HostedIrqArenaToken)
    {
        let control = active_control();
        let page = HostedIrqDispatchPage::new(identity());
        let transaction = control.root_begin_transaction(
            identity(), HostedIrqTransactionClass::Callback).unwrap();
        let source = HostedIrqIrpSourceIdentity::new(13, 17, 23, 29, 0x9000).unwrap();
        let mut command = dispatch(HostedIrqDispatchKind::IrpDispatch);
        command.work_id = 0x44;
        command.context = 0;
        command.argument_count = 0;
        command.arguments = [0; HOSTED_IRQ_ARENA_ARGUMENT_CAP];
        let owner = page.root_publish_irp(&control, identity(), transaction, 0,
            command, source, 0x44, 2).unwrap();
        let target = owner.dispatch();
        (HostedIrqRetainedIrp::new(owner,
            core::num::NonZeroU64::new(0x71).unwrap(), (11, 13, 17)), source, target)
    }

    #[test]
    fn irp_dispatch_owner_retains_its_root_published_grant() {
        let (retained, _, _) = retained_owner();
        assert_eq!(retained.dispatch().grant(), grant());
    }

    #[test]
    fn retained_slot_stays_addressable_during_nested_callback_and_exact_retirement() {
        let (row, source, target) = retained_owner();
        let lane = identity();
        let transaction = HostedIrqTransaction {
            lane_generation: lane.lane_generation,
            transaction: target.transaction,
            class: HostedIrqTransactionClass::Callback,
        };
        let service = HostedIrqArenaToken {
            sequence: target.sequence + 1,
            direction: HostedIrqLaneDirection::Service,
            ..target
        };
        let cursor = HostedIrqServiceCursor::new(lane, transaction, target, service).unwrap();
        let mut slot = HostedIrqRetainedIrpSlot::new(row);
        let in_flight = slot.take().expect("root callback owns row");
        assert!(!slot.is_vacant(), "a nested forward cannot reuse the in-flight slot");
        assert!(slot.is_in_flight(), "same-row service must report Busy, not Missing");
        assert!(slot.matches_source(source, 0x71), "exact source lookup survives callback");
        assert!(slot.matches_canonical(0x44), "duplicate canonical ID remains reserved");
        assert!(slot.matches_target(cursor), "target cursor remains identifiable");
        assert!(!slot.matches_source(HostedIrqIrpSourceIdentity {
            source_ticket_generation: source.source_ticket_generation + 1, ..source
        }, 0x71));
        assert!(!slot.matches_source(source, 0x72));
        assert!(!slot.matches_canonical(0x45),
            "a distinct nested forward may reserve a different slot");

        let (mut foreign, _, _) = retained_owner();
        foreign.dispatch.source.source_ticket_generation += 1;
        assert!(slot.restore(foreign).is_err(), "wrong generation cannot steal busy slot");
        let Err(mut in_flight) = slot.retire(in_flight) else {
            panic!("an in-flight row without terminal ACK cannot free its identity")
        };
        assert!(in_flight.observe_target_terminal(target));
        assert!(in_flight.publish_source_terminal(source));
        assert!(in_flight.acknowledge_source(source, 0x71, 2));
        assert_eq!(slot.retire(in_flight).ok(), Some((11, 13, 17)));
        assert!(slot.is_vacant());
    }

    #[test]
    fn projected_graph_release_requires_exact_bound_target_ticket_and_parent() {
        let (mut retained, _, target) = retained_owner();
        let lane = identity();
        let transaction = HostedIrqTransaction {
            lane_generation: lane.lane_generation,
            transaction: target.transaction,
            class: HostedIrqTransactionClass::Callback,
        };
        let service = HostedIrqArenaToken {
            sequence: target.sequence + 1,
            direction: HostedIrqLaneDirection::Service,
            ..target
        };
        let cursor = HostedIrqServiceCursor::new(lane, transaction, target, service).unwrap();
        let claims = [0x21000, 0x44, 0x9000];
        assert!(!retained.dispatch().permits_projected_graph_release(
            cursor, grant(), 71, 73), "unregistered ticket cannot release a graph");
        assert!(retained.dispatch_mut().bind_validated_packet(cursor, claims).is_some());
        assert!(!retained.dispatch().permits_projected_graph_release(
            cursor, grant(), 71, 73), "packet claims alone are not a ticket receipt");
        // Isolate the release-authority policy from the registration transition. The latter
        // has its own test below; a root-owned row with the exact receipt is this test's input.
        retained.dispatch_mut().projected_ticket = Some((71, 73));
        assert!(retained.dispatch().permits_projected_graph_release(
            cursor, grant(), 71, 73));
        for (ticket, generation) in [(72, 73), (71, 74)] {
            assert!(!retained.dispatch().permits_projected_graph_release(
                cursor, grant(), ticket, generation));
        }
        let stale_parent = HostedIrqArenaToken { sequence: target.sequence + 2, ..target };
        let stale = HostedIrqServiceCursor::new(lane, transaction, stale_parent, service).unwrap();
        assert!(!retained.dispatch().permits_projected_graph_release(
            stale, grant(), 71, 73));
        assert!(!retained.dispatch().permits_projected_graph_release(
            cursor, HostedIrqGrantIdentity { grant_id: grant().grant_id + 1, ..grant() },
            71, 73));
    }

    #[test]
    fn projected_packet_records_one_exact_ticket_after_bind() {
        let (mut retained, _, target) = retained_owner();
        let lane = identity();
        let transaction = HostedIrqTransaction {
            lane_generation: lane.lane_generation,
            transaction: target.transaction,
            class: HostedIrqTransactionClass::Callback,
        };
        let service = HostedIrqArenaToken {
            sequence: target.sequence + 1,
            direction: HostedIrqLaneDirection::Service,
            ..target
        };
        let cursor = HostedIrqServiceCursor::new(lane, transaction, target, service).unwrap();
        let claims = [0x21000, 0x44, 0x9000];
        assert!(!retained.dispatch_mut().record_projected_packet(cursor, claims, 71, 73),
            "a worker cannot publish a ticket before its packet claim is bound");
        assert!(retained.dispatch_mut().bind_validated_packet(cursor, claims).is_some());
        assert!(!retained.dispatch_mut().record_projected_packet(cursor,
            [claims[0] + 1, claims[1], claims[2]], 71, 73));
        assert!(retained.dispatch_mut().record_projected_packet(cursor, claims, 71, 73));
        assert!(!retained.dispatch_mut().record_projected_packet(cursor, claims, 71, 73),
            "one projected packet has one exact ticket receipt");
    }

    #[test]
    fn projected_pin_query_requires_the_exact_bound_packet_and_parent() {
        let (mut retained, _, target) = retained_owner();
        let lane = identity();
        let transaction = HostedIrqTransaction {
            lane_generation: lane.lane_generation,
            transaction: target.transaction,
            class: HostedIrqTransactionClass::Callback,
        };
        let service = HostedIrqArenaToken {
            sequence: target.sequence + 1,
            direction: HostedIrqLaneDirection::Service,
            ..target
        };
        let cursor = HostedIrqServiceCursor::new(lane, transaction, target, service).unwrap();
        let claims = [0x21000, 0x44, 0x9000];
        assert!(!retained.dispatch().permits_projected_pin_query(cursor, grant(), claims));
        assert!(retained.dispatch_mut().bind_validated_packet(cursor, claims).is_some());
        assert!(!retained.dispatch().permits_projected_pin_query(cursor, grant(), claims),
            "bound claims alone are not a registered target ticket");
        assert!(retained.dispatch_mut().record_projected_packet(cursor, claims, 71, 73));
        assert!(retained.dispatch().permits_projected_pin_query(cursor, grant(), claims));
        assert!(!retained.dispatch().permits_projected_pin_query(cursor, grant(),
            [claims[0] + 1, claims[1], claims[2]]));
        let stale_parent = HostedIrqArenaToken { sequence: target.sequence + 2, ..target };
        let stale = HostedIrqServiceCursor::new(lane, transaction, stale_parent, service).unwrap();
        assert!(!retained.dispatch().permits_projected_pin_query(stale, grant(), claims));
    }

    #[test]
    fn irp_dispatch_service_requires_exact_active_parent_and_root_grant() {
        let (mut retained, _, target) = retained_owner();
        let lane = identity();
        let transaction = HostedIrqTransaction {
            lane_generation: lane.lane_generation,
            transaction: target.transaction,
            class: HostedIrqTransactionClass::Callback,
        };
        let service = HostedIrqArenaToken {
            sequence: target.sequence + 1,
            direction: HostedIrqLaneDirection::Service,
            ..target
        };
        let cursor = HostedIrqServiceCursor::new(lane, transaction, target, service).unwrap();
        assert!(retained.permits_service(cursor, grant()));
        assert!(!retained.permits_service(cursor, HostedIrqGrantIdentity {
            grant_id: grant().grant_id + 1, ..grant()
        }));
        let stale_parent = HostedIrqArenaToken { sequence: target.sequence + 2, ..target };
        let stale_cursor = HostedIrqServiceCursor::new(lane, transaction, stale_parent, service)
            .unwrap();
        assert!(!retained.permits_service(stale_cursor, grant()));
        retained.retain_uncertain();
        assert!(!retained.permits_service(cursor, grant()));
    }

    #[test]
    fn retained_irp_accepts_pending_ack_only_after_genuine_target_pending_return() {
        let (mut retained, source, target) = retained_owner();
        assert!(!retained.acknowledge_source(source, 0x71, 3),
            "a token alone cannot claim the target returned STATUS_PENDING");
        assert!(!retained.observe_target_pending(HostedIrqArenaToken {
            sequence: target.sequence + 1, ..target
        }));
        assert!(retained.observe_target_pending(target));
        assert!(!retained.observe_target_pending(target));
        assert!(retained.acknowledge_source(source, 0x71, 3));
        assert!(!retained.retire().is_ok(),
            "phase-3 ACK retains source, target, and canonical owners");
    }

    #[test]
    fn retained_pending_irp_requires_exact_verified_late_terminal_before_phase_two_ack() {
        let (mut retained, source, target) = retained_owner();
        let lane = identity();
        let transaction = HostedIrqTransaction {
            lane_generation: lane.lane_generation,
            transaction: target.transaction,
            class: HostedIrqTransactionClass::Callback,
        };
        let service = HostedIrqArenaToken {
            sequence: target.sequence + 1,
            direction: HostedIrqLaneDirection::Service,
            ..target
        };
        let cursor = HostedIrqServiceCursor::new(lane, transaction, target, service).unwrap();
        let claims = [0x21000, 0x44, 0x9000];
        assert!(retained.dispatch_mut().bind_validated_packet(cursor, claims).is_some());
        assert!(retained.dispatch_mut().record_projected_packet(cursor, claims, 71, 73));
        assert!(retained.observe_target_pending(target));
        assert!(retained.acknowledge_source(source, 0x71, 3));
        assert!(!retained.publish_source_terminal(source));
        assert!(!retained.acknowledge_source(source, 0x71, 2));
        assert!(!retained.observe_verified_late_target_terminal(target, source,
            [claims[0] + 1, claims[1], claims[2]], 71, 73));
        assert!(!retained.observe_verified_late_target_terminal(target, source,
            claims, 71, 74));
        assert!(!retained.observe_verified_late_target_terminal(target,
            HostedIrqIrpSourceIdentity {
                source_ticket_generation: source.source_ticket_generation + 1, ..source
            }, claims, 71, 73));
        assert!(!retained.observe_verified_late_target_terminal(
            HostedIrqArenaToken { sequence: target.sequence + 2, ..target },
            source, claims, 71, 73));
        assert!(retained.observe_verified_late_target_terminal(target, source, claims, 71, 73));
        assert!(!retained.observe_verified_late_target_terminal(target, source, claims, 71, 73));
        assert!(retained.publish_source_terminal(source));
        assert!(retained.observe_verified_pending_source_terminal(source, 0x71));
        assert!(retained.acknowledge_source(source, 0x71, 2));
        assert_eq!(retained.retire().ok(), Some((11, 13, 17)));

        let (mut uncertain, source, target) = retained_owner();
        uncertain.retain_uncertain();
        assert!(!uncertain.observe_verified_late_target_terminal(target, source, claims, 71, 73));
    }

    #[test]
    fn retained_pending_target_can_complete_before_source_phase_three_ack() {
        let (mut retained, source, target) = retained_owner();
        let lane = identity();
        let transaction = HostedIrqTransaction {
            lane_generation: lane.lane_generation,
            transaction: target.transaction,
            class: HostedIrqTransactionClass::Callback,
        };
        let service = HostedIrqArenaToken {
            sequence: target.sequence + 1,
            direction: HostedIrqLaneDirection::Service,
            ..target
        };
        let cursor = HostedIrqServiceCursor::new(lane, transaction, target, service).unwrap();
        let claims = [0x21000, 0x44, 0x9000];
        assert!(retained.dispatch_mut().bind_validated_packet(cursor, claims).is_some());
        assert!(retained.dispatch_mut().record_projected_packet(cursor, claims, 71, 73));
        assert!(retained.observe_target_pending(target));
        assert!(retained.observe_verified_late_target_terminal(target, source, claims, 71, 73),
            "a target may complete before its source lane resumes to send phase 3");
        assert!(!retained.acknowledge_source(source, 0x71, 2),
            "target completion cannot skip the source's Pending receipt");
        assert!(retained.acknowledge_source(source, 0x71, 3));
        assert!(retained.publish_source_terminal(source));
        assert!(retained.observe_verified_pending_source_terminal(source, 0x71));
        assert!(retained.acknowledge_source(source, 0x71, 2));
        assert_eq!(retained.retire().ok(), Some((11, 13, 17)));
    }

    #[test]
    fn retained_pending_source_terminal_requires_exact_post_finish_receipt_before_phase_two() {
        let (mut row, source, target) = retained_owner();
        let lane = identity();
        let transaction = HostedIrqTransaction {
            lane_generation: lane.lane_generation,
            transaction: target.transaction,
            class: HostedIrqTransactionClass::Callback,
        };
        let service = HostedIrqArenaToken {
            sequence: target.sequence + 1,
            direction: HostedIrqLaneDirection::Service,
            ..target
        };
        let cursor = HostedIrqServiceCursor::new(lane, transaction, target, service).unwrap();
        let claims = [0x21000, 0x44, 0x9000];
        assert!(row.dispatch_mut().bind_validated_packet(cursor, claims).is_some());
        assert!(row.dispatch_mut().record_projected_packet(cursor, claims, 71, 73));
        assert!(row.observe_target_pending(target));
        assert!(row.acknowledge_source(source, 0x71, 3));
        assert!(row.observe_verified_late_target_terminal(target, source, claims, 71, 73));
        assert!(row.publish_source_terminal(source));
        assert!(!row.acknowledge_source(source, 0x71, 2),
            "a Terminal callback result alone cannot retire the source before its physical post-finish receipt");
        let Err(mut row) = row.retire() else { panic!("an unverified Pending source remains pinned") };
        assert!(row.awaits_verified_pending_source_terminal());
        assert!(!row.observe_verified_pending_source_terminal(source, 0x72));
        assert!(!row.observe_verified_pending_source_terminal(HostedIrqIrpSourceIdentity {
            source_ticket_generation: source.source_ticket_generation + 1, ..source
        }, 0x71));
        assert!(row.observe_verified_pending_source_terminal(source, 0x71));
        assert!(!row.observe_verified_pending_source_terminal(source, 0x71),
            "the exact post-finish receipt is one shot");
        assert!(row.acknowledge_source(source, 0x71, 2));
        assert_eq!(row.retire().ok(), Some((11, 13, 17)));
    }

    #[test]
    fn retained_pending_scan_wakes_once_after_exact_physical_and_canonical_receipts() {
        let (mut row, source, target) = retained_owner();
        let lane = identity();
        let transaction = HostedIrqTransaction {
            lane_generation: lane.lane_generation,
            transaction: target.transaction,
            class: HostedIrqTransactionClass::Callback,
        };
        let service = HostedIrqArenaToken {
            sequence: target.sequence + 1,
            direction: HostedIrqLaneDirection::Service,
            ..target
        };
        let cursor = HostedIrqServiceCursor::new(lane, transaction, target, service).unwrap();
        let claims = [0x21000, 0x44, 0x9000];
        assert!(row.dispatch_mut().bind_validated_packet(cursor, claims).is_some());
        assert!(row.dispatch_mut().record_projected_packet(cursor, claims, 71, 73));
        assert!(!row.awaits_verified_late_terminal(), "a published packet is not Pending");
        assert!(row.observe_target_pending(target));
        assert!(row.awaits_verified_late_terminal());
        let mut wakes = 0;
        for (physical, canonical, observed_claims, generation) in [
            (false, true, claims, 73),
            (true, false, claims, 73),
            (true, true, claims, 74),
            (true, true, claims, 73),
            (true, true, claims, 73),
        ] {
            if row.awaits_verified_late_terminal() && physical && canonical
                && row.observe_verified_late_target_terminal(target, source,
                    observed_claims, 71, generation)
            {
                wakes += 1;
            }
        }
        assert_eq!(wakes, 1, "an exact retained row must publish one wake");
        assert!(!row.awaits_verified_late_terminal());
        assert!(!row.publish_source_terminal(source),
            "an early target terminal cannot skip the source phase-3 receipt");
        assert!(row.acknowledge_source(source, 0x71, 3));
        assert!(row.publish_source_terminal(source));

        let (mut uncertain, _, target) = retained_owner();
        assert!(uncertain.observe_target_pending(target));
        uncertain.retain_uncertain();
        assert!(!uncertain.awaits_verified_late_terminal());
    }

    #[test]
    fn retained_pending_source_publication_waits_for_phase_three_and_is_once_only() {
        let (mut row, source, target) = retained_owner();
        let lane = identity();
        let transaction = HostedIrqTransaction {
            lane_generation: lane.lane_generation,
            transaction: target.transaction,
            class: HostedIrqTransactionClass::Callback,
        };
        let service = HostedIrqArenaToken {
            sequence: target.sequence + 1,
            direction: HostedIrqLaneDirection::Service,
            ..target
        };
        let cursor = HostedIrqServiceCursor::new(lane, transaction, target, service).unwrap();
        let claims = [0x21000, 0x44, 0x9000];
        assert!(row.dispatch_mut().bind_validated_packet(cursor, claims).is_some());
        assert!(row.dispatch_mut().record_projected_packet(cursor, claims, 71, 73));
        assert!(row.observe_target_pending(target));
        assert!(row.observe_verified_late_target_terminal(target, source, claims, 71, 73));
        assert!(!row.awaits_pending_source_publication());
        assert!(!row.publish_source_terminal(source));
        assert!(row.acknowledge_source(source, 0x71, 3));
        assert!(row.awaits_pending_source_publication());
        assert!(row.publish_source_terminal(source));
        assert!(!row.awaits_pending_source_publication());
        assert!(!row.publish_source_terminal(source));
        assert!(!row.retire().is_ok(), "phase 2 remains a separate exact owner receipt");
    }

    #[test]
    fn retained_pending_source_completion_requires_published_terminal_and_phase_three() {
        let (mut row, source, target) = retained_owner();
        assert!(!row.awaits_pending_source_completion());
        assert!(row.observe_target_pending(target));
        assert!(!row.awaits_pending_source_completion());
        assert!(row.acknowledge_source(source, 0x71, 3));
        assert!(!row.awaits_pending_source_completion());
        // A numeric source ACK cannot stand in for the physical target terminal.
        assert!(!row.acknowledge_source(source, 0x71, 2));
        let lane = identity();
        let transaction = HostedIrqTransaction {
            lane_generation: lane.lane_generation,
            transaction: target.transaction,
            class: HostedIrqTransactionClass::Callback,
        };
        let service = HostedIrqArenaToken {
            sequence: target.sequence + 1,
            direction: HostedIrqLaneDirection::Service,
            ..target
        };
        let cursor = HostedIrqServiceCursor::new(lane, transaction, target, service).unwrap();
        let claims = [0x21000, 0x44, 0x9000];
        assert!(row.dispatch_mut().bind_validated_packet(cursor, claims).is_some());
        assert!(row.dispatch_mut().record_projected_packet(cursor, claims, 71, 73));
        assert!(row.observe_verified_late_target_terminal(target, source, claims, 71, 73));
        assert!(!row.awaits_pending_source_completion());
        assert!(row.publish_source_terminal(source));
        assert!(row.awaits_pending_source_completion());
        assert!(!row.acknowledge_source(source, 0x72, 2));
        assert!(row.awaits_pending_source_completion());
        row.retain_uncertain();
        assert!(!row.awaits_pending_source_completion());
        assert!(!row.acknowledge_source(source, 0x71, 2));
    }

    #[test]
    fn retained_irp_owner_releases_only_after_exact_target_and_source_terminal_ack() {
        let (mut retained, source, target) = retained_owner();
        assert!(!retained.observe_target_terminal(HostedIrqArenaToken {
            sequence: target.sequence + 1, ..target
        }));
        assert!(!retained.acknowledge_source(source, 0x71, 2));
        assert!(retained.observe_target_terminal(target));
        assert!(retained.publish_source_terminal(source));
        assert!(!retained.acknowledge_source(source, 0x72, 2));
        assert!(!retained.acknowledge_source(HostedIrqIrpSourceIdentity {
            source_ticket_generation: source.source_ticket_generation + 1, ..source
        }, 0x71, 2));
        assert!(!retained.acknowledge_source(source, 0x71, 3),
            "an inline terminal cannot manufacture a Pending acknowledgement");
        let Err(mut retained) = retained.retire() else { panic!("pending cannot release owners") };
        assert!(retained.acknowledge_source(source, 0x71, 2));
        assert!(!retained.acknowledge_source(source, 0x71, 2));
        let Ok(owners) = retained.retire() else { panic!("exact ACK must release owners") };
        assert_eq!(owners, (11, 13, 17));
    }

    #[test]
    fn retained_mpr_source_needs_later_native_terminal_before_phase_two_ack() {
        let (mut row, source, target) = retained_owner();
        assert!(row.observe_target_terminal(target));
        assert!(row.publish_source_terminal(source));
        assert!(row.acknowledge_source(source, 0x71, 4),
            "phase 4 only reports the source callback's MPR hold");
        assert!(!row.acknowledge_source(source, 0x71, 2),
            "MPR has not yet completed its later native source-local terminal");
        assert!(row.retire().is_err(), "phase 4 alone keeps source and target pins");
    }

    #[test]
    fn retained_mpr_phase_two_accepts_one_exact_later_native_terminal_receipt() {
        let (mut row, source, target) = retained_owner();
        assert!(row.observe_target_terminal(target));
        assert!(row.publish_source_terminal(source));
        assert!(row.acknowledge_source(source, 0x71, 4));
        assert!(row.awaits_verified_held_source_terminal());
        assert!(!row.held_source_requires_lane_ack(),
            "inline MPR already sent its phase-4 source-lane receipt");
        assert!(!row.observe_verified_held_source_terminal(
            HostedIrqIrpSourceIdentity {
                source_ticket_generation: source.source_ticket_generation + 1,
                ..source
            }, 0x71));
        assert!(!row.observe_verified_held_source_terminal(source, 0x72));
        assert!(!row.acknowledge_source(source, 0x71, 2));
        assert!(row.observe_verified_held_source_terminal(source, 0x71));
        assert!(!row.observe_verified_held_source_terminal(source, 0x71),
            "one physical source terminal admits only one transition");
        assert!(!row.awaits_verified_held_source_terminal());
        assert!(row.acknowledge_source(source, 0x71, 2));
        assert_eq!(row.retire().ok(), Some((11, 13, 17)));
    }

    #[test]
    fn retained_pending_source_mpr_waits_for_later_terminal_without_redriving_callback() {
        let (mut row, source, target) = retained_owner();
        let lane = identity();
        let transaction = HostedIrqTransaction {
            lane_generation: lane.lane_generation,
            transaction: target.transaction,
            class: HostedIrqTransactionClass::Callback,
        };
        let service = HostedIrqArenaToken {
            sequence: target.sequence + 1,
            direction: HostedIrqLaneDirection::Service,
            ..target
        };
        let cursor = HostedIrqServiceCursor::new(lane, transaction, target, service).unwrap();
        let claims = [0x21000, 0x44, 0x9000];
        assert!(row.dispatch_mut().bind_validated_packet(cursor, claims).is_some());
        assert!(row.dispatch_mut().record_projected_packet(cursor, claims, 71, 73));
        assert!(row.observe_target_pending(target));
        assert!(row.acknowledge_source(source, 0x71, 3));
        assert!(row.observe_verified_late_target_terminal(target, source, claims, 71, 73));
        assert!(row.publish_source_terminal(source));
        assert!(row.awaits_pending_source_completion());
        assert!(row.acknowledge_source(source, 0x71, 4));
        assert!(!row.awaits_pending_source_completion(),
            "the MPR callback must not be invoked again while its source IRP is held");
        assert!(row.awaits_verified_held_source_terminal());
        assert!(row.held_source_requires_lane_ack());
        assert!(!row.acknowledge_source(source, 0x71, 2));
        assert!(row.observe_verified_held_source_terminal(source, 0x71));
        assert!(row.acknowledge_source(source, 0x71, 2));
        assert_eq!(row.retire().ok(), Some((11, 13, 17)));
    }

    #[test]
    fn retained_irp_owner_quarantines_uncertain_effects_even_after_ack() {
        let (mut retained, source, target) = retained_owner();
        assert!(retained.observe_target_terminal(target));
        assert!(retained.publish_source_terminal(source));
        retained.retain_uncertain();
        assert!(!retained.acknowledge_source(source, 0x71, 2));
        assert!(retained.retire().is_err(), "uncertain owners cannot be recycled");
    }

    #[test]
    fn retained_irp_no_entry_retires_exact_source_bank_and_canonical_without_source_ack() {
        let (mut retained, source, target) = retained_owner();
        assert!(!retained.observe_target_no_entry(HostedIrqArenaToken {
            sequence: target.sequence + 1, ..target
        }), "another target dispatch cannot certify NoEntry");
        assert!(retained.observe_target_no_entry(target));
        assert!(!retained.observe_target_no_entry(target), "NoEntry is one shot");
        assert!(!retained.acknowledge_source(source, 0x71, 2),
            "NoEntry has no source terminal to acknowledge");
        let owners = retained.retire_no_entry().ok()
            .expect("exact target NoEntry releases the retained owner bundle");
        assert_eq!(owners, (11, 13, 17));

        let (mut uncertain, _, target) = retained_owner();
        uncertain.retain_uncertain();
        assert!(!uncertain.observe_target_no_entry(target));
        assert!(uncertain.retire_no_entry().is_err(), "uncertainty keeps every owner pinned");

        let (mut pending, _, target) = retained_owner();
        assert!(pending.observe_target_pending(target));
        assert!(!pending.observe_target_no_entry(target));
        assert!(pending.retire_no_entry().is_err(), "pending cannot be reclassified NoEntry");
    }

    #[test]
    fn projected_target_grant_requires_exact_root_dispatch_and_packet_claims() {
        let lane = identity();
        let transaction = HostedIrqTransaction {
            lane_generation: lane.lane_generation,
            transaction: 37,
            class: HostedIrqTransactionClass::Dpc,
        };
        let parent = HostedIrqArenaToken {
            lane_generation: lane.lane_generation,
            transaction: transaction.transaction,
            sequence: 41,
            depth: 2,
            direction: HostedIrqLaneDirection::Dispatch,
        };
        let service_token = HostedIrqArenaToken {
            sequence: 43,
            direction: HostedIrqLaneDirection::Service,
            ..parent
        };
        let cursor = HostedIrqServiceCursor::new(lane, transaction, parent, service_token).unwrap();
        let claims = [0x21000, 0x44, 0x9000];
        let grant = HostedIrqProjectedTargetGrant::new(lane, transaction, parent, claims).unwrap();
        let mut command = service();
        command.kind = HostedIrqServiceKind::BindProjectedIrp;
        command.authority_cookie = 0;
        command.argument_count = 3;
        command.arguments = [0; HOSTED_IRQ_ARENA_ARGUMENT_CAP];
        command.arguments[..3].copy_from_slice(&claims);
        assert!(grant.matches(cursor, command));

        for changed in [
            HostedIrqServiceCursor::new(
                HostedIrqLaneIdentity { domain_id: lane.domain_id + 1, ..lane },
                transaction, parent, service_token,
            ),
            HostedIrqServiceCursor::new(
                HostedIrqLaneIdentity { domain_cookie: lane.domain_cookie + 1, ..lane },
                transaction, parent, service_token,
            ),
            HostedIrqServiceCursor::new(
                HostedIrqLaneIdentity { lane_generation: lane.lane_generation + 1, ..lane },
                HostedIrqTransaction { lane_generation: lane.lane_generation + 1, ..transaction },
                HostedIrqArenaToken { lane_generation: lane.lane_generation + 1, ..parent },
                HostedIrqArenaToken { lane_generation: lane.lane_generation + 1, ..service_token },
            ),
            HostedIrqServiceCursor::new(
                lane, HostedIrqTransaction { transaction: transaction.transaction + 1, ..transaction },
                HostedIrqArenaToken { transaction: transaction.transaction + 1, ..parent },
                HostedIrqArenaToken { transaction: transaction.transaction + 1, ..service_token },
            ),
            HostedIrqServiceCursor::new(
                lane, HostedIrqTransaction { class: HostedIrqTransactionClass::Callback, ..transaction },
                parent, service_token,
            ),
            HostedIrqServiceCursor::new(
                lane, transaction, HostedIrqArenaToken { sequence: parent.sequence + 1, ..parent }, service_token,
            ),
            HostedIrqServiceCursor::new(
                lane, transaction, HostedIrqArenaToken { depth: parent.depth + 1, ..parent },
                HostedIrqArenaToken { depth: service_token.depth + 1, ..service_token },
            ),
        ] {
            assert!(!grant.matches(changed.unwrap(), command),
                "another valid lane, transaction or parent cannot borrow the grant");
        }
        for index in 0..3 {
            let original = command.arguments[index];
            command.arguments[index] = original + 1;
            assert!(!grant.matches(cursor, command), "claim {index} must match the root row");
            command.arguments[index] = original;
        }
        command.kind = HostedIrqServiceKind::CallDriver;
        assert!(!grant.matches(cursor, command), "a different service cannot use the grant");
    }

    #[test]
    fn irp_dispatch_owner_is_issued_only_by_exact_target_publication() {
        let control = active_control();
        let page = HostedIrqDispatchPage::new(identity());
        let transaction = control
            .root_begin_transaction(identity(), HostedIrqTransactionClass::Callback)
            .unwrap();
        let source = HostedIrqIrpSourceIdentity::new(13, 17, 23, 29, 0x9000).unwrap();
        let mut command = dispatch(HostedIrqDispatchKind::IrpDispatch);
        command.work_id = 0x44;
        command.context = 0;
        command.argument_count = 0;
        command.arguments = [0; HOSTED_IRQ_ARENA_ARGUMENT_CAP];

        assert!(matches!(page.root_publish(&control, identity(), transaction, 0, command),
            Err(HostedIrqArenaError::InvalidCommand)),
            "generic publication cannot create an IRP dispatch without its source owner");

        assert!(matches!(page.root_publish_irp(&control, identity(), transaction, 0,
            command, source, 0x45, 2), Err(HostedIrqArenaError::InvalidCommand)),
            "the root's canonical ID must be the published dispatch ID");
        assert!(matches!(page.root_publish_irp(&control, identity(),
            HostedIrqTransaction { class: HostedIrqTransactionClass::Dpc, ..transaction },
            0, command, source, 0x44, 2), Err(HostedIrqArenaError::InvalidCommand)),
            "an IRP target dispatch cannot borrow a DPC transaction");
        assert!(matches!(page.root_publish_irp(&control, identity(), transaction, 0,
            command, source, 0x44, 0), Err(HostedIrqArenaError::InvalidCommand)),
            "the published entry IRQL must equal the root-observed source IRQL");

        let owner = page.root_publish_irp(&control, identity(), transaction, 0,
            command, source, 0x44, 2).unwrap();
        assert_eq!(owner.source(), source);
        assert_eq!(owner.canonical_irp_id(), 0x44);
        assert_eq!(owner.dispatch().direction, HostedIrqLaneDirection::Dispatch);
        assert_eq!(owner.dispatch().transaction, transaction.transaction);
        assert_eq!(owner.dispatch().lane_generation, identity().lane_generation);
        assert!(matches!(page.root_publish_irp(&control, identity(), transaction, 0,
            command, source, 0x44, 2), Err(HostedIrqArenaError::Busy)),
            "one active depth cannot issue a second owner");
    }

    #[test]
    fn irp_dispatch_owner_binds_one_validated_packet_for_its_exact_parent() {
        let control = active_control();
        let page = HostedIrqDispatchPage::new(identity());
        let transaction = control
            .root_begin_transaction(identity(), HostedIrqTransactionClass::Callback)
            .unwrap();
        let source = HostedIrqIrpSourceIdentity::new(13, 17, 23, 29, 0x9000).unwrap();
        let mut command = dispatch(HostedIrqDispatchKind::IrpDispatch);
        command.work_id = 0x44;
        command.context = 0;
        command.argument_count = 0;
        command.arguments = [0; HOSTED_IRQ_ARENA_ARGUMENT_CAP];
        let mut owner = page.root_publish_irp(&control, identity(), transaction, 0,
            command, source, 0x44, 2).unwrap();
        let parent = owner.dispatch();
        let service_token = HostedIrqArenaToken {
            sequence: parent.sequence + 1,
            direction: HostedIrqLaneDirection::Service,
            ..parent
        };
        let cursor = HostedIrqServiceCursor::new(identity(), transaction, parent, service_token).unwrap();
        let claims = [0x21000, 0x44, 0xa000];

        let other_parent = HostedIrqServiceCursor::new(identity(), transaction,
            HostedIrqArenaToken { sequence: parent.sequence + 2, ..parent }, service_token).unwrap();
        assert!(owner.bind_validated_packet(other_parent, claims).is_none());
        let other_lane = HostedIrqLaneIdentity { lane_generation: identity().lane_generation + 1, ..identity() };
        let other_generation = HostedIrqServiceCursor::new(other_lane,
            HostedIrqTransaction { lane_generation: other_lane.lane_generation, ..transaction },
            HostedIrqArenaToken { lane_generation: other_lane.lane_generation, ..parent },
            HostedIrqArenaToken { lane_generation: other_lane.lane_generation, ..service_token }).unwrap();
        assert!(owner.bind_validated_packet(other_generation, claims).is_none());
        let other_transaction = HostedIrqServiceCursor::new(identity(),
            HostedIrqTransaction { transaction: transaction.transaction + 1, ..transaction },
            HostedIrqArenaToken { transaction: transaction.transaction + 1, ..parent },
            HostedIrqArenaToken { transaction: transaction.transaction + 1, ..service_token }).unwrap();
        assert!(owner.bind_validated_packet(other_transaction, claims).is_none());
        assert!(owner.bind_validated_packet(cursor, [claims[0], claims[1] + 1, claims[2]]).is_none());

        let grant = owner.bind_validated_packet(cursor, claims).unwrap();
        let mut bind = service();
        bind.kind = HostedIrqServiceKind::BindProjectedIrp;
        bind.authority_cookie = 0;
        bind.argument_count = 3;
        bind.arguments = [0; HOSTED_IRQ_ARENA_ARGUMENT_CAP];
        bind.arguments[..3].copy_from_slice(&claims);
        assert!(grant.matches(cursor, bind));
        assert!(owner.bind_validated_packet(cursor, claims).is_none(),
            "the same source owner cannot be consumed by a second packet bind");
    }

    #[test]
    fn irp_dispatch_can_preserve_a_passive_level_source_entry() {
        let control = active_control();
        let page = HostedIrqDispatchPage::new(identity());
        let transaction = control
            .root_begin_transaction(identity(), HostedIrqTransactionClass::Callback)
            .unwrap();
        let source = HostedIrqIrpSourceIdentity::new(13, 17, 23, 29, 0x9000).unwrap();
        let mut command = dispatch(HostedIrqDispatchKind::IrpDispatch);
        command.work_id = 0x44;
        command.context = 0;
        command.entry_irql = 0;
        command.synchronize_irql = 0;
        command.argument_count = 0;
        command.arguments = [0; HOSTED_IRQ_ARENA_ARGUMENT_CAP];
        let owner = page.root_publish_irp(&control, identity(), transaction, 0,
            command, source, 0x44, 0).unwrap();
        assert_eq!(owner.dispatch().direction, HostedIrqLaneDirection::Dispatch);
    }

}
