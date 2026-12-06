//! Value-only headroom receipt for one selected root-stack source Work.
//!
//! The caller supplies the boot root's mapped stack and a single exact selected row.
//! This measures values only; it does not authorize any native effect or retire Work.

use nt_component_suspension::{peer_registry::PeerIdentity, LaneHandle};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceWorkKind { Ioctl, Pnp, Fsd }

impl SourceWorkKind {
    pub const fn trace_bit(self) -> u64 {
        match self {
            Self::Ioctl => 1,
            Self::Pnp => 2,
            Self::Fsd => 4,
        }
    }
}

/// Bounded serial policy for a valid selected Work. The caller tracks samples and
/// the previous low-water point; this function has no effect on Work ownership.
pub fn should_trace_selected_source_work(
    sample: u64, headroom: u64, prior_low_water: u64, first_of_kind: bool,
) -> bool {
    first_of_kind || sample <= 8 || sample.is_power_of_two() || headroom < prior_low_water
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceWorkSelection {
    pub kind: SourceWorkKind,
    pub row_index: usize,
    pub route_endpoint: u64,
    pub route_badge: u64,
    pub physical: PeerIdentity,
    pub dispatch_lane: LaneHandle,
    pub dispatch_epoch: u64,
    pub source_generation: u64,
    pub token: u64,
    pub reply: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceWorkStackSample {
    pub root_tcb: u64,
    pub pass_sequence: u64,
    pub caller_rsp: u64,
    pub source_entry_rsp: u64,
    pub selected_rsp: u64,
    pub receive_depth: u64,
    pub scheduler_depth: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceWorkStackError {
    InvalidStackMap,
    UnknownSelection,
    MismatchedOwner,
    ForeignRoot,
    ForeignStackPointer,
    NonDescendingStack,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootStackMap { root_tcb: u64, base: u64, top: u64 }

impl RootStackMap {
    pub fn from_entry_rsp(
        root_tcb: u64, entry_rsp: u64, pages: u64, page_bytes: u64,
    ) -> Result<Self, SourceWorkStackError> {
        let top = entry_rsp.checked_add(8).ok_or(SourceWorkStackError::InvalidStackMap)?;
        let size = pages.checked_mul(page_bytes).ok_or(SourceWorkStackError::InvalidStackMap)?;
        let base = top.checked_sub(size).ok_or(SourceWorkStackError::InvalidStackMap)?;
        if root_tcb == 0 || pages == 0 || page_bytes == 0 || top % page_bytes != 0 {
            return Err(SourceWorkStackError::InvalidStackMap);
        }
        Ok(Self { root_tcb, base, top })
    }

    pub const fn base(self) -> u64 { self.base }
    pub const fn top(self) -> u64 { self.top }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceWorkStackWitness {
    owner: SourceWorkSelection,
    sample: SourceWorkStackSample,
    caller_headroom: u64,
    source_entry_headroom: u64,
    selected_headroom: u64,
}

impl SourceWorkStackWitness {
    pub const fn owner(self) -> SourceWorkSelection { self.owner }
    pub const fn pass_sequence(self) -> u64 { self.sample.pass_sequence }
    pub const fn caller_headroom_bytes(self) -> u64 { self.caller_headroom }
    pub const fn source_entry_headroom_bytes(self) -> u64 { self.source_entry_headroom }
    pub const fn selected_headroom_bytes(self) -> u64 { self.selected_headroom }
    pub const fn nested_chain_bytes(self) -> u64 {
        self.sample.caller_rsp - self.sample.source_entry_rsp
    }
    pub const fn source_frame_bytes(self) -> u64 {
        self.sample.source_entry_rsp - self.sample.selected_rsp
    }
    pub const fn receive_depth(self) -> u64 { self.sample.receive_depth }
    pub const fn scheduler_depth(self) -> u64 { self.sample.scheduler_depth }
}

pub fn measure_selected_source_work(
    stack: RootStackMap, owner: Option<SourceWorkSelection>, sample: SourceWorkStackSample,
) -> Result<SourceWorkStackWitness, SourceWorkStackError> {
    let owner = owner.ok_or(SourceWorkStackError::UnknownSelection)?;
    if owner.dispatch_lane != owner.physical.lane {
        return Err(SourceWorkStackError::MismatchedOwner);
    }
    if sample.root_tcb != stack.root_tcb {
        return Err(SourceWorkStackError::ForeignRoot);
    }
    for rsp in [sample.caller_rsp, sample.source_entry_rsp, sample.selected_rsp] {
        if rsp < stack.base || rsp >= stack.top {
            return Err(SourceWorkStackError::ForeignStackPointer);
        }
    }
    if sample.caller_rsp < sample.source_entry_rsp
        || sample.source_entry_rsp < sample.selected_rsp
    {
        return Err(SourceWorkStackError::NonDescendingStack);
    }
    Ok(SourceWorkStackWitness {
        owner,
        sample,
        caller_headroom: sample.caller_rsp - stack.base,
        source_entry_headroom: sample.source_entry_rsp - stack.base,
        selected_headroom: sample.selected_rsp - stack.base,
    })
}
