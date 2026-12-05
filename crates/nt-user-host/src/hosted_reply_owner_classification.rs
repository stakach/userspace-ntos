//! Value-only classification of a hosted Reply row for diagnostics.
//!
//! The physical Call, Reply and recycled capability remain with their native
//! owner. These copied keys can describe a row, never authorize an effect.

use crate::root_handoff_readmission::HandoffKey;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedReplyOwnerPhase {
    Retained,
    Recycled,
    Released,
    /// A row whose Call and completed Reply states cannot be reconciled.
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedReplyOwnerClass {
    Retained,
    Recycled,
    Released,
    Absent,
    Duplicate,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedReplyOwnerCandidate<R> {
    key: HandoffKey<R>,
    phase: HostedReplyOwnerPhase,
}

impl<R: Copy + Eq> HostedReplyOwnerCandidate<R> {
    pub const fn new(key: HandoffKey<R>, phase: HostedReplyOwnerPhase) -> Self {
        Self { key, phase }
    }

    pub const fn key(self) -> HandoffKey<R> {
        self.key
    }
    pub const fn phase(self) -> HostedReplyOwnerPhase {
        self.phase
    }
}

/// Require the whole caller binding and admission. A recycled numeric cap
/// under a later admission cannot identify the former Call.
pub fn classify_exact_hosted_reply_owner<R: Copy + Eq>(
    key: HandoffKey<R>,
    candidates: impl IntoIterator<Item = HostedReplyOwnerCandidate<R>>,
) -> HostedReplyOwnerClass {
    let mut found = None;
    for candidate in candidates {
        if candidate.key != key {
            continue;
        }
        if found.is_some() {
            return HostedReplyOwnerClass::Duplicate;
        }
        found = Some(candidate.phase);
    }
    match found {
        None => HostedReplyOwnerClass::Absent,
        Some(HostedReplyOwnerPhase::Retained) => HostedReplyOwnerClass::Retained,
        Some(HostedReplyOwnerPhase::Recycled) => HostedReplyOwnerClass::Recycled,
        Some(HostedReplyOwnerPhase::Released) => HostedReplyOwnerClass::Released,
        Some(HostedReplyOwnerPhase::Unknown) => HostedReplyOwnerClass::Unknown,
    }
}
