//! Nested readiness for one retained source whose File child was refused before entry.
//!
//! This policy only defers a source's next *local* admission attempt. It does not prove
//! native File retirement, release an IPC Reply, or authorize replay of an entered or
//! uncertain provider effect. The native adapter must create `DiscardedNoEntry` only
//! from the source's own successfully discarded File IRP and revalidate its physical
//! route and retained source use before making another attempt.

use crate::peer_registry::PeerRoute;

/// An exact retained source use and its captured provider route.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NoEntryAdmissionSource {
    pub source_irp: u64,
    pub source_use_epoch: u64,
    pub route: PeerRoute,
}

/// The outcome of the source's own attempted File admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoEntryAdmissionOutcome {
    /// The exact File IRP was discarded after a certain no-entry refusal.
    DiscardedNoEntry {
        source: NoEntryAdmissionSource,
        file_irp: u64,
        route: PeerRoute,
        epoch: u64,
    },
    /// Entry or retirement is uncertain; this is never a lane-idle wait proof.
    Indeterminate,
}

/// One source-local wait for a change to the provider lane-idle epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NoEntryAdmissionWait {
    source: NoEntryAdmissionSource,
    refused_at: Option<u64>,
}

impl NoEntryAdmissionWait {
    pub const fn new(source: NoEntryAdmissionSource) -> Self {
        Self {
            source,
            refused_at: None,
        }
    }

    /// Observe exactly one outcome from this source's current admission attempt.
    ///
    /// An absent, ambiguous, stale, foreign, or uncertain outcome clears any previous
    /// wait. A stale wait must never hide a later source turn; the native owner must
    /// separately retain uncertain work instead of treating this readiness hint as
    /// permission to replay it.
    pub fn observe(&mut self, outcomes: &[NoEntryAdmissionOutcome], epoch: u64) -> bool {
        self.refused_at = None;
        let [NoEntryAdmissionOutcome::DiscardedNoEntry {
            source,
            file_irp,
            route,
            epoch: refused_epoch,
        }] = outcomes
        else {
            return false;
        };
        if self.source.source_irp == 0
            || self.source.source_use_epoch == 0
            || *file_irp == 0
            || *source != self.source
            || *route != self.source.route
            || *refused_epoch != epoch
        {
            return false;
        }
        self.refused_at = Some(epoch);
        true
    }

    /// Whether this unentered source may be selected for a nested local step.
    pub fn ready_for_nested_step(&self, epoch: u64) -> bool {
        self.refused_at != Some(epoch)
    }
}
