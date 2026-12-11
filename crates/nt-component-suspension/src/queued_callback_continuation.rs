//! The continuation a queued-callback queue claim retains after its callback entered, and the
//! root's ordering over those rows (#382, #628).
//!
//! One provider instance holds at most one queue claim, so a row also names its provider lane.
//! The root admits a new claim only while no row is unsettled; every unsettled row is therefore
//! newer than every quarantined row. Newer callbacks are physically nested beneath older work,
//! so the root drives only the newest occupied row, and any occupied row fences every older one.
//!
//! A quarantined row's resume cannot settle: its child had an uncertain effect, the callback
//! returned and its terminal ACK was refused (#652), or it stopped on a pump the root can never
//! drive again (#382 S3a), on its first entry or on a resume. It keeps its pump (with the
//! physical Reply and parked parents) and the last authenticated witness for good: no transition leaves the
//! phase, so nothing can resume, retry, acknowledge or release it. It no longer owns the root:
//! it is never selected and does not count as unsettled, so root gates on unrelated work reopen.
//! It still fences its own lane (no new claim for that provider) and every older row.

/// What a queue claim holds between its callback's entry and its terminal ACK.
#[must_use = "a retained callback pump owns a physical Reply until its exact terminal ACK"]
#[derive(Debug, Eq, PartialEq)]
pub enum QueuedCallbackContinuation<P, W> {
    /// No pump is retained: the callback is entering, or it returned without parking.
    Absent,
    /// A stopped pump the root may drive.
    Parked(P),
    /// The root's resume holds the pump; only that resume's own result comes back.
    Resuming,
    /// The resume cannot settle. Retained permanently; see the module docs.
    Quarantined { pump: P, witness: W },
}

/// The ordering-relevant phase of one row, copied for root selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueuedCallbackOccupancy {
    Absent,
    Parked,
    Resuming,
    Quarantined,
}

impl QueuedCallbackOccupancy {
    /// Physically holds its provider lane, so it orders every older row behind it.
    pub const fn occupies_lane(self) -> bool { !matches!(self, Self::Absent) }

    /// Still owns the root: the root must drive or await it before unrelated provider work.
    pub const fn owns_root(self) -> bool { matches!(self, Self::Parked | Self::Resuming) }
}

impl<P, W> QueuedCallbackContinuation<P, W> {
    pub const fn new() -> Self { Self::Absent }

    pub const fn occupancy(&self) -> QueuedCallbackOccupancy {
        match self {
            Self::Absent => QueuedCallbackOccupancy::Absent,
            Self::Parked(_) => QueuedCallbackOccupancy::Parked,
            Self::Resuming => QueuedCallbackOccupancy::Resuming,
            Self::Quarantined { .. } => QueuedCallbackOccupancy::Quarantined,
        }
    }

    /// The pump the root may drive. A quarantined pump is never offered.
    pub fn parked(&self) -> Option<&P> {
        match self {
            Self::Parked(pump) => Some(pump),
            _ => None,
        }
    }

    pub fn is_resuming(&self) -> bool { matches!(self, Self::Resuming) }

    /// Read-only evidence of a quarantined row; grants no authority over the pump.
    pub fn quarantine_witness(&self) -> Option<&W> {
        match self {
            Self::Quarantined { witness, .. } => Some(witness),
            _ => None,
        }
    }

    /// Retain the pump a callback stopped with on its first entry. Any other phase returns it.
    pub fn retain(&mut self, pump: P) -> Result<(), P> {
        if !matches!(self, Self::Absent) { return Err(pump); }
        *self = Self::Parked(pump);
        Ok(())
    }

    /// Hand the parked pump to one root resume. Every other phase, quarantine included,
    /// yields nothing.
    pub fn begin_resume(&mut self) -> Option<P> {
        match core::mem::replace(self, Self::Resuming) {
            Self::Parked(pump) => Some(pump),
            other => {
                *self = other;
                None
            }
        }
    }

    /// The resume's own pump came back still stopped. Only a resuming row takes it.
    pub fn settle_resume(&mut self, pump: P) -> Result<(), P> {
        if !self.is_resuming() { return Err(pump); }
        *self = Self::Parked(pump);
        Ok(())
    }

    /// The resume cannot settle: an uncertain child effect or a refused terminal. Only a
    /// resuming row takes the pump, and it is never handed out again.
    pub fn quarantine_resume(&mut self, pump: P, witness: W) -> Result<(), P> {
        if !self.is_resuming() { return Err(pump); }
        *self = Self::Quarantined { pump, witness };
        Ok(())
    }

    /// The callback's first entry stopped on a pump the root can never drive (#382 S3a). Only
    /// a row whose callback is entering takes it, as [`Self::retain`] would; it is never handed
    /// out.
    pub fn quarantine_entry(&mut self, pump: P, witness: W) -> Result<(), P> {
        if !matches!(self, Self::Absent) { return Err(pump); }
        *self = Self::Quarantined { pump, witness };
        Ok(())
    }
}

impl<P, W> Default for QueuedCallbackContinuation<P, W> {
    fn default() -> Self { Self::new() }
}

/// The newest occupied row, when the root may drive it. A resuming or quarantined newest row
/// selects nothing: filtering by phase before ordering would let an older row overtake it.
pub fn select_queued_callback_row<I>(rows: I) -> Option<usize>
where
    I: IntoIterator<Item = (usize, u64, QueuedCallbackOccupancy)>,
{
    let (index, _, occupancy) = rows.into_iter()
        .filter(|(_, _, occupancy)| occupancy.occupies_lane())
        .max_by_key(|(_, sequence, _)| *sequence)?;
    (occupancy == QueuedCallbackOccupancy::Parked).then_some(index)
}

/// Whether a newer quarantined row is physically above the row at `sequence` (#382 S3b). A
/// parked row there waits on a child that can never finish: its work item stays pending, as
/// under a hung driver, and its pump holds only its own lane's Reply.
pub fn queued_callback_row_waits_on_quarantined<I>(rows: I, sequence: u64) -> bool
where
    I: IntoIterator<Item = (u64, QueuedCallbackOccupancy)>,
{
    rows.into_iter().any(|(other, occupancy)|
        other > sequence && occupancy == QueuedCallbackOccupancy::Quarantined)
}

/// Whether any row still owns the root. A quarantined row does not, nor does a parked row
/// waiting below one: both stay lane-local. `waits_elsewhere` names a parked row that waits
/// on a quarantine another owner holds, such as a File row nested above its floor.
pub fn queued_callback_rows_unsettled<I>(rows: I, waits_elsewhere: impl Fn(u64) -> bool) -> bool
where
    I: IntoIterator<Item = (u64, QueuedCallbackOccupancy)>,
    I::IntoIter: Clone,
{
    let rows = rows.into_iter();
    rows.clone().any(|(sequence, occupancy)| occupancy.owns_root()
        && !(occupancy == QueuedCallbackOccupancy::Parked
            && (queued_callback_row_waits_on_quarantined(rows.clone(), sequence)
                || waits_elsewhere(sequence))))
}

/// Whether the root may claim a new queue entry for one provider lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueuedCallbackLaneAdmission {
    /// No row: the lane's next published entry may be claimed.
    Admit,
    /// The lane's row is entering or still owns the root; the whole drain yields to it.
    SettleFirst,
    /// The lane's row is quarantined, or parked waiting below a quarantined row: only this
    /// lane is skipped, other lanes still drain.
    Fenced,
}

/// Admission for one lane from the occupancy of its row, if it has one, and whether that row
/// waits below a quarantined row ([`queued_callback_row_waits_on_quarantined`]).
pub const fn queued_callback_lane_admission(
    row: Option<QueuedCallbackOccupancy>,
    waits_on_quarantined: bool,
) -> QueuedCallbackLaneAdmission {
    match row {
        None => QueuedCallbackLaneAdmission::Admit,
        Some(QueuedCallbackOccupancy::Quarantined) => QueuedCallbackLaneAdmission::Fenced,
        Some(QueuedCallbackOccupancy::Parked) if waits_on_quarantined =>
            QueuedCallbackLaneAdmission::Fenced,
        Some(_) => QueuedCallbackLaneAdmission::SettleFirst,
    }
}

/// Whether a newer occupied row, quarantined or not, orders the row at `sequence` behind it.
pub fn queued_callback_row_fenced<I>(rows: I, sequence: u64) -> bool
where
    I: IntoIterator<Item = (u64, QueuedCallbackOccupancy)>,
{
    rows.into_iter().any(|(other, occupancy)| other > sequence && occupancy.occupies_lane())
}

/// A successful root scheduler service completes one member-owed yield even when its sample
/// was empty and the enclosing root event was already consumed. The first empty credit is
/// claim-local; a retry that yielded again must wait for an event or actual root work.
pub const fn queued_callback_service_epoch_advances(
    service_completed: bool,
    fresh_event: bool,
    root_worked: bool,
    first_owed_yield: bool,
) -> bool {
    service_completed && (fresh_event || root_worked || first_owed_yield)
}

/// A notification ACKed before the root's callback park can satisfy only one completed
/// scheduler service of that exact turn. A refused service or a different turn leaves the
/// credit pending; a retry of the same turn cannot reuse it.
pub fn take_queued_callback_notification_credit<K: Eq>(
    pending: &mut Option<K>, selector: &K, service_completed: bool,
) -> bool {
    if !service_completed || pending.as_ref() != Some(selector) { return false; }
    pending.take();
    true
}

/// Select a due wait in timer order. A scoped owner key includes the route's generation,
/// dispatch and Reply; a shared badge or a due foreign row grants no scoped wake.
pub fn oldest_due_owned_wait<K: Copy + Eq>(
    owner: Option<K>,
    rows: impl IntoIterator<Item = (K, u64, bool, i128)>,
) -> Option<u64> {
    rows.into_iter()
        .filter_map(|(key, sequence, due, deadline_key)|
            (due && owner.is_none_or(|owner| owner == key))
                .then_some((deadline_key, sequence)))
        .min()
        .map(|(_, sequence)| sequence)
}

#[cfg(test)]
#[path = "queued_callback_continuation_tests.rs"]
mod tests;
