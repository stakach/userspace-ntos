//! Value-only timing for one exact Section MAP Call and its retained Reply.
//! The caller marks intervals; this sampler grants no completion authority.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionMapIdentity {
    pub token: u64,
    pub route: u64,
    pub dispatch: u64,
    pub reply: u64,
    pub section: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SectionMapPhase {
    Capture,
    PageVisit,
    PendingReadWait,
    PendingQueryWait,
    Prepare,
    Tables,
    Query,
    FramePublication,
    ViewPublication,
    PreparedFrameMap,
    Reply,
    ReplyAckWait,
    /// Time between sampled work turns, including scheduling delay.
    Unattributed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionMapSample {
    pub identity: SectionMapIdentity,
    pub capture_100ns: u64,
    pub page_visit_100ns: u64,
    pub pending_read_wait_100ns: u64,
    pub pending_query_wait_100ns: u64,
    pub prepare_100ns: u64,
    pub tables_100ns: u64,
    pub query_100ns: u64,
    pub frame_publication_100ns: u64,
    pub view_publication_100ns: u64,
    pub prepared_frame_map_100ns: u64,
    pub reply_100ns: u64,
    pub reply_ack_wait_100ns: u64,
    pub unattributed_100ns: u64,
    pub total_100ns: u64,
}

/// One clock interval is always assigned to exactly one phase. Reobserving
/// the same phase does not close and reopen it. An exact ACK seals the sample.
pub struct SectionMapPhaseSampler {
    identity: SectionMapIdentity,
    began_at_100ns: u64,
    observed_at_100ns: u64,
    phase_started_at_100ns: u64,
    phase: SectionMapPhase,
    durations: [u64; 13],
    reply_entered: bool,
    acknowledged: bool,
}

impl SectionMapPhaseSampler {
    pub const fn begin(identity: SectionMapIdentity, at_100ns: u64) -> Option<Self> {
        if identity.token == 0 || identity.reply == 0 || identity.section == 0 {
            return None;
        }
        Some(Self {
            identity,
            began_at_100ns: at_100ns,
            observed_at_100ns: at_100ns,
            phase_started_at_100ns: at_100ns,
            phase: SectionMapPhase::Capture,
            durations: [0; 13],
            reply_entered: false,
            acknowledged: false,
        })
    }

    const fn phase_index(phase: SectionMapPhase) -> usize {
        match phase {
            SectionMapPhase::Capture => 0,
            SectionMapPhase::PageVisit => 1,
            SectionMapPhase::PendingReadWait => 2,
            SectionMapPhase::Prepare => 3,
            SectionMapPhase::Tables => 4,
            SectionMapPhase::Query => 5,
            SectionMapPhase::FramePublication => 6,
            SectionMapPhase::PreparedFrameMap => 7,
            SectionMapPhase::Reply => 8,
            SectionMapPhase::ReplyAckWait => 9,
            SectionMapPhase::Unattributed => 10,
            SectionMapPhase::PendingQueryWait => 11,
            SectionMapPhase::ViewPublication => 12,
        }
    }

    fn close_phase(&mut self, at_100ns: u64) -> bool {
        let Some(delta) = at_100ns.checked_sub(self.phase_started_at_100ns) else {
            return false;
        };
        let bucket = &mut self.durations[Self::phase_index(self.phase)];
        let Some(total) = bucket.checked_add(delta) else { return false };
        *bucket = total;
        true
    }

    /// Move to another interval at a guest monotonic timestamp. The caller
    /// marks `Unattributed` before yielding control between redrive turns.
    pub fn enter(&mut self, identity: SectionMapIdentity, phase: SectionMapPhase,
        at_100ns: u64) -> bool {
        if self.acknowledged || self.identity != identity
            || at_100ns < self.observed_at_100ns
            || phase == SectionMapPhase::Capture
        { return false; }
        if phase != self.phase {
            if !self.close_phase(at_100ns) { return false; }
            self.phase = phase;
            self.phase_started_at_100ns = at_100ns;
        }
        if phase == SectionMapPhase::Reply {
            self.reply_entered = true;
        }
        self.observed_at_100ns = at_100ns;
        true
    }

    /// Only the same Reply owner in its ACK-wait phase can seal a sample.
    pub fn acknowledge(&mut self, identity: SectionMapIdentity, at_100ns: u64) -> bool {
        if self.acknowledged || !self.reply_entered || self.identity != identity
            || self.phase != SectionMapPhase::ReplyAckWait
            || at_100ns < self.observed_at_100ns
            || !self.close_phase(at_100ns)
        { return false; }
        self.observed_at_100ns = at_100ns;
        self.acknowledged = true;
        true
    }

    pub fn sample(&self) -> Option<SectionMapSample> {
        self.acknowledged.then_some(SectionMapSample {
            identity: self.identity,
            capture_100ns: self.durations[0],
            page_visit_100ns: self.durations[1],
            pending_read_wait_100ns: self.durations[2],
            pending_query_wait_100ns: self.durations[11],
            prepare_100ns: self.durations[3],
            tables_100ns: self.durations[4],
            query_100ns: self.durations[5],
            frame_publication_100ns: self.durations[6],
            view_publication_100ns: self.durations[12],
            prepared_frame_map_100ns: self.durations[7],
            reply_100ns: self.durations[8],
            reply_ack_wait_100ns: self.durations[9],
            unattributed_100ns: self.durations[10],
            total_100ns: self.observed_at_100ns - self.began_at_100ns,
        })
    }
}
