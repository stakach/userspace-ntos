//! Present/input park watch (#722 diagnostic). win32k sends every paint and software-cursor
//! update to the display provider as a present-dirty-rect control. When class input keeps
//! arriving but no present follows, the thread that presented last has parked somewhere: the
//! root heartbeat names its lane so the stall can be located. Observation only.

/// Input this long without a following present is a stall.
pub(crate) const STALL_100NS: u64 = 10_000_000;
/// Reports per boot.
pub(crate) const REPORT_LIMIT: u64 = 32;

/// The provider lane and dispatch whose present completed last. The lane's executor is read
/// from its own generation-checked binding when reported, never retained here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LastPresent {
    pub(crate) lane_index: u32,
    pub(crate) lane_generation: u64,
    pub(crate) epoch: u64,
    /// Monotonic 100ns time the present completed.
    pub(crate) at: u64,
}

/// `input_since` class records arrived in the `age` since the last present.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PresentPark {
    pub(crate) last: LastPresent,
    pub(crate) presents: u64,
    pub(crate) decoded: u64,
    pub(crate) age: u64,
    pub(crate) input_since: u64,
}

pub(crate) struct PresentParkWatch {
    last: Option<LastPresent>,
    presents: u64,
    decoded: u64,
    input_since: u64,
    reports: u64,
}

impl PresentParkWatch {
    pub(crate) const fn new() -> Self {
        Self { last: None, presents: 0, decoded: 0, input_since: 0, reports: 0 }
    }

    /// The source bridge decoded the request once, before admitting its IRP.
    pub(crate) fn present_decoded(&mut self) {
        self.decoded = self.decoded.saturating_add(1);
    }

    /// A present completed: input before it is settled.
    pub(crate) fn present(&mut self, last: LastPresent) {
        self.last = Some(last);
        self.presents = self.presents.saturating_add(1);
        self.input_since = 0;
    }

    /// A class service callback consumed `records`. Input before the first present has no
    /// presenter to name.
    pub(crate) fn input(&mut self, records: u64) {
        if self.last.is_some() {
            self.input_since = self.input_since.saturating_add(records);
        }
    }

    /// Read progress even when a present has already retired the pending input.
    pub(crate) fn progress(&self, now: u64) -> Option<PresentPark> {
        let last = self.last?;
        Some(PresentPark {
            last,
            presents: self.presents,
            decoded: self.decoded,
            age: now.saturating_sub(last.at),
            input_since: self.input_since,
        })
    }

    /// The stall to report at `now`, if input has waited at least [`STALL_100NS`] for a present.
    pub(crate) fn park(&mut self, now: u64) -> Option<PresentPark> {
        let progress = self.progress(now)?;
        if progress.input_since == 0 || progress.age < STALL_100NS || self.reports >= REPORT_LIMIT {
            return None;
        }
        self.reports += 1;
        Some(progress)
    }
}

static mut WATCH: PresentParkWatch = PresentParkWatch::new();

/// The root's watch. Only the root executor's single thread touches it.
pub(crate) unsafe fn watch() -> &'static mut PresentParkWatch {
    &mut *core::ptr::addr_of_mut!(WATCH)
}
