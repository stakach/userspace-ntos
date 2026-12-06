//! Read-only attribution for a provider IRP selection attempt.
//! Matching scalar observations are diagnostic evidence, never admission authority.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderSelectionSource {
    pub route: u64,
    pub domain: u64,
    pub domain_generation: u64,
    pub lane: u64,
    pub lane_generation: u64,
    pub executor: u64,
    pub dispatch: u64,
    pub reply: u64,
    pub pml4: u64,
    pub shared: u64,
}

impl ProviderSelectionSource {
    fn complete(self) -> bool {
        self.route != 0
            && self.domain != 0
            && self.domain_generation != 0
            && self.lane_generation != 0
            && self.executor != 0
            && self.dispatch != 0
            && self.reply != 0
            && self.pml4 != 0
            && self.shared != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedStartCandidate {
    pub ticket: u64,
    pub irp: u64,
    pub physical: Option<ProviderSelectionSource>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedStartCandidates {
    pub count: u64,
    pub first: Option<RetainedStartCandidate>,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartSelectionUnknown {
    SourceUnavailable,
    SourceIncomplete,
    NoRetainedParent,
    DuplicateParent,
    ParentIncomplete,
    RouteChanged,
    GenerationChanged,
    ExecutorChanged,
    DispatchChanged,
    ReplyChanged,
    MappingChanged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartSelectionAttribution {
    Consistent {
        ticket: u64,
        irp: u64,
        dispatch: u64,
        reply: u64,
    },
    Unknown(StartSelectionUnknown),
}

/// Classify only one retained START with a complete physical source matching
/// the current primary. A route badge or a Busy refusal alone never identifies
/// which owner blocked selection.
pub fn classify_start_selection(
    current: Option<ProviderSelectionSource>,
    candidates: RetainedStartCandidates,
) -> StartSelectionAttribution {
    use StartSelectionAttribution::{Consistent, Unknown};
    use StartSelectionUnknown as U;
    let Some(current) = current else {
        return Unknown(U::SourceUnavailable);
    };
    if !current.complete() {
        return Unknown(U::SourceIncomplete);
    }
    if candidates.count == 0 {
        return Unknown(U::NoRetainedParent);
    }
    if candidates.count != 1 {
        return Unknown(U::DuplicateParent);
    }
    let Some(candidate) = candidates.first else {
        return Unknown(U::ParentIncomplete);
    };
    let Some(physical) = candidate.physical else {
        return Unknown(U::ParentIncomplete);
    };
    if candidate.ticket == 0 || candidate.irp == 0 || !physical.complete() {
        return Unknown(U::ParentIncomplete);
    }
    if physical.route != current.route
        || physical.domain != current.domain
        || physical.lane != current.lane
    {
        return Unknown(U::RouteChanged);
    }
    if physical.domain_generation != current.domain_generation
        || physical.lane_generation != current.lane_generation
    {
        return Unknown(U::GenerationChanged);
    }
    if physical.executor != current.executor {
        return Unknown(U::ExecutorChanged);
    }
    if physical.dispatch != current.dispatch {
        return Unknown(U::DispatchChanged);
    }
    if physical.reply != current.reply {
        return Unknown(U::ReplyChanged);
    }
    if physical.pml4 != current.pml4 || physical.shared != current.shared {
        return Unknown(U::MappingChanged);
    }
    Consistent {
        ticket: candidate.ticket,
        irp: candidate.irp,
        dispatch: current.dispatch,
        reply: current.reply,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> ProviderSelectionSource {
        ProviderSelectionSource {
            route: 0x101,
            domain: 9,
            domain_generation: 3,
            lane: 14,
            lane_generation: 2,
            executor: 0x500,
            dispatch: 1706,
            reply: 0x735,
            pml4: 0xa000,
            shared: 0xb000,
        }
    }
    fn candidates() -> RetainedStartCandidates {
        RetainedStartCandidates {
            count: 1,
            first: Some(RetainedStartCandidate {
                ticket: 16,
                irp: 77,
                physical: Some(source()),
            }),
        }
    }

    #[test]
    fn only_unique_exact_physical_start_is_consistent() {
        assert_eq!(
            classify_start_selection(Some(source()), candidates()),
            StartSelectionAttribution::Consistent {
                ticket: 16,
                irp: 77,
                dispatch: 1706,
                reply: 0x735
            }
        );
        assert_eq!(
            classify_start_selection(
                Some(source()),
                RetainedStartCandidates {
                    count: 0,
                    first: None
                }
            ),
            StartSelectionAttribution::Unknown(StartSelectionUnknown::NoRetainedParent)
        );
        let mut duplicate = candidates();
        duplicate.count = 2;
        assert_eq!(
            classify_start_selection(Some(source()), duplicate),
            StartSelectionAttribution::Unknown(StartSelectionUnknown::DuplicateParent)
        );
    }

    #[test]
    fn changed_physical_identity_is_unknown() {
        let cases: [(fn(&mut ProviderSelectionSource), StartSelectionUnknown); 6] = [
            (
                |s: &mut ProviderSelectionSource| s.route += 1,
                StartSelectionUnknown::RouteChanged,
            ),
            (
                |s: &mut ProviderSelectionSource| s.domain_generation += 1,
                StartSelectionUnknown::GenerationChanged,
            ),
            (
                |s: &mut ProviderSelectionSource| s.executor += 1,
                StartSelectionUnknown::ExecutorChanged,
            ),
            (
                |s: &mut ProviderSelectionSource| s.dispatch += 1,
                StartSelectionUnknown::DispatchChanged,
            ),
            (
                |s: &mut ProviderSelectionSource| s.reply += 1,
                StartSelectionUnknown::ReplyChanged,
            ),
            (
                |s: &mut ProviderSelectionSource| s.shared += 1,
                StartSelectionUnknown::MappingChanged,
            ),
        ];
        for (change, reason) in cases {
            let mut candidate = candidates();
            change(candidate.first.as_mut().unwrap().physical.as_mut().unwrap());
            assert_eq!(
                classify_start_selection(Some(source()), candidate),
                StartSelectionAttribution::Unknown(reason)
            );
        }
    }

    #[test]
    fn missing_source_or_parent_fields_stay_unknown() {
        assert_eq!(
            classify_start_selection(None, candidates()),
            StartSelectionAttribution::Unknown(StartSelectionUnknown::SourceUnavailable)
        );
        let mut incomplete = candidates();
        incomplete.first.as_mut().unwrap().physical = None;
        assert_eq!(
            classify_start_selection(Some(source()), incomplete),
            StartSelectionAttribution::Unknown(StartSelectionUnknown::ParentIncomplete)
        );
    }
}
