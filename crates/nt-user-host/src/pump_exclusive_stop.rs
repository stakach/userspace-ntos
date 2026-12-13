//! The receive handoff and provider wait Call are alternative exits from one pump segment.
//! Their payloads must never coexist in a returned pump owner.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PumpExclusiveStop<R, P> {
    None,
    Receive(R),
    ProviderWait(P),
}

impl<R: Copy, P: Copy> PumpExclusiveStop<R, P> {
    pub fn receive(&self) -> Option<R> {
        match self {
            Self::Receive(receive) => Some(*receive),
            Self::None | Self::ProviderWait(_) => None,
        }
    }

    pub fn provider_wait(&self) -> Option<P> {
        match self {
            Self::ProviderWait(request) => Some(*request),
            Self::None | Self::Receive(_) => None,
        }
    }

    pub fn clear_provider_wait(self) -> Self {
        match self {
            Self::ProviderWait(_) => Self::None,
            other => other,
        }
    }
}
