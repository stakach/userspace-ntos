//! When an empty port is worth asking again.
//!
//! Only a request that the root sends can put a message into a port of the port service. So a
//! receive that found its port empty would find it empty again until another request was sent.
//! Such a receive is a request too, but it changes nothing: if it counted, two waiting receives
//! would each give the other a reason to ask, on every pass of the service loop.

/// The requests that may have changed a port. Kept with the ring that carries them.
#[derive(Clone, Copy, Debug, Default)]
pub struct PortTraffic {
    sent: u64,
    without_effect: u64,
}

impl PortTraffic {
    pub const fn new() -> Self {
        Self { sent: 0, without_effect: 0 }
    }

    pub fn note_sent(&mut self) {
        self.sent += 1;
    }

    /// Moves whenever a port may have changed.
    fn position(self) -> u64 {
        self.sent - self.without_effect
    }
}

/// What one waiting receive knows about its port.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortProbe {
    asked_at: Option<u64>,
    empty_at: Option<u64>,
}

impl PortProbe {
    pub const fn new() -> Self {
        Self { asked_at: None, empty_at: None }
    }

    /// Call right before the receive is sent.
    pub fn ask(&mut self, traffic: &PortTraffic) {
        *self = Self { asked_at: Some(traffic.position()), empty_at: None };
    }

    /// The receive asked for last, which was sent and did nothing else, found the port empty.
    /// Its answer may be late: what was sent after the question stays a reason to ask again.
    pub fn found_empty(&mut self, traffic: &mut PortTraffic) {
        if let Some(asked_at) = self.asked_at.take() {
            traffic.without_effect += 1;
            self.empty_at = Some(asked_at);
        }
    }

    pub fn still_empty(&self, traffic: &PortTraffic) -> bool {
        self.empty_at == Some(traffic.position())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn poll(probe: &mut PortProbe, traffic: &mut PortTraffic) {
        probe.ask(traffic);
        traffic.note_sent();
        probe.found_empty(traffic);
    }

    #[test]
    fn waiting_receives_do_not_wake_each_other() {
        let mut traffic = PortTraffic::new();
        let mut probes = [PortProbe::new(); 3];
        assert!(probes.iter().all(|probe| !probe.still_empty(&traffic)), "nobody asked yet");
        for probe in &mut probes {
            poll(probe, &mut traffic);
        }
        assert!(probes.iter().all(|probe| probe.still_empty(&traffic)));
        traffic.note_sent();
        assert!(probes.iter().all(|probe| !probe.still_empty(&traffic)), "a message may be there");
        poll(&mut probes[1], &mut traffic);
        assert_eq!(probes.map(|probe| probe.still_empty(&traffic)), [false, true, false]);
    }

    #[test]
    fn a_late_answer_says_nothing_about_later_requests() {
        let mut traffic = PortTraffic::new();
        let mut probe = PortProbe::new();
        probe.ask(&traffic);
        traffic.note_sent();
        assert!(!probe.still_empty(&traffic), "no answer yet");
        traffic.note_sent();
        probe.found_empty(&mut traffic);
        assert!(!probe.still_empty(&traffic));
        // An answer to no question changes nothing.
        let before = traffic.position();
        probe.found_empty(&mut traffic);
        assert_eq!(traffic.position(), before);
    }
}
