//! One physical GUI Reply after its owner has restored the exact shared page.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    WaitingForPage,
    Entered,
    Quarantined,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GuiCopyoutReplyGate {
    phase: Phase,
}

impl GuiCopyoutReplyGate {
    pub const fn new() -> Self {
        Self { phase: Phase::WaitingForPage }
    }

    pub const fn entered(self) -> bool { matches!(self.phase, Phase::Entered) }
    pub const fn quarantined(self) -> bool { matches!(self.phase, Phase::Quarantined) }

    /// A refused page lease has no Reply effect; only this phase may retry page admission.
    pub const fn page_refused(self) -> bool {
        matches!(self.phase, Phase::WaitingForPage)
    }

    /// Called immediately before the native Reply. Once entered, no refusal can replay it.
    pub fn begin_reply(&mut self) -> bool {
        if !matches!(self.phase, Phase::WaitingForPage) { return false; }
        self.phase = Phase::Entered;
        true
    }

    /// A real acknowledged receive may yield another, distinct GUI packet and Reply.
    pub fn advance_after_ack(&mut self) -> bool {
        if !matches!(self.phase, Phase::Entered) { return false; }
        self.phase = Phase::WaitingForPage;
        true
    }

    pub fn quarantine(&mut self) { self.phase = Phase::Quarantined; }
}

impl Default for GuiCopyoutReplyGate {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::GuiCopyoutReplyGate;

    #[test]
    fn page_refusal_keeps_original_reply_and_entered_reply_is_one_shot() {
        let mut gate = GuiCopyoutReplyGate::new();
        assert!(gate.page_refused());
        assert!(gate.page_refused());
        assert!(gate.begin_reply());
        assert!(gate.entered());
        assert!(!gate.page_refused());
        assert!(!gate.begin_reply());
        assert!(gate.advance_after_ack());
        assert!(gate.begin_reply());
        gate.quarantine();
        assert!(gate.quarantined());
        assert!(!gate.begin_reply());
        assert!(!gate.advance_after_ack());
    }
}
