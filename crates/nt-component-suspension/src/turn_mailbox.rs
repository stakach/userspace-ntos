//! The handoff between a parked root turn and root (#382 step 2c).
//!
//! A pool member runs only on the scheduling context root lends it through its private Call, and
//! root stays blocked until the member answers. That strict handoff lets the two share one cell
//! per member: the member posts its request (the receive it parks on), then answers root's
//! Call; root takes the request, does the work, posts the response, then Calls the member again;
//! the member takes it. The private Call carries only the nonce and label. Every step names the
//! turn's nonce, and a refusal changes nothing, so a stale or replayed step cannot consume
//! another turn's request or response.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TurnMailboxError {
    /// The cell is not in the phase this step follows.
    WrongPhase,
    /// The cell holds another turn's request or response.
    WrongNonce,
}

/// Where the cell is in one request and response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TurnMailboxPhase {
    Empty,
    /// The member posted a request; root has not taken it.
    Requested(u64),
    /// Root took the request and owes its response.
    Serving(u64),
    /// Root posted the response; the member has not taken it. It stays here, never reposted,
    /// across an uncertain resume.
    Answered(u64),
}

pub struct TurnMailbox<Request, Response> {
    phase: TurnMailboxPhase,
    request: Option<Request>,
    response: Option<Response>,
}

impl<Request, Response> TurnMailbox<Request, Response> {
    pub const fn new() -> Self {
        Self {
            phase: TurnMailboxPhase::Empty,
            request: None,
            response: None,
        }
    }

    pub const fn phase(&self) -> TurnMailboxPhase {
        self.phase
    }

    /// The member: post this turn's request before it answers root's Call.
    pub fn post_request(
        &mut self,
        nonce: u64,
        request: Request,
    ) -> Result<(), (TurnMailboxError, Request)> {
        if self.phase != TurnMailboxPhase::Empty {
            return Err((TurnMailboxError::WrongPhase, request));
        }
        self.request = Some(request);
        self.phase = TurnMailboxPhase::Requested(nonce);
        Ok(())
    }

    /// Check that the cell is in `expected`'s phase for exactly this turn.
    fn at(
        &self,
        expected: fn(u64) -> TurnMailboxPhase,
        nonce: u64,
    ) -> Result<(), TurnMailboxError> {
        match self.phase {
            phase if phase == expected(nonce) => Ok(()),
            TurnMailboxPhase::Requested(other)
            | TurnMailboxPhase::Serving(other)
            | TurnMailboxPhase::Answered(other)
                if expected(other) == self.phase =>
            {
                Err(TurnMailboxError::WrongNonce)
            }
            _ => Err(TurnMailboxError::WrongPhase),
        }
    }

    /// Root: take the request of the turn whose park it accepted.
    pub fn take_request(&mut self, nonce: u64) -> Result<Request, TurnMailboxError> {
        self.at(TurnMailboxPhase::Requested, nonce)?;
        let request = self.request.take().ok_or(TurnMailboxError::WrongPhase)?;
        self.phase = TurnMailboxPhase::Serving(nonce);
        Ok(request)
    }

    /// Root: post the response to the request it took, before it resumes the member.
    pub fn post_response(
        &mut self,
        nonce: u64,
        response: Response,
    ) -> Result<(), (TurnMailboxError, Response)> {
        if let Err(error) = self.at(TurnMailboxPhase::Serving, nonce) {
            return Err((error, response));
        }
        self.response = Some(response);
        self.phase = TurnMailboxPhase::Answered(nonce);
        Ok(())
    }

    /// The member: take the response once root resumed it.
    pub fn take_response(&mut self, nonce: u64) -> Result<Response, TurnMailboxError> {
        self.at(TurnMailboxPhase::Answered, nonce)?;
        let response = self.response.take().ok_or(TurnMailboxError::WrongPhase)?;
        self.phase = TurnMailboxPhase::Empty;
        Ok(response)
    }
}

impl<Request, Response> Default for TurnMailbox<Request, Response> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use TurnMailboxError::{WrongNonce, WrongPhase};
    use TurnMailboxPhase::*;

    type Mailbox = TurnMailbox<&'static str, u32>;

    #[test]
    fn one_request_and_response_round_trip_in_order() {
        let mut mailbox = Mailbox::new();
        mailbox.post_request(7, "receive").unwrap();
        assert_eq!(mailbox.phase(), Requested(7));
        assert_eq!(mailbox.take_request(7), Ok("receive"));
        assert_eq!(mailbox.phase(), Serving(7));
        mailbox.post_response(7, 42).unwrap();
        assert_eq!(mailbox.phase(), Answered(7));
        assert_eq!(mailbox.take_response(7), Ok(42));
        assert_eq!(mailbox.phase(), Empty);
        // The next turn step reuses the cell.
        mailbox.post_request(8, "again").unwrap();
        assert_eq!(mailbox.phase(), Requested(8));
    }

    #[test]
    fn another_turns_nonce_changes_nothing() {
        let mut mailbox = Mailbox::new();
        mailbox.post_request(7, "receive").unwrap();
        assert_eq!(mailbox.take_request(6), Err(WrongNonce));
        assert_eq!(mailbox.phase(), Requested(7));
        mailbox.take_request(7).unwrap();
        assert_eq!(mailbox.post_response(8, 1), Err((WrongNonce, 1)));
        assert_eq!(mailbox.phase(), Serving(7));
        mailbox.post_response(7, 2).unwrap();
        assert_eq!(mailbox.take_response(8), Err(WrongNonce));
        assert_eq!(mailbox.phase(), Answered(7));
        assert_eq!(mailbox.take_response(7), Ok(2));
    }

    #[test]
    fn steps_out_of_order_are_refused_and_nothing_is_taken_twice() {
        let mut mailbox = Mailbox::new();
        assert_eq!(mailbox.take_request(7), Err(WrongPhase));
        assert_eq!(mailbox.post_response(7, 1), Err((WrongPhase, 1)));
        assert_eq!(mailbox.take_response(7), Err(WrongPhase));
        mailbox.post_request(7, "receive").unwrap();
        // A second request cannot replace an untaken one.
        assert_eq!(mailbox.post_request(7, "other"), Err((WrongPhase, "other")));
        assert_eq!(mailbox.post_response(7, 1), Err((WrongPhase, 1)));
        mailbox.take_request(7).unwrap();
        assert_eq!(mailbox.take_request(7), Err(WrongPhase));
        mailbox.post_response(7, 3).unwrap();
        // A response is never reposted, even if root's resume of the member was uncertain.
        assert_eq!(mailbox.post_response(7, 4), Err((WrongPhase, 4)));
        assert_eq!(mailbox.post_request(9, "next"), Err((WrongPhase, "next")));
        assert_eq!(mailbox.take_response(7), Ok(3));
        assert_eq!(mailbox.take_response(7), Err(WrongPhase));
    }
}
