use super::*;

impl<M> IngressReplyPool<M> {
    /// Room for one more Reply than the pool owns now. A caller asks for it before it creates
    /// the native object, so that [`Self::grow`] cannot refuse for lack of memory.
    pub fn reserve_growth(&mut self) -> Result<(), ReplyPoolError<Infallible>> {
        let additional = self
            .capacity
            .checked_add(1)
            .ok_or(ReplyPoolError::NoCapacity)?
            - self.entries.len();
        self.entries
            .try_reserve(additional)
            .map_err(|_| ReplyPoolError::NoCapacity)
    }

    /// Add a Reply that no pool has owned before, and the capacity for it. The number of Replies
    /// in use at one time is the number of lanes plus the number of waiting callers, and only
    /// the system's load bounds that. A refusal leaves the Reply in `pending`.
    pub fn grow<C, R, T, E>(
        &mut self,
        pending: &mut Option<ComponentIngress<M>>,
        receiver: &IngressReceiver<M>,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        query: impl FnOnce(u64) -> Result<ReplyBindingObservation, E>,
    ) -> Result<(), ReplyPoolError<E>> {
        self.reserve_growth()
            .map_err(|_| ReplyPoolError::NoCapacity)?;
        self.capacity += 1;
        self.insert_pending(pending, receiver, lanes, query)
            .inspect_err(|_| self.capacity -= 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Lanes = ComponentSuspensionLanes<(), (), ()>;

    fn free(_: u64) -> Result<ReplyBindingObservation, u8> {
        Ok(ReplyBindingObservation::Free)
    }

    fn spare(reply: u64) -> Option<ComponentIngress<u64>> {
        Some(ComponentIngress::new(20, reply).unwrap())
    }

    /// #1222: every waiting caller keeps one Reply, so more callers than Replies left the root
    /// with a Call it could not keep.
    #[test]
    fn an_empty_pool_grows_and_takes_every_reply_back() {
        let lanes = Lanes::new(1, 2);
        let receiver = IngressReceiver::new(20, 30, 2).unwrap();
        let mut pool = IngressReplyPool::new(20, 1).unwrap();
        pool.insert_pending(&mut spare(40), &receiver, &lanes, free)
            .unwrap();
        let mut first = Some(pool.take_initial_reply(&receiver, &lanes, free).unwrap());
        assert!(pool.is_empty());
        let mut added = spare(41);
        pool.grow(&mut added, &receiver, &lanes, free).unwrap();
        assert!(added.is_none());
        assert_eq!((pool.len(), pool.capacity()), (1, 2));
        pool.insert_pending(&mut first, &receiver, &lanes, free)
            .unwrap();
        assert_eq!((pool.len(), pool.capacity()), (2, 2));
        assert_eq!(
            pool.insert_pending(&mut spare(42), &receiver, &lanes, free),
            Err(ReplyPoolError::NoCapacity)
        );
    }

    #[test]
    fn a_refused_reply_adds_no_capacity_and_stays_with_its_owner() {
        let lanes = Lanes::new(1, 2);
        let receiver = IngressReceiver::new(20, 30, 2).unwrap();
        let mut pool = IngressReplyPool::new(20, 1).unwrap();
        let mut current = spare(30);
        assert_eq!(
            pool.grow(&mut current, &receiver, &lanes, free),
            Err(ReplyPoolError::ReplyInUse)
        );
        let mut busy = spare(41);
        assert_eq!(
            pool.grow(&mut busy, &receiver, &lanes, |_| Ok::<_, u8>(
                ReplyBindingObservation::BoundToTarget
            )),
            Err(ReplyPoolError::NotFree)
        );
        assert!(current.is_some() && busy.is_some());
        assert_eq!((pool.len(), pool.capacity()), (0, 1));
    }
}
