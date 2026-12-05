//! The Start-menu File census classifies observations by the original binding
//! and admission. A reused numeric Reply is never evidence for an old Call.

use crate::hosted_reply_owner_classification::{
    classify_exact_hosted_reply_owner, HostedReplyOwnerCandidate, HostedReplyOwnerClass,
    HostedReplyOwnerPhase,
};
use crate::process_identity::{ProcessGeneration, ProcessIdentity};
use crate::root_handoff_readmission::HandoffKey;
use crate::thread_binding::ThreadBinding;
use nt_component_suspension::{
    ComponentIngress, ComponentSuspensionLanes, ExternalIngress, IngressReceiveDisposition,
    IngressReceiver, IngressReplyPool, ReplyBindingObservation,
};

fn binding() -> ThreadBinding<u8> {
    ThreadBinding {
        pi: 7,
        process: ProcessIdentity {
            pid: 304,
            generation: ProcessGeneration::Hosted(2),
        },
        tid: 312,
        badge: 614,
        role: 0,
        tcb: 10,
        reservations: None,
    }
}

fn spare_free(_: u64) -> Result<ReplyBindingObservation, u8> {
    Ok(ReplyBindingObservation::Free)
}

fn bound(_: u64, _: u64) -> Result<ReplyBindingObservation, u8> {
    Ok(ReplyBindingObservation::BoundToTarget)
}

struct Held {
    _receiver: IngressReceiver<u64>,
    call: ExternalIngress<u64>,
}

impl Held {
    fn new(reply: u64) -> Self {
        let lanes = ComponentSuspensionLanes::<(), (), ()>::new(1, 1);
        let mut receiver = IngressReceiver::new(20, reply, 1).unwrap();
        let mut pool = IngressReplyPool::new(20, 1).unwrap();
        pool.insert(
            ComponentIngress::new(20, reply + 1).unwrap(),
            &receiver,
            &lanes,
            spare_free,
        )
        .ok()
        .unwrap();
        receiver.begin_receive(&lanes).unwrap();
        receiver.capture(191).ok().unwrap();
        receiver
            .resolve(IngressReceiveDisposition::Call)
            .ok()
            .unwrap();
        let call = pool
            .retain_external(&mut receiver, &lanes, 10, spare_free, bound)
            .unwrap();
        Self {
            _receiver: receiver,
            call,
        }
    }

    fn key(&self) -> HandoffKey<u8> {
        HandoffKey::new(binding(), self.call.admission_key()).unwrap()
    }
}

#[test]
fn recycled_call_is_distinguished_from_later_admission_on_the_same_reply() {
    let old = Held::new(127);
    let new = Held::new(127);
    let old_key = old.key();
    let new_key = new.key();
    assert_eq!(old_key.admission().reply(), new_key.admission().reply());
    assert_ne!(old_key.admission(), new_key.admission());

    let rows = [
        HostedReplyOwnerCandidate::new(old_key, HostedReplyOwnerPhase::Recycled),
        HostedReplyOwnerCandidate::new(new_key, HostedReplyOwnerPhase::Retained),
    ];
    assert_eq!(
        classify_exact_hosted_reply_owner(old_key, rows),
        HostedReplyOwnerClass::Recycled,
        "the old admission's completed Call must not look live or unknown because its cap was reused",
    );
    assert_eq!(
        classify_exact_hosted_reply_owner(new_key, rows),
        HostedReplyOwnerClass::Retained,
    );
}

#[test]
fn release_and_changed_binding_are_classified_by_exact_key() {
    let held = Held::new(137);
    let key = held.key();
    let rows = [HostedReplyOwnerCandidate::new(
        key,
        HostedReplyOwnerPhase::Released,
    )];
    assert_eq!(
        classify_exact_hosted_reply_owner(key, rows),
        HostedReplyOwnerClass::Released,
    );

    let mut different_binding = binding();
    different_binding.process.generation = ProcessGeneration::Hosted(3);
    let different_key = HandoffKey::new(different_binding, key.admission()).unwrap();
    assert_eq!(
        classify_exact_hosted_reply_owner(different_key, rows),
        HostedReplyOwnerClass::Absent,
        "a matching numeric Reply and admission under another process generation grants no match",
    );
}

#[test]
fn duplicate_exact_rows_and_retired_rows_cannot_claim_a_live_owner() {
    let held = Held::new(147);
    let key = held.key();
    let rows = [
        HostedReplyOwnerCandidate::new(key, HostedReplyOwnerPhase::Retained),
        HostedReplyOwnerCandidate::new(key, HostedReplyOwnerPhase::Recycled),
    ];
    assert_eq!(
        classify_exact_hosted_reply_owner(key, rows),
        HostedReplyOwnerClass::Duplicate,
        "two rows with one exact admission are ambiguous even if one appears retained",
    );
    assert_eq!(
        classify_exact_hosted_reply_owner(key, []),
        HostedReplyOwnerClass::Absent,
        "a physically retired row has no authority or historical classification without a tombstone",
    );
}
