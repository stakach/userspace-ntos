//! Pure guest-clock timing for one exact Section MAP Call/Reply. These tests
//! deliberately do not infer completion from a terminal send or a pending read.

use nt_hosted_runtime::{
    SectionMapIdentity, SectionMapPhase, SectionMapPhaseSampler, SectionMapSample,
};

const OWNER: SectionMapIdentity = SectionMapIdentity {
    token: 0x41,
    route: 0x102,
    dispatch: 0x203,
    reply: 0x304,
    section: 0x405,
};

fn sample(sampler: &SectionMapPhaseSampler) -> SectionMapSample {
    sampler.sample().expect("exact Reply ACK completes the sample")
}

#[test]
fn ordered_exclusive_intervals_keep_pending_read_and_reply_ack_out_of_service_time() {
    let mut sampler = SectionMapPhaseSampler::begin(OWNER, 100).expect("valid exact owner");
    assert_eq!(sampler.sample(), None);
    assert!(sampler.enter(OWNER, SectionMapPhase::PageVisit, 110));
    assert!(sampler.enter(OWNER, SectionMapPhase::PendingReadWait, 130));
    assert!(sampler.enter(OWNER, SectionMapPhase::PageVisit, 180));
    assert!(sampler.enter(OWNER, SectionMapPhase::Prepare, 200));
    assert!(sampler.enter(OWNER, SectionMapPhase::Tables, 210));
    assert!(sampler.enter(OWNER, SectionMapPhase::Query, 220));
    assert!(sampler.enter(OWNER, SectionMapPhase::Reply, 230));
    assert!(sampler.enter(OWNER, SectionMapPhase::ReplyAckWait, 240));
    assert_eq!(sampler.sample(), None, "a sent Reply is not an acknowledged Reply");
    assert!(sampler.acknowledge(OWNER, 270));

    let result = sample(&sampler);
    assert_eq!(result.identity, OWNER);
    assert_eq!(result.capture_100ns, 10);
    assert_eq!(result.page_visit_100ns, 40);
    assert_eq!(result.pending_read_wait_100ns, 50);
    assert_eq!(result.prepare_100ns, 10);
    assert_eq!(result.tables_100ns, 10);
    assert_eq!(result.query_100ns, 10);
    assert_eq!(result.reply_100ns, 10);
    assert_eq!(result.reply_ack_wait_100ns, 30);
    assert_eq!(result.unattributed_100ns, 0);
    assert_eq!(result.total_100ns, 170);
    assert_eq!(result.capture_100ns + result.page_visit_100ns
        + result.pending_read_wait_100ns + result.prepare_100ns
        + result.tables_100ns + result.query_100ns
        + result.frame_publication_100ns + result.prepared_frame_map_100ns
        + result.reply_100ns + result.reply_ack_wait_100ns
        + result.unattributed_100ns, result.total_100ns,
        "each interval belongs to exactly one phase");
}

#[test]
fn repeated_page_visits_and_retries_accumulate_elapsed_time_once() {
    let mut sampler = SectionMapPhaseSampler::begin(OWNER, 0).unwrap();
    assert!(sampler.enter(OWNER, SectionMapPhase::PageVisit, 10));
    assert!(sampler.enter(OWNER, SectionMapPhase::PageVisit, 12));
    assert!(sampler.enter(OWNER, SectionMapPhase::PageVisit, 18));
    assert!(sampler.enter(OWNER, SectionMapPhase::PendingReadWait, 20));
    assert!(sampler.enter(OWNER, SectionMapPhase::PendingReadWait, 35));
    assert!(sampler.enter(OWNER, SectionMapPhase::PageVisit, 50));
    assert!(sampler.enter(OWNER, SectionMapPhase::FramePublication, 60));
    assert!(sampler.enter(OWNER, SectionMapPhase::PageVisit, 70));
    assert!(sampler.enter(OWNER, SectionMapPhase::PreparedFrameMap, 80));
    assert!(sampler.enter(OWNER, SectionMapPhase::Reply, 100));
    assert!(sampler.enter(OWNER, SectionMapPhase::ReplyAckWait, 100));
    assert!(sampler.acknowledge(OWNER, 105));

    let result = sample(&sampler);
    assert_eq!(result.page_visit_100ns, 30, "10 + 10 + 10, without duplicate redrive charge");
    assert_eq!(result.pending_read_wait_100ns, 30);
    assert_eq!(result.frame_publication_100ns, 10);
    assert_eq!(result.prepared_frame_map_100ns, 20);
    assert_eq!(result.total_100ns, 105);
}

#[test]
fn retrograde_guest_time_and_wrong_owner_leave_the_active_interval_unchanged() {
    let mut sampler = SectionMapPhaseSampler::begin(OWNER, 100).unwrap();
    assert!(sampler.enter(OWNER, SectionMapPhase::PageVisit, 110));
    for wrong in [
        SectionMapIdentity { token: OWNER.token + 1, ..OWNER },
        SectionMapIdentity { route: OWNER.route + 1, ..OWNER },
        SectionMapIdentity { dispatch: OWNER.dispatch + 1, ..OWNER },
        SectionMapIdentity { reply: OWNER.reply + 1, ..OWNER },
        SectionMapIdentity { section: OWNER.section + 1, ..OWNER },
    ] {
        assert!(!sampler.enter(wrong, SectionMapPhase::Tables, 150));
        assert!(!sampler.acknowledge(wrong, 150));
    }
    assert!(!sampler.enter(OWNER, SectionMapPhase::Tables, 109));
    assert!(!sampler.acknowledge(OWNER, 109));
    assert_eq!(sampler.sample(), None);
    assert!(sampler.enter(OWNER, SectionMapPhase::Tables, 130));
    assert!(sampler.enter(OWNER, SectionMapPhase::Reply, 150));
    assert!(sampler.enter(OWNER, SectionMapPhase::ReplyAckWait, 150));
    assert!(sampler.acknowledge(OWNER, 160));
    let result = sample(&sampler);
    assert_eq!(result.page_visit_100ns, 20);
    assert_eq!(result.tables_100ns, 20);
    assert_eq!(result.total_100ns, 60);
}

#[test]
fn only_exact_ack_after_reply_entry_can_publish_success_once() {
    let mut sampler = SectionMapPhaseSampler::begin(OWNER, 10).unwrap();
    assert!(!sampler.acknowledge(OWNER, 11), "capture is not completion");
    assert!(sampler.enter(OWNER, SectionMapPhase::Prepare, 20));
    assert!(!sampler.acknowledge(OWNER, 25), "service return is not Reply ACK");
    assert!(sampler.enter(OWNER, SectionMapPhase::Reply, 30));
    assert!(sampler.enter(OWNER, SectionMapPhase::ReplyAckWait, 30));
    assert!(!sampler.acknowledge(SectionMapIdentity { reply: OWNER.reply + 1, ..OWNER }, 40));
    assert_eq!(sampler.sample(), None);
    assert!(sampler.acknowledge(OWNER, 50));
    assert!(!sampler.acknowledge(OWNER, 60), "duplicate ACK cannot add time or a sample");
    assert!(!sampler.enter(OWNER, SectionMapPhase::Prepare, 60));
    assert_eq!(sample(&sampler).reply_ack_wait_100ns, 20);
    assert_eq!(sample(&sampler).total_100ns, 40);
}

#[test]
fn ack_wait_without_explicit_reply_entry_cannot_seal_a_map() {
    let mut skipped_reply = SectionMapPhaseSampler::begin(OWNER, 10).unwrap();
    let _ = skipped_reply.enter(OWNER, SectionMapPhase::ReplyAckWait, 20);
    assert!(!skipped_reply.acknowledge(OWNER, 30),
        "a Reply ACK interval cannot prove that the Reply was entered");
    assert_eq!(skipped_reply.sample(), None);

    let mut sampler = SectionMapPhaseSampler::begin(OWNER, 10).unwrap();
    assert!(sampler.enter(OWNER, SectionMapPhase::Reply, 40));
    assert!(sampler.enter(OWNER, SectionMapPhase::ReplyAckWait, 50));
    assert!(sampler.acknowledge(OWNER, 60));
    assert_eq!(sample(&sampler).reply_ack_wait_100ns, 10);
}

#[test]
fn redrive_scheduling_gap_is_unattributed_and_never_inflates_service() {
    let mut sampler = SectionMapPhaseSampler::begin(OWNER, 0).unwrap();
    assert!(sampler.enter(OWNER, SectionMapPhase::PageVisit, 10));
    assert!(sampler.enter(OWNER, SectionMapPhase::Prepare, 20));
    assert!(sampler.enter(OWNER, SectionMapPhase::Unattributed, 35));
    assert!(sampler.enter(OWNER, SectionMapPhase::Tables, 70));
    assert!(sampler.enter(OWNER, SectionMapPhase::Reply, 90));
    assert!(sampler.enter(OWNER, SectionMapPhase::ReplyAckWait, 95));
    assert!(sampler.acknowledge(OWNER, 100));
    let result = sample(&sampler);
    assert_eq!(result.prepare_100ns, 15);
    assert_eq!(result.tables_100ns, 20);
    assert_eq!(result.reply_100ns, 5);
    assert_eq!(result.unattributed_100ns, 35);
    assert_eq!(result.reply_ack_wait_100ns, 5);
    assert_eq!(result.total_100ns, 100);
    assert!(result.prepare_100ns + result.tables_100ns + result.reply_100ns
        + result.pending_read_wait_100ns + result.reply_ack_wait_100ns < result.total_100ns);
}

#[test]
fn query_wait_and_view_publication_have_exclusive_intervals() {
    let mut sampler = SectionMapPhaseSampler::begin(OWNER, 0).unwrap();
    assert!(sampler.enter(OWNER, SectionMapPhase::Unattributed, 1));
    assert!(sampler.enter(OWNER, SectionMapPhase::Prepare, 10));
    assert!(sampler.enter(OWNER, SectionMapPhase::Query, 20));
    assert!(sampler.enter(OWNER, SectionMapPhase::PendingQueryWait, 30));
    assert!(sampler.enter(OWNER, SectionMapPhase::Query, 50));
    assert!(sampler.enter(OWNER, SectionMapPhase::ViewPublication, 60));
    assert!(sampler.enter(OWNER, SectionMapPhase::Reply, 70));
    assert!(sampler.enter(OWNER, SectionMapPhase::ReplyAckWait, 80));
    assert!(sampler.acknowledge(OWNER, 90));
    let result = sample(&sampler);
    assert_eq!(result.capture_100ns, 1);
    assert_eq!(result.unattributed_100ns, 9);
    assert_eq!(result.query_100ns, 20);
    assert_eq!(result.pending_query_wait_100ns, 20);
    assert_eq!(result.view_publication_100ns, 10);
    assert_eq!(result.reply_100ns, 10);
    assert_eq!(result.reply_ack_wait_100ns, 10);
    assert_eq!(result.total_100ns, 90);
}
