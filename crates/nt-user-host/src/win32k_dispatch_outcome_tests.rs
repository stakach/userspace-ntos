use super::win32k_dispatch_outcome::{Win32kDispatchOutcome, Win32kProcessCreateResult};
use nt_user_callback::{SharedPageClientIdentity, SharedPageProvisionalIdentity};

#[test]
fn only_exact_unentered_busy_receipt_can_authorize_original_call_handback() {
    use super::win32k_dispatch_outcome::{
        Win32kDispatchWithReceipt, Win32kPreEntryBusyReceipt, Win32kPreEntryBusyStage,
    };

    let identity = SharedPageProvisionalIdentity {
        dispatch_id: 19,
        client: SharedPageClientIdentity {
            pi: 25, pid: 616, generation: 21, tid: 620, badge: 47, tcb: 0x1234,
        },
        request_ssn: 0x12ee,
        request_kind: 1,
    };
    let receipt = Win32kPreEntryBusyReceipt {
        identity,
        stage: Win32kPreEntryBusyStage::FreshPublication,
    };
    let busy = Win32kDispatchWithReceipt {
        outcome: Win32kDispatchOutcome::Known {
            value: nt_process::STATUS_DEVICE_BUSY as u64,
            completed: false,
        },
        dispatch_return: None,
        pre_entry_busy: Some(receipt),
    };
    assert_eq!(busy.no_effect_busy_for(identity, false, false), Some(receipt.stage));
    assert_eq!(busy.no_effect_busy_for(identity, true, false), None);
    assert_eq!(busy.no_effect_busy_for(identity, false, true), None);
    assert_eq!(busy.no_effect_busy_for(SharedPageProvisionalIdentity {
        dispatch_id: 20, ..identity
    }, false, false), None);
    assert_eq!(busy.no_effect_busy_for(SharedPageProvisionalIdentity {
        client: SharedPageClientIdentity { generation: 22, ..identity.client }, ..identity
    }, false, false), None);
    assert_eq!(busy.no_effect_busy_for(SharedPageProvisionalIdentity {
        client: SharedPageClientIdentity { badge: 48, ..identity.client }, ..identity
    }, false, false), None);
    assert_eq!(busy.no_effect_busy_for(SharedPageProvisionalIdentity {
        client: SharedPageClientIdentity { tid: 624, ..identity.client }, ..identity
    }, false, false), None);
    assert_eq!(busy.no_effect_busy_for(SharedPageProvisionalIdentity {
        client: SharedPageClientIdentity { tcb: 0x1235, ..identity.client }, ..identity
    }, false, false), None);
    assert_eq!(busy.no_effect_busy_for(SharedPageProvisionalIdentity {
        request_kind: 2, ..identity
    }, false, false), None);
    assert_eq!(Win32kDispatchWithReceipt { pre_entry_busy: None, ..busy }
        .no_effect_busy_for(identity, false, false), None,
        "a numeric Busy without the branch receipt is not retry authority");
    assert_eq!(Win32kDispatchWithReceipt {
        dispatch_return: Some(nt_user_callback::DispatchReturn::Refused(
            nt_process::STATUS_DEVICE_BUSY,
        )), ..busy
    }.no_effect_busy_for(identity, false, false), None,
        "a dispatch return proves this is no longer a pre-entry refusal");
    assert_eq!(Win32kDispatchWithReceipt {
        outcome: Win32kDispatchOutcome::Known { value: 0x6011, completed: true }, ..busy
    }.no_effect_busy_for(identity, false, false), None);
}

#[test]
fn process_create_outcome_keeps_entry_suspension_and_real_return_distinct() {
    let status = 0xC000_000Du64;
    let failed = Win32kDispatchOutcome::Known { value: status, completed: false };
    let returned = Win32kDispatchOutcome::Known { value: 0, completed: true };
    assert_eq!(failed.process_create(false, false),
        Win32kProcessCreateResult::NotEntered(status as u32));
    assert_eq!(failed.process_create(true, false),
        Win32kProcessCreateResult::Indeterminate(status as u32));
    assert_eq!(failed.process_create(true, true), Win32kProcessCreateResult::Suspended);
    assert_eq!(returned.process_create(true, false), Win32kProcessCreateResult::Returned(0));
}
