//! Deferred SYSTEM value and key requests for driver-host registry service lanes.

use super::*;
use crate::mutable_hive_mutation_work::{
    provider_edit_admission, submit_provider_edit, ProviderEditAdmission, PROVIDER_EDIT_NOT_READY,
};
use crate::registry_mutation_work::{
    DeferredRegistryExisting, ProviderRegistryResult, ProviderKeyMutation,
};

pub(super) unsafe fn route(
    channel: &crate::spawn_hosts::PumpChannel,
    op: u64,
    handle: u64,
    value_type_or_token: u64,
    length: u64,
    active_reply_cap: u64,
) -> Option<ProviderRegistryResult> {
    if !matches!(
        op,
        HOSTED_REGISTRY_OP_SET_HANDLE_VALUE
            | HOSTED_REGISTRY_OP_COMMIT_SET_HANDLE_VALUE
            | HOSTED_REGISTRY_OP_DELETE_HANDLE_VALUE
            | HOSTED_REGISTRY_OP_DELETE_KEY
    ) {
        return None;
    }
    let Some((_instance, inst)) = instance_for_pump_channel(channel, active_reply_cap) else {
        return Some(ProviderRegistryResult::Ready((STATUS_INVALID_PARAMETER, 0, 0)));
    };
    let arg = unsafe { hosted_lane_window::executive_arg(channel.shared_va, inst.exec_arg_va) };
    if arg == 0 {
        return Some(ProviderRegistryResult::Ready((STATUS_INVALID_PARAMETER, 0, 0)));
    }
    let caller = match crate::provider_registry_caller::resolve(channel) {
        Ok(caller) => caller,
        Err(status) => return Some(ProviderRegistryResult::Ready((status as i32, 0, 0))),
    };
    let access = if op == HOSTED_REGISTRY_OP_DELETE_KEY { crate::DELETE_ACCESS } else { 2 };
    let slot = match driver_registry_handles::driver_registry_handle_slot(caller, handle, access) {
        Ok(slot) => slot,
        Err(status) => return Some(ProviderRegistryResult::Ready((status, 0, 0))),
    };
    // A mutable-hive Key takes the same route policy as a hosted caller's edit (#424).
    let mutable = match slot.target {
        DriverRegistryHandleTarget::System { .. } => None,
        DriverRegistryHandleTarget::Hosted { key, .. } => match provider_edit_admission(key) {
            ProviderEditAdmission::NativeWal(mutable) => Some((key, mutable)),
            ProviderEditAdmission::NotReady => return Some(PROVIDER_EDIT_NOT_READY),
            ProviderEditAdmission::Inline => return None,
        },
        DriverRegistryHandleTarget::Generic { .. } => return None,
    };
    let dispatch = match driver_registry_handles::RegistryPublicationDispatch::capture(channel) {
        Ok(dispatch) => dispatch,
        Err(status) => return Some(ProviderRegistryResult::Ready((status as i32, 0, 0))),
    };
    let (mutation, transfer) = match op {
        HOSTED_REGISTRY_OP_SET_HANDLE_VALUE => {
            let Some(name) = read_registry_arg_ascii_at::<HOSTED_REGISTRY_PATH_MAX>(
                arg, HOSTED_REGISTRY_ARG_VALUE_LEN, HOSTED_REGISTRY_ARG_VALUE_OFF, true,
            ) else {
                return Some(ProviderRegistryResult::Ready((STATUS_INVALID_PARAMETER, 0, 0)));
            };
            let Ok(value_type) = u32::try_from(value_type_or_token) else {
                return Some(ProviderRegistryResult::Ready((STATUS_INVALID_PARAMETER, 0, 0)));
            };
            if length > HOSTED_REGISTRY_ARG_DATA_CAP {
                return Some(ProviderRegistryResult::Ready((STATUS_INVALID_BUFFER_SIZE as i32, 0, 0)));
            }
            let source = core::slice::from_raw_parts(
                (arg + HOSTED_REGISTRY_ARG_DATA_OFF) as *const u8, length as usize,
            );
            let mut data = Vec::new();
            if data.try_reserve_exact(source.len()).is_err() {
                return Some(ProviderRegistryResult::Ready((STATUS_INSUFFICIENT_RESOURCES, 0, 0)));
            }
            data.extend_from_slice(source);
            (
                ProviderKeyMutation::Set {
                    name: String::from(name.as_str()), value_type, data,
                },
                None,
            )
        }
        HOSTED_REGISTRY_OP_COMMIT_SET_HANDLE_VALUE => {
            let Ok(total) = usize::try_from(length) else {
                return Some(ProviderRegistryResult::Ready((STATUS_INVALID_PARAMETER, 0, 0)));
            };
            let transfer = match driver_registry_value_transfers::snapshot_complete(
                caller, handle, value_type_or_token, total,
            ) {
                Ok(transfer) => transfer,
                Err(status) => return Some(ProviderRegistryResult::Ready((status, 0, 0))),
            };
            (
                ProviderKeyMutation::Set {
                    name: transfer.name, value_type: transfer.value_type, data: transfer.data,
                },
                Some(transfer.identity),
            )
        }
        HOSTED_REGISTRY_OP_DELETE_HANDLE_VALUE => {
            let Some(name) = read_registry_arg_ascii_at::<HOSTED_REGISTRY_PATH_MAX>(
                arg, HOSTED_REGISTRY_ARG_VALUE_LEN, HOSTED_REGISTRY_ARG_VALUE_OFF, true,
            ) else {
                return Some(ProviderRegistryResult::Ready((STATUS_INVALID_PARAMETER, 0, 0)));
            };
            (ProviderKeyMutation::Delete { name: String::from(name.as_str()) }, None)
        }
        HOSTED_REGISTRY_OP_DELETE_KEY => (ProviderKeyMutation::DeleteKey, None),
        _ => unreachable!(),
    };
    let result = match mutable {
        Some((key, mutable)) => submit_provider_edit(caller, dispatch, key, mutable, mutation),
        None => {
            let admission = match DeferredRegistryExisting::admit(caller, dispatch, handle, mutation) {
                Ok(admission) => admission,
                Err(status) => return Some(ProviderRegistryResult::Ready((status, 0, 0))),
            };
            crate::registry_mutation_work::submit_provider_existing(channel, admission)
        }
    };
    if matches!(result, ProviderRegistryResult::Deferred) {
        if let Some(identity) = transfer {
            driver_registry_value_transfers::retire_completed(identity);
        }
    }
    Some(result)
}
