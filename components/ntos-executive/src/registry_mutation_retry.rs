//! Authority checks for retrying an acknowledged, no-effect hosted SYSTEM BEGIN.
//!
//! The retained caller, Reply, and mutation journal live in the parent work row. A newer
//! generation alone cannot authorize replay: the same CM mount and exact retained Key must
//! still answer. The Key is its lease; its path is only its current name, which a rename that
//! was committed first may have changed.

use super::*;

const INVALID_KEY: i32 = 0xC000_0008u32 as i32;

fn retained_target_matches(key: KeyRef, expected: SystemHiveKeyLease) -> Result<(), i32> {
    let current = registry_key_targets::system(key).ok_or(INVALID_KEY)?;
    if current.lease == expected { Ok(()) } else { Err(INVALID_KEY) }
}

/// The path the journal must be readdressed to, when the Key was renamed since it was encoded.
pub(super) unsafe fn revalidate_hosted_revision(
    caller: &mut HostedCaller,
    mount: SystemHiveMount,
    expected_generation: u64,
) -> Result<Option<String>, i32> {
    // A child is created under its parent's lease, so only an existing Key's journal has a path.
    let (lease, physical_path, retained_key, addressed) = match &mut caller.completion {
        HostedCompletion::Create { parent, parent_target, .. } =>
            (parent_target.lease, &mut parent_target.physical_path, Some(*parent), false),
        HostedCompletion::Existing { key, target, .. } =>
            (target.lease, &mut target.physical_path, Some(*key), true),
        HostedCompletion::SystemLocale { lease, physical_path, .. } =>
            (*lease, physical_path, None, true),
    };
    // A hidden PM handle keeps the Key alive. Check its target again because a numeric
    // KeyRef alone is not authority across a concurrent publication or retirement.
    if let Some(key) = retained_key {
        retained_target_matches(key, lease)?;
    }
    let information = CONFIG_CLIENT_PTR.as_mut()
        .ok_or(0xC000_00A3u32 as i32)?
        .query_leased_system_hive_key_at_exact_mount(lease, mount, expected_generation)?;
    // The CM exchange can reenter the executive. Reject retirement/reuse observed during it.
    if let Some(key) = retained_key {
        retained_target_matches(key, lease)?;
    }
    if nt_hive_core::canon_path(&information.path) == nt_hive_core::canon_path(physical_path) {
        return Ok(None);
    }
    let _durable = allocator::enter_durable();
    *physical_path = nt_hive_core::canon_path(&information.path);
    Ok(addressed.then_some(information.path))
}
