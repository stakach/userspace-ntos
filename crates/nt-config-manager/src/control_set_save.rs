//! Which control sets an accepted boot saves and removes (Last Known Good).
//!
//! Contract: ReactOS `base/system/services/controlset.c` `ScmAcceptBoot`.

use alloc::{format, string::String};

/// The largest number that a control set's three digits hold.
const LAST_CONTROL_SET: u32 = 999;

/// The current control set becomes `ControlSet<saved>`, which `Select\LastKnownGood` then names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlSetSave {
    pub current: u32,
    pub saved: u32,
    /// The Last Known Good set until now, when nothing else in `Select` names it.
    pub retired: Option<u32>,
}

impl ControlSetSave {
    /// The values of the `Select` key, 0 for a role that no control set has, and whether the hive
    /// holds a control set. `None`: there is nothing to save, or no number is left.
    pub fn plan(
        current: u32,
        default: u32,
        failed: u32,
        last_known_good: u32,
        exists: impl Fn(u32) -> bool,
    ) -> Option<Self> {
        if current == 0 || !exists(current) {
            return None;
        }
        let used = [current, default, failed, last_known_good];
        let saved =
            (1..=LAST_CONTROL_SET).find(|number| !used.contains(number) && !exists(*number))?;
        let retired = (last_known_good != 0
            && !used[..3].contains(&last_known_good)
            && exists(last_known_good))
        .then_some(last_known_good);
        Some(Self {
            current,
            saved,
            retired,
        })
    }

    pub fn name(number: u32) -> String {
        format!("ControlSet{number:03}")
    }
}
