//! The two one-time transitions of `NtInitializeRegistry`: smss or setup initializes the registry,
//! and the service control manager later accepts the boot.

use core::sync::atomic::{AtomicBool, Ordering};

const CM_BOOT_FLAG_SETUP: u32 = 1;
const CM_BOOT_FLAG_ACCEPTED: u32 = 2;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;

/// What the kernel owes the caller after a valid transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryBootStep {
    /// The registry was initialized: read the Last Known Good policy.
    ReadPolicy,
    /// The boot was accepted and Last Known Good is off.
    NothingToSave,
    /// The boot was accepted: save its control set as Last Known Good.
    SaveControlSet,
}

#[derive(Default)]
pub struct RegistryBoot {
    initialized: AtomicBool,
    accepted: AtomicBool,
    last_known_good: AtomicBool,
}

impl RegistryBoot {
    pub const fn new() -> Self {
        Self {
            initialized: AtomicBool::new(false),
            accepted: AtomicBool::new(false),
            last_known_good: AtomicBool::new(false),
        }
    }

    /// The service's `USHORT` parameter.
    pub const fn flag(argument: u32) -> u32 {
        argument & 0xFFFF
    }

    pub fn enter(&self, flag: u32) -> Result<RegistryBootStep, u32> {
        // Windows 11 refuses a control set number with the accept flag.
        if flag > CM_BOOT_FLAG_ACCEPTED {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let (taken, step) = if flag <= CM_BOOT_FLAG_SETUP {
            (&self.initialized, RegistryBootStep::ReadPolicy)
        } else if self.last_known_good.load(Ordering::Acquire) {
            (&self.accepted, RegistryBootStep::SaveControlSet)
        } else {
            (&self.accepted, RegistryBootStep::NothingToSave)
        };
        if taken.swap(true, Ordering::AcqRel) {
            return Err(STATUS_ACCESS_DENIED);
        }
        Ok(step)
    }

    /// Whether the session manager initialized the registry, which it does once the programs that
    /// run at boot, such as a disk check, have ended.
    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::Acquire)
    }

    /// The accepted boot could not be saved: the caller may accept it again.
    pub fn withdraw_acceptance(&self) {
        self.accepted.store(false, Ordering::Release);
    }

    /// The policy key's `Enabled` value, `None` when the key or the value is absent.
    pub fn set_last_known_good_policy(&self, enabled: Option<u32>) {
        self.last_known_good
            .store(enabled == Some(1), Ordering::Release);
    }
}
