//! Taking the system down: which requests ask for it, and in what order its parts stop.

use alloc::vec::Vec;
use nt_power_types::SystemPowerState;

/// How the machine is left once everything has stopped.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ShutdownAction {
    Halt,
    Restart,
    PowerOff,
}

impl ShutdownAction {
    /// The `SHUTDOWN_ACTION` of `NtShutdownSystem`.
    pub fn from_shutdown_action(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::Halt),
            1 => Some(Self::Restart),
            2 => Some(Self::PowerOff),
            _ => None,
        }
    }
}

const POWER_ACTION_SLEEP: u32 = 2;
const POWER_ACTION_HIBERNATE: u32 = 3;
const POWER_ACTION_SHUTDOWN: u32 = 4;
const POWER_ACTION_SHUTDOWN_RESET: u32 = 5;
const POWER_ACTION_SHUTDOWN_OFF: u32 = 6;
const POWER_ACTION_WARM_EJECT: u32 = 7;

/// `POWER_ACTION_*` flags a caller may pass: QUERY_ALLOWED, UI_ALLOWED, OVERRIDE_APPS,
/// LIGHTEST_FIRST, LOCK_CONSOLE, DISABLE_WAKES and CRITICAL.
const POWER_ACTION_FLAGS: u32 = 0xF000_0007;

/// A well-formed request of `NtSetSystemPowerState` or `NtInitiatePowerAction`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PowerActionRequest {
    Shutdown(ShutdownAction),
    /// Sleep, hibernation and warm eject. The system has none of them.
    Unsupported,
}

impl PowerActionRequest {
    /// Check the three arguments both services share. `None` is an invalid parameter.
    pub fn parse(action: u32, minimum_state: u32, flags: u32) -> Option<Self> {
        let state = SystemPowerState::from_u32(minimum_state)?;
        if matches!(
            state,
            SystemPowerState::Unspecified | SystemPowerState::Maximum
        ) || flags & !POWER_ACTION_FLAGS != 0
        {
            return None;
        }
        match action {
            POWER_ACTION_SHUTDOWN => Some(Self::Shutdown(ShutdownAction::Halt)),
            POWER_ACTION_SHUTDOWN_RESET => Some(Self::Shutdown(ShutdownAction::Restart)),
            POWER_ACTION_SHUTDOWN_OFF => Some(Self::Shutdown(ShutdownAction::PowerOff)),
            POWER_ACTION_SLEEP | POWER_ACTION_HIBERNATE | POWER_ACTION_WARM_EJECT | 1 => {
                Some(Self::Unsupported)
            }
            _ => None,
        }
    }
}

/// What stops next. A driver told at the first chance can still use its files, and one told at the
/// last chance sees nothing more written.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ShutdownStep {
    /// Drivers that registered for it learn that the system leaves its working state.
    PowerStateCallbacks,
    FirstChance,
    FlushRegistry,
    FlushVolumes,
    /// The file systems write what they still hold.
    FileSystems,
    LastChance,
    /// Every driver learns that the system goes down. The one that owns the platform's power
    /// hears it last, and switches it off.
    SetPower(ShutdownAction),
    Stop(ShutdownAction),
}

/// The one shutdown of the system. It cannot be withdrawn or replaced.
#[derive(Default)]
pub struct SystemShutdown(Option<(ShutdownAction, ShutdownStep)>);

/// `Parameters.Power.ShutdownType`: the `POWER_ACTION` that the system goes down with.
impl ShutdownAction {
    pub const fn power_action(self) -> u32 {
        match self {
            Self::Halt => POWER_ACTION_SHUTDOWN,
            Self::Restart => POWER_ACTION_SHUTDOWN_RESET,
            Self::PowerOff => POWER_ACTION_SHUTDOWN_OFF,
        }
    }

    /// Whether the platform's own power goes too. A restart needs it on.
    pub const fn ends_platform_power(self) -> bool {
        !matches!(self, Self::Restart)
    }
}

/// The order in which the started devices, given children first, hear that the power goes. The
/// first one that owns the platform's power is told after all others, or not at all when the
/// machine only restarts.
pub fn set_power_order<D: Copy>(
    children_first: impl IntoIterator<Item = D>,
    mut owns_platform_power: impl FnMut(D) -> bool,
    action: ShutdownAction,
) -> Vec<D> {
    let mut platform = None;
    let mut order = Vec::new();
    for device in children_first {
        if platform.is_none() && owns_platform_power(device) {
            platform = Some(device);
        } else {
            order.push(device);
        }
    }
    order.extend(platform.filter(|_| action.ends_platform_power()));
    order
}

/// Another request already takes the system down.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AlreadyCommitted;

impl SystemShutdown {
    pub const fn new() -> Self {
        Self(None)
    }

    pub fn request(&mut self, action: ShutdownAction) -> Result<(), AlreadyCommitted> {
        if self.0.is_some() {
            return Err(AlreadyCommitted);
        }
        self.0 = Some((action, ShutdownStep::PowerStateCallbacks));
        Ok(())
    }

    /// The step to run now. It stays current until it is finished.
    pub fn step(&self) -> Option<ShutdownStep> {
        self.0.map(|(_, step)| step)
    }

    /// Go on to the next step. How this one ended does not matter: a driver or a disk that fails
    /// must not keep the machine up.
    pub fn finish_step(&mut self) {
        if let Some((action, step)) = &mut self.0 {
            *step = match *step {
                ShutdownStep::PowerStateCallbacks => ShutdownStep::FirstChance,
                ShutdownStep::FirstChance => ShutdownStep::FlushRegistry,
                ShutdownStep::FlushRegistry => ShutdownStep::FlushVolumes,
                ShutdownStep::FlushVolumes => ShutdownStep::FileSystems,
                ShutdownStep::FileSystems => ShutdownStep::LastChance,
                ShutdownStep::LastChance => ShutdownStep::SetPower(*action),
                ShutdownStep::SetPower(_) | ShutdownStep::Stop(_) => ShutdownStep::Stop(*action),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use PowerActionRequest::{Shutdown, Unsupported};

    const SLEEPING3: u32 = 4;

    #[test]
    fn each_shutdown_action_maps_to_its_own_end() {
        use ShutdownAction::*;
        for (value, expected) in [
            (0, Some(Halt)),
            (1, Some(Restart)),
            (2, Some(PowerOff)),
            (3, None),
            (u32::MAX, None),
        ] {
            assert_eq!(ShutdownAction::from_shutdown_action(value), expected);
        }
        for (action, expected) in [(4, Halt), (5, Restart), (6, PowerOff)] {
            assert_eq!(
                PowerActionRequest::parse(action, SLEEPING3, 0xC000_0004),
                Some(Shutdown(expected))
            );
        }
    }

    #[test]
    fn a_state_the_system_lacks_is_valid_but_unsupported() {
        for action in [1, 2, 3, 7] {
            assert_eq!(
                PowerActionRequest::parse(action, SLEEPING3, 0),
                Some(Unsupported)
            );
        }
    }

    #[test]
    fn a_malformed_request_is_refused() {
        // PowerActionNone, PowerActionDisplayOff, no state, PowerSystemMaximum, unknown flags.
        for (action, state, flags) in [
            (0, SLEEPING3, 0),
            (8, SLEEPING3, 0),
            (4, 0, 0),
            (4, 7, 0),
            (4, SLEEPING3, 0x10),
        ] {
            assert_eq!(PowerActionRequest::parse(action, state, flags), None);
        }
    }

    #[test]
    fn the_registry_and_the_volumes_are_written_between_the_two_chances() {
        use ShutdownStep::*;
        let mut shutdown = SystemShutdown::new();
        assert_eq!(shutdown.step(), None);
        shutdown.finish_step();
        assert_eq!(shutdown.step(), None);
        shutdown.request(ShutdownAction::Restart).unwrap();
        let end = Stop(ShutdownAction::Restart);
        let power = SetPower(ShutdownAction::Restart);
        for expected in [
            PowerStateCallbacks,
            FirstChance,
            FlushRegistry,
            FlushVolumes,
            FileSystems,
            LastChance,
            power,
            end,
            end,
        ] {
            assert_eq!(shutdown.step(), Some(expected));
            shutdown.finish_step();
        }
    }

    #[test]
    fn drivers_hear_the_power_action_and_only_a_restart_keeps_the_platform_on() {
        for (action, value, ends) in [
            (ShutdownAction::Halt, 4, true),
            (ShutdownAction::Restart, 5, false),
            (ShutdownAction::PowerOff, 6, true),
        ] {
            assert_eq!(action.power_action(), value);
            assert_eq!(action.ends_platform_power(), ends);
        }
    }

    #[test]
    fn the_platform_goes_last_and_stays_on_for_a_restart() {
        let order =
            |action| set_power_order([1, 2, 3, 4], |device| device == 2 || device == 4, action);
        assert_eq!(order(ShutdownAction::PowerOff), [1, 3, 4, 2]);
        assert_eq!(order(ShutdownAction::Restart), [1, 3, 4]);
        assert_eq!(
            set_power_order([1, 2], |_| false, ShutdownAction::Halt),
            [1, 2]
        );
    }

    #[test]
    fn a_second_request_changes_nothing() {
        let mut shutdown = SystemShutdown::new();
        shutdown.request(ShutdownAction::PowerOff).unwrap();
        for _ in 0..7 {
            shutdown.finish_step();
            assert_eq!(
                shutdown.request(ShutdownAction::Halt),
                Err(AlreadyCommitted)
            );
        }
        assert_eq!(
            shutdown.step(),
            Some(ShutdownStep::Stop(ShutdownAction::PowerOff))
        );
    }
}
