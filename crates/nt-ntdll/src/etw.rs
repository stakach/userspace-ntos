//! Host-tested ETW provider registration and disabled-session semantics.

use nt_slot_table::{Refusal, SlotTable};

const PROVIDER_KIND: u8 = 6;

pub const ERROR_SUCCESS: u32 = 0;
pub const ERROR_INVALID_HANDLE: u32 = 6;
pub const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
pub const ERROR_INVALID_PARAMETER: u32 = 87;
pub const MAX_EVENT_DATA_DESCRIPTORS: u32 = 128;

pub const EVENT_ACTIVITY_CTRL_GET_ID: u32 = 1;
pub const EVENT_ACTIVITY_CTRL_SET_ID: u32 = 2;
pub const EVENT_ACTIVITY_CTRL_CREATE_ID: u32 = 3;
pub const EVENT_ACTIVITY_CTRL_GET_SET_ID: u32 = 4;
pub const EVENT_ACTIVITY_CTRL_CREATE_SET_ID: u32 = 5;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EventDescriptor {
    pub id: u16,
    pub version: u8,
    pub channel: u8,
    pub level: u8,
    pub opcode: u8,
    pub task: u16,
    pub keyword: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EventDataDescriptor {
    pub ptr: u64,
    pub size: u32,
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<Guid>() == 16);
const _: () = assert!(core::mem::size_of::<EventDescriptor>() == 16);
const _: () = assert!(core::mem::size_of::<EventDataDescriptor>() == 16);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ActivityState {
    pub current: Guid,
}

pub fn control_activity_id(
    state: &mut ActivityState,
    control: u32,
    id: &mut Guid,
    generated: Guid,
) -> u32 {
    match control {
        EVENT_ACTIVITY_CTRL_GET_ID => *id = state.current,
        EVENT_ACTIVITY_CTRL_SET_ID => state.current = *id,
        EVENT_ACTIVITY_CTRL_CREATE_ID => *id = generated,
        EVENT_ACTIVITY_CTRL_GET_SET_ID => core::mem::swap(&mut state.current, id),
        EVENT_ACTIVITY_CTRL_CREATE_SET_ID => {
            state.current = generated;
            *id = generated;
        }
        _ => return ERROR_INVALID_PARAMETER,
    }
    ERROR_SUCCESS
}

/// The providers that one process can register (the documented limit of `EventRegister`).
pub const MAX_PROVIDERS: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Provider {
    pub guid: Guid,
    pub callback: usize,
    pub context: usize,
}

/// The registrations of a process. Classic and manifest providers share one registry.
pub struct ProviderRegistry {
    providers: SlotTable<Provider>,
    count: usize,
}

impl ProviderRegistry {
    pub const fn new() -> Self {
        Self {
            providers: SlotTable::new(PROVIDER_KIND),
            count: 0,
        }
    }

    /// The table that [`Self::register`] needs room in.
    pub fn table(&mut self) -> &mut SlotTable<Provider> {
        &mut self.providers
    }

    pub fn register(&mut self, provider: Provider) -> Result<u64, Refusal> {
        if self.count == MAX_PROVIDERS {
            return Err(Refusal::Status(ERROR_NOT_ENOUGH_MEMORY));
        }
        let handle = self
            .providers
            .insert_with(|_| provider)
            .map_err(Refusal::Full)?;
        self.count += 1;
        Ok(handle)
    }

    pub fn unregister(&mut self, handle: u64) -> u32 {
        if self.providers.remove(handle).is_none() {
            return ERROR_INVALID_HANDLE;
        }
        self.count -= 1;
        ERROR_SUCCESS
    }

    pub fn contains(&self, handle: u64) -> bool {
        self.providers.get(handle).is_some()
    }
}

impl Default for ProviderRegistry {
    fn default() -> Self {
        Self::new()
    }
}

pub fn validate_event_write(
    registered: bool,
    descriptor_present: bool,
    data_count: u32,
    data_present: bool,
) -> u32 {
    if !registered {
        ERROR_INVALID_HANDLE
    } else if !descriptor_present
        || data_count > MAX_EVENT_DATA_DESCRIPTORS
        || (data_count != 0 && !data_present)
    {
        ERROR_INVALID_PARAMETER
    } else {
        ERROR_SUCCESS
    }
}

pub fn validate_unregistered_event_write(
    provider_present: bool,
    descriptor_present: bool,
    data_count: u32,
    data_present: bool,
) -> u32 {
    if !provider_present
        || !descriptor_present
        || data_count > MAX_EVENT_DATA_DESCRIPTORS
        || (data_count != 0 && !data_present)
    {
        ERROR_INVALID_PARAMETER
    } else {
        ERROR_SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guid(value: u32) -> Guid {
        Guid {
            data1: value,
            data2: value as u16,
            data3: !value as u16,
            data4: [value as u8; 8],
        }
    }

    fn register(registry: &mut ProviderRegistry, value: u32) -> Result<u64, u32> {
        let provider = Provider {
            guid: guid(value),
            callback: 0x1000,
            context: 0x2000,
        };
        loop {
            match registry.register(provider) {
                Ok(handle) => return Ok(handle),
                Err(Refusal::Status(status)) => return Err(status),
                Err(Refusal::Full(full)) => {
                    assert!(registry.table().add_room(full.allocate().unwrap()).is_none());
                }
            }
        }
    }

    #[test]
    fn provider_handles_are_nonzero_and_name_one_registration() {
        let mut registry = ProviderRegistry::new();
        let first = register(&mut registry, 1).unwrap();
        let second = register(&mut registry, 2).unwrap();
        assert_ne!(first, 0);
        assert_ne!(first, second);
        assert!(registry.contains(first));
        assert_eq!(registry.unregister(first), ERROR_SUCCESS);
        assert_eq!(registry.unregister(first), ERROR_INVALID_HANDLE);
        let replacement = register(&mut registry, 3).unwrap();
        assert_ne!(replacement, first);
        assert!(!registry.contains(first));
        assert!(registry.contains(replacement));
    }

    #[test]
    fn a_process_registers_as_many_providers_as_documented() {
        let mut registry = ProviderRegistry::new();
        let handles: alloc::vec::Vec<u64> = (0..1024)
            .map(|value| register(&mut registry, value).unwrap())
            .collect();
        assert_eq!(register(&mut registry, 1024), Err(ERROR_NOT_ENOUGH_MEMORY));
        assert!(handles.iter().all(|&handle| registry.contains(handle)));
        assert_eq!(registry.unregister(handles[500]), ERROR_SUCCESS);
        assert!(register(&mut registry, 1024).is_ok());
    }

    #[test]
    fn event_validation_rejects_invalid_handles_and_shapes() {
        assert_eq!(
            validate_event_write(false, true, 0, false),
            ERROR_INVALID_HANDLE
        );
        assert_eq!(
            validate_event_write(true, false, 0, false),
            ERROR_INVALID_PARAMETER
        );
        assert_eq!(
            validate_event_write(true, true, 129, true),
            ERROR_INVALID_PARAMETER
        );
        assert_eq!(
            validate_event_write(true, true, 1, false),
            ERROR_INVALID_PARAMETER
        );
        assert_eq!(validate_event_write(true, true, 128, true), ERROR_SUCCESS);
        assert_eq!(
            validate_unregistered_event_write(false, true, 0, false),
            ERROR_INVALID_PARAMETER
        );
    }

    #[test]
    fn activity_controls_get_set_create_and_swap() {
        let mut state = ActivityState { current: guid(1) };
        let mut id = Guid::default();
        assert_eq!(
            control_activity_id(&mut state, EVENT_ACTIVITY_CTRL_GET_ID, &mut id, guid(9)),
            ERROR_SUCCESS
        );
        assert_eq!(id, guid(1));
        id = guid(2);
        control_activity_id(&mut state, EVENT_ACTIVITY_CTRL_SET_ID, &mut id, guid(9));
        assert_eq!(state.current, guid(2));
        control_activity_id(&mut state, EVENT_ACTIVITY_CTRL_CREATE_ID, &mut id, guid(3));
        assert_eq!(id, guid(3));
        assert_eq!(state.current, guid(2));
        id = guid(4);
        control_activity_id(&mut state, EVENT_ACTIVITY_CTRL_GET_SET_ID, &mut id, guid(9));
        assert_eq!(id, guid(2));
        assert_eq!(state.current, guid(4));
        control_activity_id(
            &mut state,
            EVENT_ACTIVITY_CTRL_CREATE_SET_ID,
            &mut id,
            guid(5),
        );
        assert_eq!(id, guid(5));
        assert_eq!(state.current, guid(5));
        assert_eq!(
            control_activity_id(&mut state, 0, &mut id, guid(6)),
            ERROR_INVALID_PARAMETER
        );
    }
}
