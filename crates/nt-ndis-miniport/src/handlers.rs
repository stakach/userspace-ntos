//! The driver routines that `ndis.sys` calls.

use crate::{at, get_u64, put, Domain, Refusal};

macro_rules! handlers {
    ($(#[$doc:meta])* $name:ident { $($handler:ident = $offset:literal,)+ }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #[repr(u16)]
        pub enum $name { $($handler = $offset,)+ }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$handler,)+];

            /// Where the structure holds the routine's address.
            pub const fn offset(self) -> u64 {
                self as u64
            }

            pub fn from_offset(offset: u64) -> Option<Self> {
                Self::ALL.iter().copied().find(|handler| handler.offset() == offset)
            }

            /// The routine in a structure that [`crate::carry`] wrote; zero when there is none.
            pub fn get(self, memory: &impl Domain, structure: u64) -> Result<u64, Refusal> {
                get_u64(memory, at(structure, self.offset())?)
            }

            pub fn set(
                self,
                memory: &impl Domain,
                structure: u64,
                routine: u64,
            ) -> Result<(), Refusal> {
                put(memory, at(structure, self.offset())?, &routine.to_le_bytes())
            }
        }
    };
}

handlers! {
    /// The routines of `NDIS_MINIPORT_DRIVER_CHARACTERISTICS`.
    DriverHandler {
        SetOptions = 16,
        Initialize = 24,
        Halt = 32,
        Unload = 40,
        Pause = 48,
        Restart = 56,
        OidRequest = 64,
        SendNetBufferLists = 72,
        ReturnNetBufferLists = 80,
        CancelSend = 88,
        CheckForHang = 96,
        Reset = 104,
        DevicePnpEvent = 112,
        Shutdown = 120,
        CancelOidRequest = 128,
        DirectOidRequest = 136,
        CancelDirectOidRequest = 144,
        SynchronousOidRequest = 152,
    }
}

handlers! {
    /// The routines of `NDIS_MINIPORT_INTERRUPT_CHARACTERISTICS`.
    InterruptHandler {
        Interrupt = 8,
        InterruptDpc = 16,
        DisableInterrupt = 24,
        EnableInterrupt = 32,
        MessageInterrupt = 48,
        MessageInterruptDpc = 56,
        DisableMessageInterrupt = 64,
        EnableMessageInterrupt = 72,
    }
}
