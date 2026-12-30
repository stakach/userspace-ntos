//! What `ndis.sys` passes to each routine of a miniport.

use crate::{DriverHandler, InterruptHandler, Shape};

/// One argument of a call into the miniport.
#[derive(Clone, Copy)]
pub enum Argument {
    /// A number or a handle, which means the same on both sides.
    Plain,
    /// A structure the miniport reads until its routine returns.
    Object(&'static Shape),
    /// This many bytes, which the routine may read and change.
    Cell(u8),
}

use Argument::{Cell, Object, Plain};

impl DriverHandler {
    /// The routine's arguments. `None` for a routine that takes more than a call can carry, such
    /// as a request the miniport keeps, and for those `ndis.sys` has no business calling here.
    pub const fn arguments(self) -> Option<&'static [Argument]> {
        Some(match self {
            Self::Initialize => &[Plain, Plain, Object(&Shape::INITIALIZE)],
            Self::Halt | Self::CancelSend | Self::Shutdown | Self::CancelOidRequest => {
                &[Plain, Plain]
            }
            Self::Pause => &[Plain, Object(&Shape::PAUSE)],
            Self::Restart => &[Plain, Object(&Shape::RESTART)],
            Self::CheckForHang => &[Plain],
            Self::Reset => &[Plain, Cell(1)],
            Self::DevicePnpEvent => &[Plain, Object(&Shape::PNP_EVENT)],
            Self::SetOptions
            | Self::Unload
            | Self::OidRequest
            | Self::SendNetBufferLists
            | Self::ReturnNetBufferLists
            | Self::DirectOidRequest
            | Self::CancelDirectOidRequest
            | Self::SynchronousOidRequest => return None,
        })
    }

    /// Whether the first argument is what the miniport gave as its adapter context. It has none
    /// before `MiniportInitializeEx` has named one.
    pub const fn names_adapter(self) -> bool {
        !matches!(self, Self::SetOptions | Self::Initialize | Self::Unload)
    }
}

impl InterruptHandler {
    /// The routine's arguments. The first is always the interrupt context.
    pub const fn arguments(self) -> &'static [Argument] {
        match self {
            Self::Interrupt => &[Plain, Cell(1), Cell(4)],
            // NDIS_RECEIVE_THROTTLE_PARAMETERS
            Self::InterruptDpc => &[Plain, Plain, Cell(8), Plain],
            Self::DisableInterrupt | Self::EnableInterrupt => &[Plain],
            Self::MessageInterrupt => &[Plain, Plain, Cell(1), Cell(4)],
            Self::MessageInterruptDpc => &[Plain, Plain, Plain, Cell(8), Plain],
            Self::DisableMessageInterrupt | Self::EnableMessageInterrupt => &[Plain, Plain],
        }
    }
}
