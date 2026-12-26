//! `IoSetCompletionRoutineEx`: a completion routine whose driver cannot unload before it returns.
//!
//! The I/O manager puts its own routine in the IRP's next stack location. That routine calls the
//! driver's and then drops the device reference that kept the driver loaded.

const IRP_CURRENT_STACK_LOCATION: usize = 0xb8;
const IO_STACK_LOCATION_BYTES: u64 = 0x48;
const STACK_CONTROL: usize = 0x03;
const STACK_COMPLETION_ROUTINE: usize = 0x38;
const STACK_CONTEXT: usize = 0x40;

const SL_INVOKE_ON_CANCEL: u8 = 0x20;
const SL_INVOKE_ON_SUCCESS: u8 = 0x40;
const SL_INVOKE_ON_ERROR: u8 = 0x80;

/// What the I/O manager's routine needs to call the driver's.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnloadSafeCompletion {
    /// The referenced device object of the driver that owns `routine`.
    pub device: u64,
    pub routine: u64,
    pub context: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvokeOn {
    pub success: bool,
    pub error: bool,
    pub cancel: bool,
}

impl InvokeOn {
    fn control(self) -> u8 {
        (if self.success {
            SL_INVOKE_ON_SUCCESS
        } else {
            0
        }) | (if self.error { SL_INVOKE_ON_ERROR } else { 0 })
            | (if self.cancel { SL_INVOKE_ON_CANCEL } else { 0 })
    }
}

/// Set the completion routine of the IRP's next stack location, as `IoSetCompletionRoutine` does:
/// the old control bits of that location are replaced.
///
/// # Safety
/// `irp` must be a writable IRP with a next stack location.
pub unsafe fn set_completion_routine(irp: u64, routine: u64, context: u64, invoke: InvokeOn) {
    let current = ((irp + IRP_CURRENT_STACK_LOCATION as u64) as *const u64).read_unaligned();
    let next = (current - IO_STACK_LOCATION_BYTES) as *mut u8;
    (next.add(STACK_COMPLETION_ROUTINE) as *mut u64).write_unaligned(routine);
    (next.add(STACK_CONTEXT) as *mut u64).write_unaligned(context);
    next.add(STACK_CONTROL).write(invoke.control());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn armed(invoke: InvokeOn) -> (u8, u64, u64) {
        let mut storage = [0u64; 0x200 / 8];
        let base = storage.as_mut_ptr() as u64;
        storage[IRP_CURRENT_STACK_LOCATION / 8] = base + 0x100 + IO_STACK_LOCATION_BYTES;
        unsafe {
            let next = (base + 0x100) as *mut u8;
            next.add(STACK_CONTROL).write(0x01);
            set_completion_routine(base, 0x1111, 0x2222, invoke);
            (
                next.add(STACK_CONTROL).read(),
                (next.add(STACK_COMPLETION_ROUTINE) as *const u64).read_unaligned(),
                (next.add(STACK_CONTEXT) as *const u64).read_unaligned(),
            )
        }
    }

    #[test]
    fn the_next_stack_location_gets_the_routine_context_and_only_the_chosen_causes() {
        let on = |success, error, cancel| InvokeOn {
            success,
            error,
            cancel,
        };
        assert_eq!(armed(on(true, false, false)), (0x40, 0x1111, 0x2222));
        assert_eq!(armed(on(false, true, false)), (0x80, 0x1111, 0x2222));
        assert_eq!(armed(on(false, false, true)), (0x20, 0x1111, 0x2222));
        assert_eq!(armed(on(true, true, true)), (0xe0, 0x1111, 0x2222));
    }
}
