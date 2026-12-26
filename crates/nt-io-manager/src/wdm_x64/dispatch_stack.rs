/// The stack of the IRP that hands one request to a driver's device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DispatchStack {
    pub stack_count: u8,
    /// The device's own location, counted from 1 at the bottom.
    pub current_location: u8,
}

impl DispatchStack {
    /// `canonical_count` and `canonical_index` (from the top) place the device in the attached
    /// stack. `device_stack_size` is the driver's own `DEVICE_OBJECT.StackSize`: a driver raises
    /// it to pass requests on to a device it is not attached to, and needs that many locations.
    pub fn for_device(
        canonical_count: u8,
        canonical_index: u8,
        device_stack_size: u8,
    ) -> Option<Self> {
        let attached = canonical_count.checked_sub(canonical_index)?;
        let current_location = attached.max(device_stack_size);
        if attached == 0 {
            return None;
        }
        Some(Self {
            stack_count: current_location.checked_add(canonical_index)?,
            current_location,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stack(count: u8, index: u8, size: u8) -> Option<(u8, u8)> {
        DispatchStack::for_device(count, index, size)
            .map(|stack| (stack.stack_count, stack.current_location))
    }

    #[test]
    fn the_driver_gets_every_location_its_device_asks_for() {
        // A partition's device is attached to nothing and passes requests to its disk's stack.
        assert_eq!(stack(1, 0, 4), Some((4, 4)));
        assert_eq!(stack(3, 1, 5), Some((6, 5)));
    }

    #[test]
    fn an_attached_stack_is_never_made_smaller() {
        assert_eq!(stack(3, 0, 1), Some((3, 3)));
        assert_eq!(stack(3, 2, 1), Some((3, 1)));
        assert_eq!(stack(3, 0, 3), Some((3, 3)));
    }

    #[test]
    fn a_place_outside_the_stack_or_too_many_locations_are_refused() {
        assert_eq!(stack(0, 0, 1), None);
        assert_eq!(stack(2, 2, 1), None);
        assert_eq!(stack(2, 3, 1), None);
        assert_eq!(stack(2, 1, u8::MAX), None);
    }
}
