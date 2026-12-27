//! `ObReferenceObjectByHandle` with a NULL object type: the handle's own type decides.
//!
//! Each kind of object has its own root owner, and only that owner can take the reference. The
//! owners are asked in turn; one that finds an object of another kind has taken nothing.

const STATUS_INVALID_HANDLE: i32 = 0xc000_0008u32 as i32;
const STATUS_OBJECT_TYPE_MISMATCH: i32 = 0xc000_0024u32 as i32;

/// The answer of the first owner that knows the handle, else the last owner's refusal.
pub fn reference_by_first_owner<const N: usize>(owners: [&mut dyn FnMut() -> i32; N]) -> i32 {
    let mut status = STATUS_INVALID_HANDLE;
    for owner in owners {
        status = owner();
        if status != STATUS_INVALID_HANDLE && status != STATUS_OBJECT_TYPE_MISMATCH {
            break;
        }
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(statuses: [i32; 3]) -> (i32, usize) {
        let calls = core::cell::Cell::new(0);
        let ask = |status| {
            calls.set(calls.get() + 1);
            status
        };
        let [first, second, third] = statuses;
        let status = reference_by_first_owner([
            &mut || ask(first), &mut || ask(second), &mut || ask(third),
        ]);
        (status, calls.get())
    }

    #[test]
    fn the_owner_of_the_handle_answers_and_no_later_owner_is_asked() {
        assert_eq!(asked([STATUS_OBJECT_TYPE_MISMATCH, 0, 0]), (0, 2));
        assert_eq!(asked([STATUS_INVALID_HANDLE, STATUS_OBJECT_TYPE_MISMATCH, 0]), (0, 3));
    }

    #[test]
    fn an_owner_that_knows_the_handle_may_refuse_it() {
        let denied = 0xc000_0022u32 as i32;
        assert_eq!(asked([STATUS_OBJECT_TYPE_MISMATCH, denied, 0]), (denied, 2));
    }

    #[test]
    fn a_handle_without_an_owner_is_refused() {
        assert_eq!(asked([STATUS_INVALID_HANDLE; 3]), (STATUS_INVALID_HANDLE, 3));
        assert_eq!(reference_by_first_owner([]), STATUS_INVALID_HANDLE);
    }
}
