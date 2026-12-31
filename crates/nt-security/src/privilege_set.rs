//! `SePrivilegeCheck` over a `PRIVILEGE_SET`: `ULONG Count, Control`, then `LUID_AND_ATTRIBUTES`.

use crate::{Luid, SE_PRIVILEGE_USED_FOR_ACCESS};

const PRIVILEGE_SET_ALL_NECESSARY: u32 = 1;
const HEADER_LEN: usize = 8;
const ENTRY_LEN: usize = 12;

/// Whether the subject holds every privilege of the set, or one of them if one is enough. A
/// privilege that counted is marked as used for the access.
///
/// # Safety
/// `set` is a `PRIVILEGE_SET`, readable and writable with all entries it says it has.
pub unsafe fn check(set: *mut u8, mut holds: impl FnMut(Luid) -> bool) -> bool {
    unsafe {
        let count = set.cast::<u32>().read_unaligned();
        let control = set.add(4).cast::<u32>().read_unaligned();
        let mut wanted = if control & PRIVILEGE_SET_ALL_NECESSARY != 0 { count } else { 1 };
        for index in 0..count as usize {
            if wanted == 0 {
                break;
            }
            let entry = set.add(HEADER_LEN + index * ENTRY_LEN);
            let luid = Luid {
                low: entry.cast::<u32>().read_unaligned(),
                high: entry.add(4).cast::<i32>().read_unaligned(),
            };
            if holds(luid) {
                let attributes = entry.add(8).cast::<u32>();
                attributes.write_unaligned(
                    attributes.read_unaligned() | SE_PRIVILEGE_USED_FOR_ACCESS,
                );
                wanted -= 1;
            }
        }
        wanted == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// The answer and the attributes afterwards, with privileges 1 and 3 held.
    fn answer(control: u32, privileges: &[u32]) -> (bool, Vec<u32>) {
        let mut set: Vec<u8> = [privileges.len() as u32, control].map(u32::to_le_bytes).concat();
        for low in privileges {
            set.extend([*low, 0, 2].map(u32::to_le_bytes).concat());
        }
        let held = |luid: Luid| luid.high == 0 && matches!(luid.low, 1 | 3);
        let answer = unsafe { check(set.as_mut_ptr(), held) };
        let attributes = set[HEADER_LEN..].chunks(ENTRY_LEN)
            .map(|entry| u32::from_le_bytes(entry[8..].try_into().unwrap()))
            .collect();
        (answer, attributes)
    }

    const USED: u32 = SE_PRIVILEGE_USED_FOR_ACCESS | 2;

    #[test]
    fn all_privileges_are_needed_when_the_set_says_so() {
        assert_eq!(answer(1, &[1, 3]), (true, [USED, USED].to_vec()));
        assert_eq!(answer(1, &[1, 2]), (false, [USED, 2].to_vec()));
        assert_eq!(answer(1, &[]).0, true);
    }

    #[test]
    fn one_privilege_is_enough_otherwise() {
        assert_eq!(answer(0, &[2, 1, 3]), (true, [2, USED, 2].to_vec()));
        assert!(!answer(0, &[2]).0);
        assert!(!answer(0, &[]).0);
    }
}
