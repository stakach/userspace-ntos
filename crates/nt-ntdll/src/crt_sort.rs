//! Raw-array CRT sorting and searching shared by ntdll's `qsort`/`qsort_s` and
//! `bsearch`/`bsearch_s` exports. Callers adapt their C comparator (and secure context) into the
//! closure; these cores own validation, element addressing and the algorithms.
//!
//! Validation follows Wine's ntdll `qsort_s`/`bsearch_s`: a missing comparator, a zero width, a
//! null base with elements or an overflowing `count * width` leaves the array untouched or finds
//! nothing. Nothing here writes `errno`.

/// `qsort_s` core: sort `count` elements of `width` bytes in place by `compare(a, b)`.
///
/// # Safety
/// `base` is null or writable for `count * width` bytes; `compare` reads only its arguments.
pub unsafe fn qsort_s<F: FnMut(*const u8, *const u8) -> i32>(
    base: *mut u8,
    count: usize,
    width: usize,
    compare: Option<F>,
) {
    let Some(mut compare) = compare else { return };
    if width == 0 || (base.is_null() && count != 0) || count.checked_mul(width).is_none() {
        return;
    }
    // Insertion sort by adjacent swaps: stable, allocation-free and in place, which suits the
    // small arrays ntdll callers sort.
    let element = |index: usize| unsafe { base.add(index * width) };
    for next in 1..count {
        let mut slot = next;
        while slot > 0 && compare(element(slot - 1), element(slot)) > 0 {
            unsafe { core::ptr::swap_nonoverlapping(element(slot - 1), element(slot), width) };
            slot -= 1;
        }
    }
}

/// `bsearch_s` core: binary-search `count` sorted elements of `width` bytes, where
/// `compare(element)` orders the caller's key against `element`. Probes match Wine's
/// inclusive-midpoint search, so duplicates resolve to the same element.
///
/// # Safety
/// `base` is null or readable for `count * width` bytes.
pub unsafe fn bsearch_s<F: FnMut(*const u8) -> i32>(
    base: *const u8,
    count: usize,
    width: usize,
    compare: Option<F>,
) -> *const u8 {
    let Some(mut compare) = compare else {
        return core::ptr::null();
    };
    if width == 0 || base.is_null() {
        return core::ptr::null();
    }
    let (mut min, mut max) = (0isize, count as isize - 1);
    while min <= max {
        let cursor = min + (max - min) / 2;
        let element = unsafe { base.add(cursor as usize * width) };
        match compare(element).cmp(&0) {
            core::cmp::Ordering::Equal => return element,
            core::cmp::Ordering::Less => max = cursor - 1,
            core::cmp::Ordering::Greater => min = cursor + 1,
        }
    }
    core::ptr::null()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(element: *const u8) -> i32 {
        unsafe { element.cast::<i32>().read_unaligned() }
    }

    fn ascending(a: *const u8, b: *const u8) -> i32 {
        read(a).cmp(&read(b)) as i32
    }

    fn sort(values: &mut [i32], count: usize, width: usize) {
        unsafe { qsort_s(values.as_mut_ptr().cast(), count, width, Some(ascending)) };
    }

    #[test]
    fn qsort_s_sorts_elements_by_the_comparator() {
        let mut values = [5, -3, 9, 0, 5, 1];
        sort(&mut values, 6, 4);
        assert_eq!(values, [-3, 0, 1, 5, 5, 9]);
        let mut descending = [1, 4, 2];
        unsafe {
            qsort_s(
                descending.as_mut_ptr().cast::<u8>(),
                3,
                4,
                Some(|a, b| ascending(b, a)),
            )
        };
        assert_eq!(descending, [4, 2, 1]);
    }

    #[test]
    fn qsort_s_rejects_invalid_shapes_without_touching_the_array() {
        let mut values = [3, 2, 1];
        sort(&mut values, 3, 0);
        sort(&mut values, usize::MAX / 2, 4);
        sort(&mut values, 1, 4);
        unsafe { qsort_s(values.as_mut_ptr().cast(), 3, 4, None::<fn(_, _) -> i32>) };
        assert_eq!(values, [3, 2, 1]);
        unsafe { qsort_s(core::ptr::null_mut(), 0, 4, Some(ascending)) };
    }

    fn find(values: &[i32], key: i32) -> Option<usize> {
        let found = unsafe {
            bsearch_s(
                values.as_ptr().cast(),
                values.len(),
                4,
                Some(|element| key.cmp(&read(element)) as i32),
            )
        };
        (!found.is_null()).then(|| (found as usize - values.as_ptr() as usize) / 4)
    }

    #[test]
    fn bsearch_s_finds_with_wine_probe_order() {
        let values = [1, 3, 3, 3, 7, 9];
        assert_eq!(find(&values, 1), Some(0));
        assert_eq!(find(&values, 9), Some(5));
        // Wine probes min + (max - min) / 2 = 2 first.
        assert_eq!(find(&values, 3), Some(2));
        assert_eq!(find(&values, 4), None);
        assert_eq!(find(&[], 4), None);
    }

    #[test]
    fn bsearch_s_rejects_missing_comparator_or_width() {
        let values = [1, 2];
        let base = values.as_ptr().cast::<u8>();
        let key_one = |element| 1.cmp(&read(element)) as i32;
        assert!(unsafe { bsearch_s(base, 2, 0, Some(key_one)) }.is_null());
        assert!(unsafe { bsearch_s(base, 2, 4, None::<fn(_) -> i32>) }.is_null());
        assert!(!unsafe { bsearch_s(base, 2, 4, Some(key_one)) }.is_null());
    }
}
