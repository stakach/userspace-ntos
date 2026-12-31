use super::*;

/// Owner (12 bytes) at 0x14, group (16 bytes) at 0x20, DACL (10 bytes in use) at 0x30.
fn relative() -> [u8; 0x40] {
    let mut bytes = [0u8; 0x40];
    bytes[0] = 1;
    bytes[2..4].copy_from_slice(&(SE_SELF_RELATIVE | 0x0004 | SE_GROUP_DEFAULTED).to_le_bytes());
    for (field, offset) in [(4, 0x14u32), (8, 0x20), (16, 0x30)] {
        bytes[field..field + 4].copy_from_slice(&offset.to_le_bytes());
    }
    bytes[0x15] = 1;
    bytes[0x21] = 2;
    bytes[0x32] = 10;
    bytes
}

#[test]
fn a_self_relative_descriptor_names_its_parts_by_offset() {
    let bytes = relative();
    let at = bytes.as_ptr();
    let (mut sid, mut defaulted, mut present) = (core::ptr::null_mut(), 9u8, 9u8);
    unsafe {
        assert_eq!(get_owner(at, &mut sid, &mut defaulted), 0);
        assert_eq!((sid.cast_const(), defaulted), (at.add(0x14), 0));
        assert_eq!(get_group(at, &mut sid, &mut defaulted), 0);
        assert_eq!((sid.cast_const(), defaulted), (at.add(0x20), 1));
        assert_eq!(get_acl(at, DescriptorAcl::Dacl, &mut present, &mut sid, &mut defaulted), 0);
        assert_eq!((present, sid.cast_const(), defaulted), (1, at.add(0x30), 0));
        assert!(part(at, DescriptorPart::Sacl).is_null());
        // 0x14 + 12 + 16 + 10 rounded up to 12.
        assert_eq!(length(at), 0x14 + 12 + 16 + 12);
    }
}

#[test]
fn an_absent_acl_leaves_the_outputs_alone() {
    let bytes = relative();
    let (mut present, mut acl, mut defaulted) = (9u8, 0x77 as *mut u8, 9u8);
    let status = unsafe {
        get_acl(bytes.as_ptr(), DescriptorAcl::Sacl, &mut present, &mut acl, &mut defaulted)
    };
    assert_eq!((status, present, acl as usize, defaulted), (0, 0, 0x77, 9));
}

#[test]
fn an_absolute_descriptor_holds_pointers() {
    let parts = relative();
    let mut header = [0u64; 5];
    let at = header.as_mut_ptr().cast::<u8>();
    unsafe {
        at.write(1);
        header[1] = parts.as_ptr().add(0x14) as u64;
        assert_eq!(part(at, DescriptorPart::Owner).cast_const(), parts.as_ptr().add(0x14));
        assert!(part(at, DescriptorPart::Group).is_null());
        assert_eq!(length(at), 0x28 + 12);
        header[4] = parts.as_ptr().add(0x30) as u64;
        assert_eq!(length(at), 0x28 + 12 + 12);
    }
}

#[test]
fn a_missing_or_unknown_descriptor_is_refused_and_outputs_are_optional() {
    let none = core::ptr::null_mut();
    unsafe {
        assert_eq!(get_owner(core::ptr::null(), none, none.cast()), 0xC000_000D);
        assert_eq!(get_owner([2u8; 4].as_ptr(), none, none.cast()), 0xC000_0058);
        let bytes = relative();
        assert_eq!(get_owner(bytes.as_ptr(), core::ptr::null_mut(), none.cast()), 0);
    }
}

/// Owner S-1-5-18, group S-1-5-32-544, a DACL with one ACE that allows the owner all.
fn valid() -> [u8; 0x4C] {
    let mut bytes = [0u8; 0x4C];
    bytes[0] = 1;
    bytes[2..4].copy_from_slice(&(SE_SELF_RELATIVE | SE_DACL_PRESENT).to_le_bytes());
    for (field, offset) in [(4, 0x14u32), (8, 0x20), (16, 0x30)] {
        bytes[field..field + 4].copy_from_slice(&offset.to_le_bytes());
    }
    let system = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    bytes[0x14..0x20].copy_from_slice(&system);
    bytes[0x20..0x30].copy_from_slice(&[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0]);
    bytes[0x30..0x40].copy_from_slice(&[2, 0, 28, 0, 1, 0, 0, 0, 0, 0, 20, 0, 0xFF, 1, 0x1F, 0]);
    bytes[0x40..].copy_from_slice(&system);
    bytes
}

#[test]
fn a_relative_descriptor_is_valid_only_within_its_bytes() {
    let is_valid = |bytes: &[u8], length: usize, required| unsafe {
        valid_relative(bytes.as_ptr(), length as u32, required)
    };
    let good = valid();
    assert!(is_valid(&good, 0x4C, 3));
    assert!(!is_valid(&good, 0x48, 0), "the ACL ends behind the buffer");
    assert!(!is_valid(&good, 0x10, 0));
    assert!(unsafe { !valid_relative(core::ptr::null(), 0x4C, 0) });
    let with = |at: usize, value: u8| {
        let mut bytes = good;
        bytes[at] = value;
        bytes
    };
    assert!(!is_valid(&with(3, 0), 0x4C, 0), "absolute");
    assert!(is_valid(&with(4, 0), 0x4C, 0), "no owner");
    assert!(!is_valid(&with(4, 0), 0x4C, OWNER_SECURITY_INFORMATION));
    assert!(!is_valid(&with(4, 0x15), 0x4C, 0), "not aligned");
    assert!(!is_valid(&with(0x15, 15), 0x4C, 0), "the owner ends behind the buffer");
    assert!(!is_valid(&with(0x3A, 24), 0x4C, 0), "the entry ends behind its list");
}

#[test]
fn an_absolute_descriptor_points_to_the_callers_copies() {
    let source = valid();
    let (mut header, mut owner, mut group, mut dacl) = ([0xEEu8; 0x28], [0; 12], [0; 16], [0; 28]);
    let mut sizes = [0u32; 5];
    let place = |address: *mut u8, size: &mut u32| PartBuffer { address, size };
    let call = |sizes: &mut [u32; 5], out: [*mut u8; 5]| unsafe {
        let [absolute, first, second, third, fourth] = sizes;
        make_absolute(
            source.as_ptr(),
            place(out[0], absolute),
            [
                place(out[1], first),
                place(out[2], second),
                place(out[3], third),
                place(out[4], fourth),
            ],
        )
    };
    let null = core::ptr::null_mut();
    assert_eq!(call(&mut sizes, [null; 5]), STATUS_BUFFER_TOO_SMALL);
    assert_eq!(sizes, [0x28, 12, 16, 0, 28]);
    let out =
        [header.as_mut_ptr(), owner.as_mut_ptr(), group.as_mut_ptr(), null, dacl.as_mut_ptr()];
    sizes[4] -= 1;
    assert_eq!(call(&mut sizes, out), STATUS_BUFFER_TOO_SMALL);
    assert_eq!(unsafe { header.as_ptr().read_volatile() }, 0xEE, "nothing is copied");
    assert_eq!(call(&mut sizes, out), STATUS_SUCCESS);
    unsafe {
        let at = header.as_ptr();
        assert_eq!(control(at), SE_DACL_PRESENT);
        assert_eq!(part(at, DescriptorPart::Owner), out[1]);
        assert_eq!(part(at, DescriptorPart::Group), out[2]);
        assert!(part(at, DescriptorPart::Sacl).is_null());
        assert_eq!(part(at, DescriptorPart::Dacl), out[4]);
        assert!(equal_sid(out[1], source.as_ptr().add(0x14)));
        assert!(!equal_sid(out[1], out[2]));
        assert!(!equal_sid(out[1], null));
    }
    assert_eq!(dacl[..], source[0x30..]);
}
