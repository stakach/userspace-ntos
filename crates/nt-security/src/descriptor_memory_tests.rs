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
