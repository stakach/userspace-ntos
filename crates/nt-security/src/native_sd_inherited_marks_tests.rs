use alloc::vec;
use alloc::vec::Vec;

use super::*;

const WORLD: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
const SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
const MAPPING: GenericMapping =
    GenericMapping { generic_read: 1, generic_write: 2, generic_execute: 4, generic_all: 7 };

fn allow(sid: &[u8; 12], mask: u32, flags: u8) -> Vec<u8> {
    let mut ace = vec![0, flags, 20, 0];
    ace.extend(mask.to_le_bytes());
    ace.extend(sid);
    ace
}

fn descriptor(control: u16, aces: &[Vec<u8>]) -> Vec<u8> {
    let body = aces.concat();
    let mut acl = vec![2, 0];
    acl.extend((8 + body.len() as u16).to_le_bytes());
    acl.extend((aces.len() as u16).to_le_bytes());
    acl.extend([0, 0]);
    acl.extend(body);
    build_self_relative_descriptor(DescriptorBuild {
        owner: Some(&SYSTEM),
        group: Some(&SYSTEM),
        sacl_present: false,
        sacl: None,
        dacl_present: true,
        dacl: Some(&acl),
        control,
    })
    .unwrap()
}

fn convert(parent: Option<&[u8]>, current: &[u8]) -> (Vec<u8>, u16) {
    let bytes = convert_to_auto_inherit(parent, current, None, false, &MAPPING).unwrap();
    let parsed = parse_self_relative_descriptor(&bytes).unwrap();
    let flags = native_acl_aces(parsed.dacl.unwrap()).map(|ace| ace[1]).collect();
    (flags, parsed.control & (SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED))
}

#[test]
fn inherited_aces_are_marked_in_place() {
    // The parent's generic mask was mapped when the object inherited it.
    let parent = descriptor(0, &[allow(&WORLD, 0x8000_0000, 1), allow(&SYSTEM, 7, 0)]);
    let current = descriptor(0, &[allow(&WORLD, 1, 0), allow(&SYSTEM, 7, 0)]);
    assert_eq!(convert(Some(&parent), &current), (vec![0x10, 0], SE_DACL_AUTO_INHERITED));
}

#[test]
fn each_inherited_ace_marks_one() {
    let parent = descriptor(0, &[allow(&WORLD, 1, 1), allow(&WORLD, 1, 1)]);
    let twice = descriptor(0, &[allow(&WORLD, 1, 0), allow(&WORLD, 1, 0)]);
    assert_eq!(convert(Some(&parent), &twice).0, [0x10, 0x10]);
    let once = descriptor(0, &[allow(&WORLD, 1, 0)]);
    assert_eq!(
        convert(Some(&parent), &once),
        (vec![0], SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED)
    );
}

#[test]
fn an_acl_the_parent_did_not_give_is_protected() {
    let parent = descriptor(0, &[allow(&WORLD, 1, 1)]);
    let current = descriptor(0, &[allow(&SYSTEM, 7, 0)]);
    assert_eq!(
        convert(Some(&parent), &current),
        (vec![0], SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED)
    );
}

#[test]
fn nothing_to_inherit_leaves_explicit_aces_open_to_inheritance() {
    let current = descriptor(0, &[allow(&SYSTEM, 7, 0)]);
    let private = descriptor(0, &[allow(&WORLD, 1, 0)]);
    for parent in [None, Some(private.as_slice())] {
        assert_eq!(convert(parent, &current), (vec![0], SE_DACL_AUTO_INHERITED));
    }
}

#[test]
fn a_converted_or_protected_acl_stays_as_it_is() {
    let parent = descriptor(0, &[allow(&WORLD, 1, 1)]);
    for control in [SE_DACL_AUTO_INHERITED, SE_DACL_PROTECTED] {
        let current = descriptor(control, &[allow(&WORLD, 1, 0)]);
        assert_eq!(convert(Some(&parent), &current), (vec![0], control | SE_DACL_AUTO_INHERITED));
    }
}

#[test]
fn an_owner_is_needed_for_creator_owner_aces() {
    let mut current = descriptor(0, &[]);
    current[4..8].fill(0);
    assert_eq!(
        convert_to_auto_inherit(None, &current, None, false, &MAPPING),
        Err(STATUS_INVALID_OWNER)
    );
}
