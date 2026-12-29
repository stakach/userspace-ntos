use alloc::vec;
use alloc::vec::Vec;

use super::*;
use crate::rtl::caller_token::CallerToken;
use nt_security::{SEF_AVOID_OWNER_CHECK, SEF_DACL_AUTO_INHERIT};

const CLIENT: u64 = 0x30;
const PROCESS: u64 = 0x10;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
const STATUS_INVALID_HANDLE: u32 = 0xc000_0008;
const MAPPING: GenericMapping =
    GenericMapping { generic_read: 1, generic_write: 2, generic_execute: 4, generic_all: 7 };
const GENERIC_ALL: u32 = 0x1000_0000;
const LEGACY: SecurityAssignmentInheritance = SecurityAssignmentInheritance::Legacy;

const USER: u8 = 21;
const TEAM: u8 = 32;
const GROUP: u8 = 33;
const SERVER: u8 = 18;
const STRANGER: u8 = 99;

fn sid(last: u8) -> Vec<u8> {
    vec![1, 1, 0, 0, 0, 0, 0, 5, last, 0, 0, 0]
}

/// CREATOR OWNER.
fn creator_owner() -> Vec<u8> {
    vec![1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0]
}

fn ace(kind: u8, flags: u8, mask: u32, sid: &[u8]) -> Vec<u8> {
    let mut ace = vec![kind, flags];
    ace.extend((8 + sid.len() as u16).to_le_bytes());
    ace.extend(mask.to_le_bytes());
    ace.extend(sid);
    ace
}

fn acl(aces: &[Vec<u8>]) -> Vec<u8> {
    let body = aces.concat();
    // Revision 3 allows compound entries.
    let mut acl = vec![3, 0];
    acl.extend((8 + body.len() as u16).to_le_bytes());
    acl.extend((aces.len() as u16).to_le_bytes());
    acl.extend([0, 0]);
    acl.extend(body);
    acl
}

fn descriptor(owner: Option<u8>, group: Option<u8>, sacl: Option<&[u8]>, dacl: Option<&[u8]>) -> Vec<u8> {
    let mut out = vec![0; 20];
    out[0] = 1;
    let control = 0x8000 | if sacl.is_some() { 0x10 } else { 0 } | if dacl.is_some() { 4 } else { 0 };
    out[2..4].copy_from_slice(&u16::to_le_bytes(control));
    let (owner, group) = (owner.map(sid), group.map(sid));
    for (field, part) in [(4, owner.as_deref()), (8, group.as_deref()), (12, sacl), (16, dacl)] {
        if let Some(part) = part {
            let offset = out.len() as u32;
            out[field..field + 4].copy_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(part);
        }
    }
    out
}

fn part(descriptor: &[u8], field: usize) -> Option<&[u8]> {
    let offset = u32::from_le_bytes(descriptor[field..field + 4].try_into().unwrap()) as usize;
    (offset != 0).then(|| &descriptor[offset..])
}

/// The type, flags, mask and trustee of each entry of the DACL.
fn dacl_of(descriptor: &[u8]) -> Vec<(u8, u8, u32, u8)> {
    let acl = part(descriptor, 16).expect("a DACL");
    let mut offset = 8;
    (0..u16::from_le_bytes([acl[4], acl[5]]))
        .map(|_| {
            let ace = &acl[offset..];
            let size = usize::from(u16::from_le_bytes([ace[2], ace[3]]));
            offset += size;
            (ace[0], ace[1], u32::from_le_bytes(ace[4..8].try_into().unwrap()), ace[size - 4])
        })
        .collect()
}

struct Tokens {
    level: Option<u32>,
    default_dacl: Option<Vec<u8>>,
    privileges: Vec<u32>,
    modified: u8,
    opened: Vec<u64>,
    closed: Vec<u64>,
}

impl Default for Tokens {
    fn default() -> Self {
        Self {
            level: Some(2),
            default_dacl: Some(acl(&[ace(0, 0, GENERIC_ALL, &sid(TEAM))])),
            privileges: Vec::new(),
            modified: 1,
            opened: Vec::new(),
            closed: Vec::new(),
        }
    }
}

impl CallerToken for Tokens {
    fn open_thread_token(&mut self) -> Result<u64, u32> {
        panic!("the client's token is given")
    }
    fn open_process_token(&mut self) -> Result<u64, u32> {
        self.opened.push(PROCESS);
        Ok(PROCESS)
    }
    fn close(&mut self, handle: u64) {
        self.closed.push(handle);
    }
}

impl TokenAccess for Tokens {
    fn holds_privilege(&mut self, token: u64, privilege: u32) -> Result<bool, u32> {
        assert_eq!(token, CLIENT);
        Ok(self.privileges.contains(&privilege))
    }
}

impl TokenQuery for Tokens {
    fn query(&mut self, token: u64, class: u32, buffer: &mut [u8]) -> (u32, u32) {
        let base = buffer.as_ptr() as u64;
        let pointer = |part: Option<&[u8]>| {
            let mut out = part.map_or(0, |_| base + 8).to_le_bytes().to_vec();
            out.extend_from_slice(part.unwrap_or(&[]));
            out
        };
        let entries = |head: usize, entries: &[(u8, u32)]| {
            let mut out = vec![0; head + 16 * entries.len()];
            if head != 0 {
                out[0] = entries.len() as u8;
            }
            for (index, (last, attributes)) in entries.iter().enumerate() {
                let (at, to) = (head + 16 * index, base + out.len() as u64);
                out[at..at + 8].copy_from_slice(&to.to_le_bytes());
                out[at + 8..at + 12].copy_from_slice(&attributes.to_le_bytes());
                out.extend(sid(*last));
            }
            out
        };
        let data = match (token, class) {
            (CLIENT, TOKEN_USER) => entries(0, &[(USER, 0)]),
            (CLIENT, TOKEN_GROUPS) => entries(8, &[(TEAM, 0x0f), (GROUP, 0x07)]),
            (CLIENT, TOKEN_OWNER) => pointer(Some(&sid(USER))),
            (CLIENT, TOKEN_PRIMARY_GROUP) => pointer(Some(&sid(GROUP))),
            (CLIENT, TOKEN_DEFAULT_DACL) => pointer(self.default_dacl.as_deref()),
            (CLIENT, TOKEN_STATISTICS) => {
                let mut data = vec![0; 56];
                data[24] = if self.level.is_some() { 2 } else { 1 };
                data[28] = self.level.unwrap_or(0) as u8;
                data[48] = self.modified;
                data
            }
            (PROCESS, TOKEN_OWNER | TOKEN_PRIMARY_GROUP) => pointer(Some(&sid(SERVER))),
            _ => return (STATUS_INVALID_HANDLE, 0),
        };
        if buffer.len() < data.len() {
            return (STATUS_BUFFER_TOO_SMALL, data.len() as u32);
        }
        buffer[..data.len()].copy_from_slice(&data);
        (0, data.len() as u32)
    }
}

fn request<'a>(parent: Option<&'a [u8]>, creator: Option<&'a [u8]>) -> NewObjectSecurity<'a> {
    NewObjectSecurity {
        parent,
        creator,
        is_container: false,
        object_types: &[],
        inheritance: LEGACY,
        mapping: &MAPPING,
    }
}

#[test]
fn an_object_without_other_security_takes_it_from_the_token() {
    let result = new_object_security(&mut Tokens::default(), Some(CLIENT), &request(None, None)).unwrap();
    assert_eq!(part(&result, 4).unwrap()[8], USER);
    assert_eq!(part(&result, 8).unwrap()[8], GROUP);
    assert_eq!(dacl_of(&result), [(0, 0, 7, TEAM)]);
}

#[test]
fn inheritable_entries_of_the_parent_replace_the_default() {
    let parent = descriptor(
        Some(SERVER),
        Some(SERVER),
        None,
        Some(&acl(&[
            ace(0, 1, GENERIC_ALL, &creator_owner()),
            ace(0, 1, 1, &sid(STRANGER)),
            ace(0, 0, 7, &sid(SERVER)),
        ])),
    );
    let mut tokens = Tokens::default();
    let result = new_object_security(&mut tokens, Some(CLIENT), &request(Some(&parent), None)).unwrap();
    assert_eq!(dacl_of(&result), [(0, 0, 7, USER), (0, 0, 1, STRANGER)]);
    assert!(tokens.opened.is_empty());
}

#[test]
fn a_creators_dacl_is_used_with_its_generic_rights_mapped() {
    let creator = descriptor(None, None, None, Some(&acl(&[ace(1, 0, 0x8000_0000, &sid(STRANGER))])));
    let result =
        new_object_security(&mut Tokens::default(), Some(CLIENT), &request(None, Some(&creator))).unwrap();
    assert_eq!(dacl_of(&result), [(1, 0, 1, STRANGER)]);
}

#[test]
fn only_an_assignable_owner_is_accepted() {
    let named = |owner| descriptor(Some(owner), None, None, None);
    let mut tokens = Tokens::default();
    for owner in [USER, TEAM] {
        assert!(new_object_security(&mut tokens, Some(CLIENT), &request(None, Some(&named(owner)))).is_ok());
    }
    let stranger = named(STRANGER);
    for owner in [GROUP, STRANGER] {
        assert_eq!(
            new_object_security(&mut tokens, Some(CLIENT), &request(None, Some(&named(owner)))),
            Err(STATUS_INVALID_OWNER)
        );
    }
    let unchecked = NewObjectSecurity {
        inheritance: SecurityAssignmentInheritance::Extended { flags: SEF_AVOID_OWNER_CHECK },
        ..request(None, Some(&stranger))
    };
    assert!(new_object_security(&mut tokens, Some(CLIENT), &unchecked).is_ok());
    tokens.privileges.push(SE_RESTORE_PRIVILEGE);
    assert!(new_object_security(&mut tokens, Some(CLIENT), &request(None, Some(&stranger))).is_ok());
}

#[test]
fn auditing_needs_the_security_privilege() {
    let creator = descriptor(None, None, Some(&acl(&[ace(2, 0x40, 1, &sid(STRANGER))])), None);
    let mut tokens = Tokens::default();
    let request = request(None, Some(&creator));
    assert_eq!(new_object_security(&mut tokens, Some(CLIENT), &request), Err(STATUS_PRIVILEGE_NOT_HELD));
    tokens.privileges.push(SE_SECURITY_PRIVILEGE);
    let result = new_object_security(&mut tokens, Some(CLIENT), &request).unwrap();
    assert_eq!(part(&result, 12).unwrap()[8..10], [2, 0x40]);
}

#[test]
fn without_a_token_everything_must_be_named() {
    let open = acl(&[ace(0, 0, 1, &sid(STRANGER))]);
    let mut tokens = Tokens::default();
    let mut result = |creator: &[u8], flags| {
        let request = NewObjectSecurity {
            inheritance: SecurityAssignmentInheritance::Extended { flags },
            ..request(None, Some(creator))
        };
        new_object_security(&mut tokens, None, &request).map(|_| ())
    };
    let whole = descriptor(Some(USER), Some(GROUP), None, Some(&open));
    assert_eq!(result(&whole, SEF_AVOID_OWNER_CHECK), Ok(()));
    assert_eq!(result(&whole, 0), Err(STATUS_NO_TOKEN));
    for incomplete in [
        descriptor(None, Some(GROUP), None, Some(&open)),
        descriptor(Some(USER), None, None, Some(&open)),
        descriptor(Some(USER), Some(GROUP), None, None),
    ] {
        assert_eq!(result(&incomplete, SEF_AVOID_OWNER_CHECK), Err(STATUS_NO_TOKEN));
    }
}

#[test]
fn an_anonymous_client_is_refused() {
    let mut tokens = Tokens { level: Some(0), ..Tokens::default() };
    assert_eq!(
        new_object_security(&mut tokens, Some(CLIENT), &request(None, None)),
        Err(STATUS_BAD_IMPERSONATION_LEVEL)
    );
    tokens.level = None;
    assert!(new_object_security(&mut tokens, Some(CLIENT), &request(None, None)).is_ok());
}

#[test]
fn an_entry_for_the_server_is_given_to_the_process() {
    // Compound: CREATOR OWNER SERVER may act for CREATOR OWNER.
    let mut compound = vec![4, 1, 36, 0];
    compound.extend(1u32.to_le_bytes());
    compound.extend([1, 0, 0, 0]);
    compound.extend([1, 1, 0, 0, 0, 0, 0, 3, 2, 0, 0, 0]);
    compound.extend(creator_owner());
    let parent = descriptor(None, None, None, Some(&acl(&[compound])));
    let mut tokens = Tokens::default();
    let result = new_object_security(&mut tokens, Some(CLIENT), &request(Some(&parent), None)).unwrap();
    let ace = &part(&result, 16).unwrap()[8..44];
    assert_eq!((ace[0], &ace[12..24], &ace[24..36]), (4, &sid(SERVER)[..], &sid(USER)[..]));
    assert_eq!((tokens.opened, tokens.closed), (vec![PROCESS], vec![PROCESS]));
}

#[test]
fn a_new_instance_is_made_only_after_a_change() {
    let mut tokens = Tokens::default();
    let id = [1, 0, 0, 0, 0, 0, 0, 0];
    let request = request(None, None);
    let mut instance = |changed, old: &[u8; 8]| {
        let (id, result) = new_instance_security(&mut tokens, CLIENT, changed, old, &request);
        (id, result.unwrap().is_some())
    };
    assert_eq!(instance(false, &id), (Some(id), false));
    assert_eq!(instance(true, &id), (Some(id), true));
    assert_eq!(instance(false, &[9; 8]), (Some(id), true));
}

fn update<'a>(information: u32, modification: &'a [u8]) -> ObjectSecurityUpdate<'a> {
    ObjectSecurityUpdate { information, modification, auto_inherit_flags: 0, mapping: Some(&MAPPING) }
}

#[test]
fn an_update_maps_rights_and_checks_the_owner() {
    let old = acl(&[ace(0, 0x10, 1, &sid(TEAM))]);
    let current = descriptor(Some(SERVER), Some(SERVER), None, Some(&old));
    let new = acl(&[ace(0, 0, GENERIC_ALL, &sid(STRANGER))]);
    let modification = descriptor(Some(STRANGER), None, None, Some(&new));
    let mut tokens = Tokens::default();
    let changed = updated_object_security(
        &mut tokens, None, &current, &update(DACL_SECURITY_INFORMATION, &modification),
    )
    .unwrap();
    assert_eq!(dacl_of(&changed), [(0, 0, 7, STRANGER)]);
    assert_eq!(part(&changed, 4).unwrap()[8], SERVER);

    let kept = ObjectSecurityUpdate {
        auto_inherit_flags: SEF_DACL_AUTO_INHERIT,
        ..update(DACL_SECURITY_INFORMATION, &modification)
    };
    let changed = updated_object_security(&mut tokens, None, &current, &kept).unwrap();
    assert_eq!(dacl_of(&changed), [(0, 0, 7, STRANGER), (0, 0x10, 1, TEAM)]);

    let owner = update(OWNER_SECURITY_INFORMATION, &modification);
    let mut set = |token| updated_object_security(&mut tokens, token, &current, &owner).map(|_| ());
    assert_eq!(set(None), Err(STATUS_NO_TOKEN));
    assert_eq!(set(Some(CLIENT)), Err(STATUS_INVALID_OWNER));
    let mut restoring = Tokens { privileges: vec![SE_RESTORE_PRIVILEGE], ..Tokens::default() };
    let changed = updated_object_security(&mut restoring, Some(CLIENT), &current, &owner).unwrap();
    assert_eq!(part(&changed, 4).unwrap()[8], STRANGER);
}

#[test]
fn an_update_cannot_take_the_owner_or_group_away() {
    let current = descriptor(Some(SERVER), Some(SERVER), None, None);
    let nothing = descriptor(None, None, None, None);
    let mut set = |information| {
        updated_object_security(
            &mut Tokens::default(), Some(CLIENT), &current, &update(information, &nothing),
        )
    };
    assert_eq!(set(1), Err(STATUS_INVALID_OWNER));
    assert_eq!(set(2), Err(STATUS_INVALID_PRIMARY_GROUP));
}

#[test]
fn a_descriptor_is_built_from_ace_data() {
    let (user, team) = (sid(USER), sid(TEAM));
    let entry = |kind, inherit_flags, ace_flags, sid| AceData { kind, inherit_flags, ace_flags, mask: 3, sid };
    let aces = [entry(0, 1, 0, &user), entry(2, 0, 0x40, &team), entry(1, 0, 0, &team)];
    let mut block = descriptor_from_aces(&aces, Some(&user), None).unwrap();
    place_descriptor(&mut block, 0x7000);
    assert_eq!(block[..4], [1, 0, 0x14, 0]);
    let pointer = |at: usize| u64::from_le_bytes(block[at..at + 8].try_into().unwrap());
    let at = |field| &block[(pointer(field) - 0x7000) as usize..];
    assert_eq!(at(8)[..12], user[..]);
    assert_eq!(pointer(16), 0);
    let mut sacl = acl(&[ace(2, 0x40, 3, &team)]);
    let mut dacl = acl(&[ace(0, 1, 3, &user), ace(1, 0, 3, &team)]);
    (sacl[0], dacl[0]) = (2, 2);
    assert_eq!(at(24)[..sacl.len()], sacl[..]);
    assert_eq!(at(32), dacl);

    let empty = descriptor_from_aces(&[], None, None).unwrap();
    assert_eq!((empty.len(), &empty[2..4]), (40, &[0, 0][..]));
    for bad in [entry(4, 0, 0, &user), entry(0, 0x20, 0, &user), entry(0, 0, 0x40, &user)] {
        assert_eq!(descriptor_from_aces(&[bad], None, None), Err(STATUS_INVALID_PARAMETER));
    }
}
