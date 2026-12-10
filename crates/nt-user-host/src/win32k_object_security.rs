//! Bounded, pointer-free descriptor transfer for win32k object-security assignment.
//!
//! Two producers fill the packet: win32k's `ObAssignSecurity` import names an explicit parent
//! descriptor (a Desktop parsed under its WindowStation), and `ObInsertObject` names the
//! ObjectAttributes `(RootDirectory, ObjectName)` captured at `ObCreateObject`. Root resolves that
//! name to its parent Directory descriptor before assignment, as `ObInsertObject` reads
//! `ObjectNameInfo->Directory` (`ob/obhandle.c:3180-3195`).

use alloc::vec::Vec;
use nt_object_manager::win32k_ob::ObKind;
use nt_object_manager::win32k_user_objects::{UserObjectStore, USER_OBJECT_CREATE_NAME_MAX};
use nt_security::{
    assign_object_security_with_audit, CapturedSubjectTokens, GenericMapping,
    ObjectSecurityAssignment, ProcessorMode, SecurityAssignmentAudit, SecurityAssignmentClient,
    SecurityAssignmentInheritance,
};

pub const MAX_DESCRIPTOR_LEN: usize =
    nt_object_manager::win32k_user_objects::OB_SECURITY_DESCRIPTOR_MAX;
/// UTF-16LE bytes of one captured ObjectAttributes name.
pub const MAX_NAME_LEN: usize = 2 * USER_OBJECT_CREATE_NAME_MAX;
pub const HEADER_LEN: usize = 48;
pub const MAX_PACKET_LEN: usize = HEADER_LEN + 2 * MAX_DESCRIPTOR_LEN + MAX_NAME_LEN;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;
const STATUS_INVALID_HANDLE: u32 = 0xc000_0008;
const STATUS_OBJECT_NAME_INVALID: u32 = 0xc000_0033;

/// The ObjectAttributes name whose parent Directory supplies the inherited descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssignmentDirectory<'a> {
    /// The creator's RootDirectory handle, resolved in the creating caller's handle table.
    pub root: u64,
    /// UTF-16LE ObjectName bytes.
    pub name: &'a [u8],
}

impl AssignmentDirectory<'_> {
    fn validate(&self) -> Result<(), u32> {
        if self.name.is_empty() || self.name.len() % 2 != 0 || self.name.len() > MAX_NAME_LEN {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(())
    }

    /// The name as the executive namespace spells paths: lower-case ASCII. A name the namespace
    /// cannot hold is refused rather than truncated.
    pub fn ascii_path(&self) -> Result<Vec<u8>, u32> {
        self.validate()?;
        let mut path = Vec::new();
        path.try_reserve_exact(self.name.len() / 2)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        for unit in self.name.chunks_exact(2) {
            let unit = u16::from_le_bytes([unit[0], unit[1]]);
            let byte = u8::try_from(unit).map_err(|_| STATUS_OBJECT_NAME_INVALID)?;
            if byte == 0 || !byte.is_ascii() {
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            path.push(byte.to_ascii_lowercase());
        }
        Ok(path)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssignmentPacket<'a> {
    pub object: u64,
    pub object_type: u64,
    pub access_state: u64,
    pub parent: Option<&'a [u8]>,
    pub creator: Option<&'a [u8]>,
    /// Mutually exclusive with `parent`: root derives the parent from this name.
    pub directory: Option<AssignmentDirectory<'a>>,
}

impl AssignmentPacket<'_> {
    pub fn encoded_len(&self) -> Result<usize, u32> {
        let parent = self.parent.map_or(0, |bytes| bytes.len());
        let creator = self.creator.map_or(0, |bytes| bytes.len());
        let name = self.directory.map_or(0, |directory| directory.name.len());
        if self.object == 0
            || self.object_type == 0
            || parent > MAX_DESCRIPTOR_LEN
            || creator > MAX_DESCRIPTOR_LEN
            || self.parent.is_some_and(|bytes| bytes.is_empty())
            || self.creator.is_some_and(|bytes| bytes.is_empty())
            || (self.parent.is_some() && self.directory.is_some())
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if let Some(directory) = self.directory {
            directory.validate()?;
        }
        HEADER_LEN
            .checked_add(parent)
            .and_then(|len| len.checked_add(creator))
            .and_then(|len| len.checked_add(name))
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)
    }

    pub fn encode(&self, output: &mut [u8]) -> Result<(), u32> {
        let len = self.encoded_len()?;
        if output.len() != len {
            return Err(STATUS_INVALID_PARAMETER);
        }
        output[0..8].copy_from_slice(&self.object.to_le_bytes());
        output[8..16].copy_from_slice(&self.object_type.to_le_bytes());
        output[16..24].copy_from_slice(&self.access_state.to_le_bytes());
        let parent = self.parent.unwrap_or(&[]);
        let creator = self.creator.unwrap_or(&[]);
        let (root, name) = self
            .directory
            .map_or((0, &[][..]), |directory| (directory.root, directory.name));
        output[24..28].copy_from_slice(&(parent.len() as u32).to_le_bytes());
        output[28..32].copy_from_slice(&(creator.len() as u32).to_le_bytes());
        output[32..40].copy_from_slice(&root.to_le_bytes());
        output[40..44].copy_from_slice(&(name.len() as u32).to_le_bytes());
        output[44..48].fill(0);
        let creator_start = HEADER_LEN + parent.len();
        let name_start = creator_start + creator.len();
        output[HEADER_LEN..creator_start].copy_from_slice(parent);
        output[creator_start..name_start].copy_from_slice(creator);
        output[name_start..].copy_from_slice(name);
        Ok(())
    }
}

pub fn decode_assignment_packet(bytes: &[u8]) -> Result<AssignmentPacket<'_>, u32> {
    if bytes.len() < HEADER_LEN {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let word = |start| u64::from_le_bytes(bytes[start..start + 8].try_into().unwrap());
    let count = |start| u32::from_le_bytes(bytes[start..start + 4].try_into().unwrap()) as usize;
    let parent_len = count(24);
    let creator_len = count(28);
    let root = word(32);
    let name_len = count(40);
    if count(44) != 0
        || parent_len > MAX_DESCRIPTOR_LEN
        || creator_len > MAX_DESCRIPTOR_LEN
        || name_len > MAX_NAME_LEN
        || (name_len == 0 && root != 0)
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let parent_end = HEADER_LEN + parent_len;
    let creator_end = parent_end + creator_len;
    if creator_end + name_len != bytes.len() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let packet = AssignmentPacket {
        object: word(0),
        object_type: word(8),
        access_state: word(16),
        parent: (parent_len != 0).then_some(&bytes[HEADER_LEN..parent_end]),
        creator: (creator_len != 0).then_some(&bytes[parent_end..creator_end]),
        directory: (name_len != 0).then(|| AssignmentDirectory {
            root,
            name: &bytes[creator_end..],
        }),
    };
    packet.encoded_len()?;
    Ok(packet)
}

/// Evaluate with retained canonical tokens, deliver privilege decisions, then publish to the
/// uniquely owned body of `kind` (a parsed Desktop or an inserted WindowStation). A packet still
/// naming its directory has not had its parent resolved and is refused. Neither a failed policy
/// nor an ambiguous body mutates security.
pub fn assign_exact_user_object(
    table: &mut UserObjectStore,
    kind: ObKind,
    packet: AssignmentPacket<'_>,
    subject: &CapturedSubjectTokens<'_>,
    mapping: &GenericMapping,
    mode: ProcessorMode,
    deliver_audit: impl FnOnce(SecurityAssignmentAudit),
) -> Result<(), u32> {
    if kind == ObKind::Other || table.kind_by_body(packet.object) != Some(kind) {
        return Err(STATUS_INVALID_HANDLE);
    }
    if packet.directory.is_some() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let client = subject
        .client
        .as_ref()
        .map(|client| SecurityAssignmentClient {
            token: client.token,
            level: client.level,
        });
    // SeAssignSecurity treats only Directory objects as containers (ob/obsecure.c:561-564).
    let request = ObjectSecurityAssignment {
        primary: subject.primary,
        client,
        creator: packet.creator,
        parent: packet.parent,
        mapping,
        is_container: false,
        mode,
        object_type: None,
        inheritance: SecurityAssignmentInheritance::Legacy,
    };
    let mut audit = SecurityAssignmentAudit::default();
    let descriptor = assign_object_security_with_audit(&request, &mut audit);
    deliver_audit(audit);
    let descriptor = descriptor?;
    if descriptor.len() > MAX_DESCRIPTOR_LEN {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    if !table.set_security_descriptor_by_body(packet.object, kind, &descriptor) {
        return Err(STATUS_INVALID_HANDLE);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use nt_object_manager::win32k_user_objects::UserObjectName;
    use nt_security::{security_descriptor_bytes_for_access, AccessToken, Sid};

    #[test]
    fn descriptor_packet_roundtrips_without_pointer_contents() {
        let packet = AssignmentPacket {
            object: 0x1000,
            object_type: 0x2000,
            access_state: 0x3000,
            parent: Some(&[1, 2, 3]),
            creator: Some(&[4, 5]),
            directory: None,
        };
        let mut bytes = [0; HEADER_LEN + 5];
        packet.encode(&mut bytes).unwrap();
        assert_eq!(decode_assignment_packet(&bytes), Ok(packet));
    }

    #[test]
    fn descriptor_packet_rejects_truncation_and_oversize() {
        let packet = AssignmentPacket {
            object: 1,
            object_type: 2,
            access_state: 3,
            parent: None,
            creator: None,
            directory: None,
        };
        let mut bytes = [0; HEADER_LEN];
        packet.encode(&mut bytes).unwrap();
        assert!(decode_assignment_packet(&bytes[..HEADER_LEN - 1]).is_err());
        bytes[24..28].copy_from_slice(&((MAX_DESCRIPTOR_LEN + 1) as u32).to_le_bytes());
        assert!(decode_assignment_packet(&bytes).is_err());
        bytes[24..28].copy_from_slice(&1u32.to_le_bytes());
        assert!(decode_assignment_packet(&bytes).is_err());
    }

    fn mapping() -> GenericMapping {
        GenericMapping {
            generic_read: 0x1,
            generic_write: 0x2,
            generic_execute: 0x4,
            generic_all: 0x7,
        }
    }

    #[test]
    fn assignment_publishes_only_to_exact_pending_desktop() {
        let primary = AccessToken::system();
        let subject = CapturedSubjectTokens {
            primary: &primary,
            client: None,
            process_audit_id: 7,
        };
        let mut table = UserObjectStore::new();
        assert!(table
            .create(
                ObKind::WindowStation,
                0x5000,
                0x1000,
                None,
                UserObjectName::Unnamed,
                0
            )
            .is_ok());
        assert!(table
            .create(
                ObKind::Desktop,
                0xD000,
                0x2000,
                None,
                UserObjectName::Unnamed,
                0
            )
            .is_ok());
        let packet = AssignmentPacket {
            object: 0x2000,
            object_type: 0x3000,
            access_state: 0,
            parent: None,
            creator: None,
            directory: None,
        };
        let mut audited = false;
        assign_exact_user_object(
            &mut table,
            ObKind::Desktop,
            packet,
            &subject,
            &mapping(),
            ProcessorMode::UserMode,
            |_| audited = true,
        )
        .unwrap();
        assert!(audited);
        assert_eq!(
            table.security_descriptor_by_body(0x1000),
            Some((ObKind::WindowStation, None))
        );
        assert!(table
            .security_descriptor_by_body(0x2000)
            .unwrap()
            .1
            .is_some());
        let (identity, _) = table.insert(0x2000).unwrap();
        assert!(table
            .security_descriptor_for(0x2000, identity.generation)
            .unwrap()
            .is_some());
    }

    #[test]
    fn failed_assignment_preserves_pending_security() {
        let primary = AccessToken::system();
        let subject = CapturedSubjectTokens {
            primary: &primary,
            client: None,
            process_audit_id: 7,
        };
        let mut table = UserObjectStore::new();
        assert!(table
            .create(
                ObKind::Desktop,
                0xD000,
                0x2000,
                Some(&[1, 2]),
                UserObjectName::Unnamed,
                0
            )
            .is_ok());
        let packet = AssignmentPacket {
            object: 0x2000,
            object_type: 0x3000,
            access_state: 0,
            parent: None,
            creator: Some(&[0xff]),
            directory: None,
        };
        let mut audited = false;
        assert!(assign_exact_user_object(
            &mut table,
            ObKind::Desktop,
            packet,
            &subject,
            &mapping(),
            ProcessorMode::UserMode,
            |_| audited = true,
        )
        .is_err());
        assert!(audited);
        assert_eq!(
            table.security_descriptor_by_body(0x2000),
            Some((ObKind::Desktop, Some(&[1, 2][..])))
        );
        assert!(table
            .create(
                ObKind::WindowStation,
                0x5000,
                0x3000,
                None,
                UserObjectName::Unnamed,
                0
            )
            .is_ok());
        let wrong = AssignmentPacket {
            object: 0x3000,
            ..packet
        };
        assert_eq!(
            assign_exact_user_object(
                &mut table,
                ObKind::Desktop,
                wrong,
                &subject,
                &mapping(),
                ProcessorMode::UserMode,
                |_| panic!("wrong type must not reach policy"),
            ),
            Err(STATUS_INVALID_HANDLE)
        );
    }

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn insert_packet_carries_the_create_name_instead_of_a_parent() {
        let name = wide("\\Windows\\WindowStations\\Service-0x0-3e7$");
        let packet = AssignmentPacket {
            object: 0x1000,
            object_type: 0x2000,
            access_state: 0,
            parent: None,
            creator: Some(&[4, 5]),
            directory: Some(AssignmentDirectory {
                root: 0x44,
                name: &name,
            }),
        };
        let mut bytes = vec![0; packet.encoded_len().unwrap()];
        packet.encode(&mut bytes).unwrap();
        assert_eq!(decode_assignment_packet(&bytes), Ok(packet));
        assert_eq!(
            packet.directory.unwrap().ascii_path().unwrap(),
            b"\\windows\\windowstations\\service-0x0-3e7$".to_vec()
        );
        assert!(MAX_PACKET_LEN >= HEADER_LEN + 2 * MAX_DESCRIPTOR_LEN + MAX_NAME_LEN);

        let both = AssignmentPacket {
            parent: Some(&[1]),
            ..packet
        };
        assert_eq!(both.encoded_len(), Err(STATUS_INVALID_PARAMETER));
        let odd = AssignmentPacket {
            directory: Some(AssignmentDirectory {
                root: 0,
                name: &name[..3],
            }),
            ..packet
        };
        assert_eq!(odd.encoded_len(), Err(STATUS_INVALID_PARAMETER));
        let non_ascii = [0x3a, 0x04];
        let refused = AssignmentDirectory {
            root: 0,
            name: &non_ascii,
        };
        assert_eq!(refused.ascii_path(), Err(STATUS_OBJECT_NAME_INVALID));
    }

    /// A DACL-only descriptor of (SID bytes, mask, ACE flags) allow ACEs.
    fn dacl_descriptor(aces: &[(&[u8], u32, u8)]) -> Vec<u8> {
        let mut acl = vec![2, 0, 0, 0, aces.len() as u8, 0, 0, 0];
        for &(sid, mask, flags) in aces {
            acl.extend_from_slice(&[0, flags, (8 + sid.len()) as u8, 0]);
            acl.extend_from_slice(&mask.to_le_bytes());
            acl.extend_from_slice(sid);
        }
        let size = acl.len() as u16;
        acl[2..4].copy_from_slice(&size.to_le_bytes());
        let mut descriptor = vec![
            1, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0,
        ];
        descriptor.extend_from_slice(&acl);
        descriptor
    }

    const WORLD: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    const OBJECT_INHERIT_ACE: u8 = 0x01;

    fn window_station_with(creator: Option<&[u8]>, parent: Option<&[u8]>) -> Vec<u8> {
        let primary = AccessToken::system();
        let subject = CapturedSubjectTokens {
            primary: &primary,
            client: None,
            process_audit_id: 7,
        };
        let mut table = UserObjectStore::new();
        table
            .create(
                ObKind::WindowStation,
                0x5000,
                0x1000,
                creator,
                UserObjectName::InteractiveWindowStation,
                0,
            )
            .unwrap();
        let packet = AssignmentPacket {
            object: 0x1000,
            object_type: 0x5000,
            access_state: 0,
            parent,
            creator,
            directory: None,
        };
        assign_exact_user_object(
            &mut table,
            ObKind::WindowStation,
            packet,
            &subject,
            &mapping(),
            ProcessorMode::UserMode,
            |_| {},
        )
        .unwrap();
        table
            .security_descriptor_by_body(0x1000)
            .unwrap()
            .1
            .unwrap()
            .to_vec()
    }

    #[test]
    fn window_station_creator_dacl_gets_the_creators_owner_and_group() {
        // winlogon's CreateWinstaSecurity descriptor: a DACL, no owner and no group.
        let creator = dacl_descriptor(&[(&WORLD, 0x7, 0)]);
        let assigned =
            security_descriptor_bytes_for_access(&window_station_with(Some(&creator), None))
                .unwrap();
        let system = AccessToken::system();
        assert_eq!(assigned.owner, Some(system.owner.clone()));
        assert_eq!(assigned.group, Some(system.primary_group.clone()));
        let dacl = assigned.dacl.unwrap();
        assert_eq!(dacl.aces.len(), 1);
        assert_eq!(dacl.aces[0].sid, Sid::everyone());
    }

    #[test]
    fn window_station_without_creator_dacl_inherits_from_its_directory() {
        let parent = dacl_descriptor(&[(&WORLD, 0x1, OBJECT_INHERIT_ACE)]);
        let assigned =
            security_descriptor_bytes_for_access(&window_station_with(None, Some(&parent)))
                .unwrap();
        let dacl = assigned.dacl.unwrap();
        assert_eq!(dacl.aces.len(), 1);
        assert_eq!(dacl.aces[0].sid, Sid::everyone());
        assert!(!dacl.aces[0].inherit_only);
    }

    #[test]
    fn unresolved_directory_name_never_reaches_policy() {
        let primary = AccessToken::system();
        let subject = CapturedSubjectTokens {
            primary: &primary,
            client: None,
            process_audit_id: 7,
        };
        let mut table = UserObjectStore::new();
        table
            .create(
                ObKind::WindowStation,
                0x5000,
                0x1000,
                None,
                UserObjectName::Unnamed,
                0,
            )
            .unwrap();
        let name = wide("WinSta0");
        let packet = AssignmentPacket {
            object: 0x1000,
            object_type: 0x5000,
            access_state: 0,
            parent: None,
            creator: None,
            directory: Some(AssignmentDirectory {
                root: 0x44,
                name: &name,
            }),
        };
        assert_eq!(
            assign_exact_user_object(
                &mut table,
                ObKind::WindowStation,
                packet,
                &subject,
                &mapping(),
                ProcessorMode::UserMode,
                |_| panic!("unresolved parent")
            ),
            Err(STATUS_INVALID_PARAMETER)
        );
        assert_eq!(
            assign_exact_user_object(
                &mut table,
                ObKind::Desktop,
                AssignmentPacket {
                    directory: None,
                    ..packet
                },
                &subject,
                &mapping(),
                ProcessorMode::UserMode,
                |_| panic!("wrong kind")
            ),
            Err(STATUS_INVALID_HANDLE)
        );
    }
}
