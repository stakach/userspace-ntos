//! Bounded, pointer-free descriptor transfer for win32k object-security assignment.
//!
//! Two producers fill the packet: win32k's `ObAssignSecurity` import names an explicit parent
//! descriptor (a Desktop parsed under its WindowStation), and `ObInsertObject` names the
//! ObjectAttributes `(RootDirectory, ObjectName)` captured at `ObCreateObject`. Root resolves that
//! name to its parent Directory descriptor before assignment, as `ObInsertObject` reads
//! `ObjectNameInfo->Directory` (`ob/obhandle.c:3180-3195`).

use alloc::vec::Vec;
use nt_object_manager::win32k_ob::ObKind;
use nt_object_manager::win32k_user_objects::{
    UserObjectStore, USER_OBJECT_CREATE_NAME_MAX, USER_OBJECT_GENERATION_MAX,
};
use nt_security::{
    assign_object_security_with_audit, CapturedSubjectTokens, GenericMapping,
    ObjectSecurityAssignment, ProcessorMode, SecurityAssignmentAudit, SecurityAssignmentClient,
    SecurityAssignmentInheritance,
};

pub const MAX_DESCRIPTOR_LEN: usize =
    nt_object_manager::win32k_user_objects::OB_SECURITY_DESCRIPTOR_MAX;
/// UTF-16LE bytes of one captured ObjectAttributes name.
pub const MAX_NAME_LEN: usize = 2 * USER_OBJECT_CREATE_NAME_MAX;

/// The scalar fields of a non-null `OBJECT_ATTRIBUTES.ObjectName`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectNameHeader {
    pub length: u16,
    pub buffer: u64,
}

/// Classify the name header before the native provider reads any UTF-16 units.
/// `None` denotes either absent ObjectAttributes or a null ObjectName pointer.
pub fn classify_object_name_header(
    root: u64,
    header: Option<ObjectNameHeader>,
) -> Result<Option<(u64, usize)>, u32> {
    let Some(header) = header else {
        return if root == 0 {
            Ok(None)
        } else {
            Err(STATUS_OBJECT_NAME_INVALID)
        };
    };
    // ObpCaptureObjectName leaves an empty captured name unnamed, regardless of Buffer.
    if header.length == 0 {
        return Ok(None);
    }
    if header.length & 1 != 0 || header.buffer == 0 {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    let units = header.length as usize / 2;
    if units > USER_OBJECT_CREATE_NAME_MAX {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    Ok(Some((header.buffer, units)))
}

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

    /// The parent Directory path as the executive namespace spells it: lower-case ASCII.
    /// The final object leaf stays UTF-16 and need not fit the namespace's ASCII path model.
    pub fn ascii_parent_path(&self) -> Result<Vec<u8>, u32> {
        self.validate()?;
        let last_separator = self
            .name
            .chunks_exact(2)
            .enumerate()
            .filter_map(|(index, unit)| {
                (u16::from_le_bytes([unit[0], unit[1]]) == b'\\' as u16).then_some(index)
            })
            .last();
        let parent_units = match last_separator {
            Some(0) => 1,
            Some(index) => index,
            None => 0,
        };
        let mut path = Vec::new();
        path.try_reserve_exact(parent_units)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        for unit in self.name.chunks_exact(2).take(parent_units) {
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
    /// Exact USER object generation, distinct from the pool packet allocation generation.
    pub object_generation: u64,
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
            || self.object_generation == 0
            || self.object_generation > USER_OBJECT_GENERATION_MAX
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
        output[44..48].copy_from_slice(&(self.object_generation as u32).to_le_bytes());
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
    if count(44) == 0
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
        object_generation: count(44) as u64,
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
    let exact = table.identity(packet.object).is_some_and(|identity| {
        identity.kind == kind
            && identity.object_type == packet.object_type
            && identity.generation == packet.object_generation
    });
    if kind == ObKind::Other || !exact {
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
    if !table.set_security_descriptor_for(packet.object, packet.object_generation, &descriptor) {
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
    fn absent_and_empty_object_names_remain_unnamed() {
        assert_eq!(classify_object_name_header(0, None), Ok(None));
        assert_eq!(
            classify_object_name_header(
                0,
                Some(ObjectNameHeader {
                    length: 0,
                    buffer: 0
                })
            ),
            Ok(None)
        );
        assert_eq!(
            classify_object_name_header(
                0x44,
                Some(ObjectNameHeader {
                    length: 0,
                    buffer: 0
                })
            ),
            Ok(None)
        );
        assert_eq!(
            classify_object_name_header(
                0,
                Some(ObjectNameHeader {
                    length: 12,
                    buffer: 0x1000
                })
            ),
            Ok(Some((0x1000, 6)))
        );
    }

    #[test]
    fn root_without_object_name_is_invalid() {
        assert_eq!(
            classify_object_name_header(0x44, None),
            Err(STATUS_OBJECT_NAME_INVALID)
        );
    }

    #[test]
    fn odd_nonzero_object_name_length_is_invalid() {
        assert_eq!(
            classify_object_name_header(
                0,
                Some(ObjectNameHeader {
                    length: 3,
                    buffer: 0x1000
                })
            ),
            Err(STATUS_OBJECT_NAME_INVALID)
        );
    }

    #[test]
    fn nonzero_object_name_length_requires_buffer() {
        assert_eq!(
            classify_object_name_header(
                0,
                Some(ObjectNameHeader {
                    length: 12,
                    buffer: 0
                })
            ),
            Err(STATUS_OBJECT_NAME_INVALID)
        );
    }

    #[test]
    fn oversized_nonzero_object_name_length_is_refused() {
        for length in [258, 1026] {
            assert_eq!(
                classify_object_name_header(
                    0,
                    Some(ObjectNameHeader {
                        length,
                        buffer: 0x1000
                    })
                ),
                Err(STATUS_INSUFFICIENT_RESOURCES)
            );
        }
    }

    #[test]
    fn descriptor_packet_roundtrips_without_pointer_contents() {
        let packet = AssignmentPacket {
            object: 0x1000,
            object_type: 0x2000,
            object_generation: 1,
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
            object_generation: 1,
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
        bytes[24..28].fill(0);
        bytes[44..48].fill(0);
        assert_eq!(
            decode_assignment_packet(&bytes),
            Err(STATUS_INVALID_PARAMETER)
        );
        assert_eq!(
            AssignmentPacket {
                object_generation: USER_OBJECT_GENERATION_MAX + 1,
                ..packet
            }
            .encoded_len(),
            Err(STATUS_INVALID_PARAMETER)
        );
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
            object_type: 0xD000,
            object_generation: 2,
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
            object_type: 0xD000,
            object_generation: 1,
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

    #[test]
    fn retained_insert_assignment_refuses_a_recycled_pending_body() {
        let primary = AccessToken::system();
        let subject = CapturedSubjectTokens {
            primary: &primary,
            client: None,
            process_audit_id: 7,
        };
        let mut table = UserObjectStore::new();
        let body = 0x1000;
        let object_type = 0x5000;
        table
            .create(
                ObKind::WindowStation,
                object_type,
                body,
                None,
                UserObjectName::InteractiveWindowStation,
                0,
            )
            .unwrap();
        let original = table.pending_create_info(body).unwrap().identity;
        let retained = AssignmentPacket {
            object: original.body,
            object_type: original.object_type,
            object_generation: original.generation,
            access_state: 0,
            parent: None,
            creator: None,
            directory: None,
        };

        assert_eq!(
            table.dereference(body),
            Ok(nt_object_manager::win32k_user_objects::UserObjectRelease::Final(original))
        );
        table
            .create(
                ObKind::WindowStation,
                object_type,
                body,
                Some(&[0x5a]),
                UserObjectName::InteractiveWindowStation,
                0,
            )
            .unwrap();
        let replacement = table.pending_create_info(body).unwrap().identity;
        assert_ne!(replacement.generation, original.generation);

        let mut audited = false;
        assert_eq!(
            assign_exact_user_object(
                &mut table,
                ObKind::WindowStation,
                retained,
                &subject,
                &mapping(),
                ProcessorMode::UserMode,
                |_| audited = true,
            ),
            Err(STATUS_INVALID_HANDLE)
        );
        assert!(
            !audited,
            "a stale assignment must be rejected before policy"
        );
        let pending = table.pending_create_info(body).unwrap();
        assert_eq!(pending.identity, replacement);
        assert_eq!(pending.creator, Some(&[0x5a][..]));
    }

    #[test]
    fn exact_generation_assignment_can_update_an_inserted_window_station() {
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
                UserObjectName::InteractiveWindowStation,
                0,
            )
            .unwrap();
        let identity = table.insert(0x1000).unwrap().0;
        let packet = AssignmentPacket {
            object: identity.body,
            object_type: identity.object_type,
            object_generation: identity.generation,
            access_state: 0x2000,
            parent: None,
            creator: None,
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
        assert!(table
            .security_descriptor_for(identity.body, identity.generation)
            .unwrap()
            .is_some());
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
            object_generation: 1,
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
            packet.directory.unwrap().ascii_parent_path().unwrap(),
            b"\\windows\\windowstations".to_vec()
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
        let non_ascii = wide("\\名\\Station");
        let refused = AssignmentDirectory {
            root: 0,
            name: &non_ascii,
        };
        assert_eq!(refused.ascii_parent_path(), Err(STATUS_OBJECT_NAME_INVALID));
    }

    #[test]
    fn unicode_leaf_inherits_from_ascii_parent_directory() {
        let name = wide("\\Windows\\WindowStations\\名");
        let directory = AssignmentDirectory {
            root: 0,
            name: &name,
        };
        assert_eq!(
            directory.ascii_parent_path(),
            Ok(b"\\windows\\windowstations".to_vec())
        );
        let root_leaf = wide("\\名");
        assert_eq!(
            AssignmentDirectory {
                root: 0,
                name: &root_leaf
            }
            .ascii_parent_path(),
            Ok(b"\\".to_vec())
        );
        let relative_leaf = wide("名");
        assert_eq!(
            AssignmentDirectory {
                root: 0x44,
                name: &relative_leaf
            }
            .ascii_parent_path(),
            Ok(Vec::new())
        );
        let unsupported_parent = wide("\\Windows\\名\\Station");
        assert_eq!(
            AssignmentDirectory {
                root: 0,
                name: &unsupported_parent
            }
            .ascii_parent_path(),
            Err(STATUS_OBJECT_NAME_INVALID)
        );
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
            object_generation: 1,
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
            object_generation: 1,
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
