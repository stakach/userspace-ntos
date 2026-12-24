//! `ObQuerySecurityDescriptorInfo` and `ObSetSecurityDescriptorInfo` for an object whose header
//! may hold no descriptor (ReactOS `se/sd.c:599-635`, `:872-902`, `ob/obsecure.c:951-962`).

use super::{
    parse_self_relative_descriptor, query_security_descriptor_bytes, set_security_descriptor_bytes,
};
use crate::{GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};
use alloc::vec::Vec;

const STATUS_INVALID_SECURITY_DESCR: u32 = 0xC000_0079;
const STATUS_NO_SECURITY_ON_OBJECT: u32 = 0xC000_00D7;
/// `RtlCreateSecurityDescriptorRelative`: revision 1, SE_SELF_RELATIVE, nothing present.
const EMPTY_DESCRIPTOR: [u8; 20] = {
    let mut bytes = [0; 20];
    bytes[0] = 1;
    bytes[3] = 0x80;
    bytes
};

/// The descriptor a query returns. An object without security reports an empty descriptor.
pub fn query_object_security(
    stored: Option<&[u8]>,
    security_information: u32,
) -> Result<Vec<u8>, u32> {
    query_security_descriptor_bytes(stored.unwrap_or(&EMPTY_DESCRIPTOR), security_information)
}

/// The descriptor to store after a set. The caller's descriptor must hold the owner and group it
/// asks to change; an object without security cannot gain one this way.
pub fn set_object_security(
    stored: Option<&[u8]>,
    security_information: u32,
    modification: &[u8],
) -> Result<Vec<u8>, u32> {
    let requested = parse_self_relative_descriptor(modification)?;
    if (security_information & OWNER_SECURITY_INFORMATION != 0 && requested.owner.is_none())
        || (security_information & GROUP_SECURITY_INFORMATION != 0 && requested.group.is_none())
    {
        return Err(STATUS_INVALID_SECURITY_DESCR);
    }
    let stored = stored.ok_or(STATUS_NO_SECURITY_ON_OBJECT)?;
    set_security_descriptor_bytes(stored, security_information, modification)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{public_default_security_descriptor, DACL_SECURITY_INFORMATION};

    const ALL: u32 =
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;

    #[test]
    fn an_object_without_security_reports_an_empty_descriptor_and_refuses_a_set() {
        assert_eq!(query_object_security(None, ALL).unwrap(), EMPTY_DESCRIPTOR);
        let public = public_default_security_descriptor().unwrap();
        assert_eq!(
            set_object_security(None, DACL_SECURITY_INFORMATION, &public),
            Err(STATUS_NO_SECURITY_ON_OBJECT)
        );
    }

    #[test]
    fn a_set_replaces_the_selected_component_only() {
        let stored = crate::DEFAULT_KEY_SECURITY_DESCRIPTOR;
        let public = public_default_security_descriptor().unwrap();
        let updated =
            set_object_security(Some(&stored[..]), DACL_SECURITY_INFORMATION, &public).unwrap();
        let part = |bytes: &[u8], information| query_object_security(Some(bytes), information);
        assert_eq!(
            part(&updated, DACL_SECURITY_INFORMATION),
            part(&public, DACL_SECURITY_INFORMATION)
        );
        assert_eq!(
            part(&updated, OWNER_SECURITY_INFORMATION),
            part(&stored[..], OWNER_SECURITY_INFORMATION)
        );
    }

    #[test]
    fn a_set_without_the_owner_or_group_it_names_is_invalid_even_with_no_security() {
        let public = public_default_security_descriptor().unwrap();
        let stored = crate::DEFAULT_KEY_SECURITY_DESCRIPTOR;
        for information in [OWNER_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION] {
            for stored in [None, Some(&stored[..])] {
                assert_eq!(
                    set_object_security(stored, information, &public),
                    Err(STATUS_INVALID_SECURITY_DESCR)
                );
            }
        }
    }
}
