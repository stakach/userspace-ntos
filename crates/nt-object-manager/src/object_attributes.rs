//! `ObpCaptureObjectCreateInformation` and `ObpLookupObjectName`: what OBJECT_ATTRIBUTES and the
//! name in it may hold, and how the name is compared.

pub const OBJ_CASE_INSENSITIVE: u32 = 0x40;
/// `sizeof(OBJECT_ATTRIBUTES)` on x64.
pub const OBJECT_ATTRIBUTES_LENGTH: u32 = 0x30;

const VALID_ATTRIBUTES: u32 = 0x7f2;
const KERNEL_HANDLE: u32 = 0x200;
/// A ReactOS extension.
pub(crate) const KERNEL_EXCLUSIVE: u32 = 0x10000;

pub(crate) const fn attributes_are_known(attributes: u32) -> bool {
    attributes & !(VALID_ATTRIBUTES | KERNEL_EXCLUSIVE) == 0
}

/// A program cannot get a kernel handle. Asking for one is no error: the attribute is ignored.
pub const fn user_mode_attributes(attributes: u32) -> u32 {
    attributes & !(KERNEL_HANDLE | KERNEL_EXCLUSIVE)
}

/// Anything else is `STATUS_INVALID_PARAMETER`, whatever the service or the object's type.
pub const fn object_attributes_are_valid(length: u32, attributes: u32) -> bool {
    length == OBJECT_ATTRIBUTES_LENGTH && attributes_are_known(attributes)
}

/// Whether the object gets a name. Without one it is private to its handles, and a root directory
/// makes no sense: `STATUS_OBJECT_NAME_INVALID`.
pub const fn name_presence(root_directory: u64, has_name: bool) -> Result<bool, u32> {
    if !has_name && root_directory != 0 {
        return Err(0xC000_0033);
    }
    Ok(has_name)
}

/// Whether names of a type are compared without case. Directories, symbolic links and I/O
/// objects always are (`ObpCaseInsensitive`, which the registry leaves on); the others only on
/// request.
pub const fn name_ignores_case(type_ignores_case: bool, attributes: u32) -> bool {
    type_ignores_case || attributes & OBJ_CASE_INSENSITIVE != 0
}

/// The root directory is `\\` alone. Every other name is components between single separators.
pub fn object_path_is_well_formed(path: &[u8], component_limit: usize) -> bool {
    if path == b"\\" {
        return true;
    }
    path.strip_prefix(b"\\")
        .unwrap_or(path)
        .split(|&unit| unit == b'\\')
        .all(|component| !component.is_empty() && component.len() <= component_limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_object_needs_no_name_but_a_root_directory_does() {
        assert_eq!(name_presence(0, false), Ok(false));
        assert_eq!(name_presence(0, true), Ok(true));
        assert_eq!(name_presence(0x40, true), Ok(true));
        assert_eq!(name_presence(0x40, false), Err(0xc000_0033));
    }

    #[test]
    fn only_the_exact_length_and_known_attributes_are_accepted() {
        assert!(object_attributes_are_valid(0x30, 0));
        assert!(object_attributes_are_valid(0x30, 0x7f2));
        for length in [0, 0x18, 0x2f, 0x31, 0x38, u32::MAX] {
            assert!(!object_attributes_are_valid(length, 0), "{length:#x}");
        }
        for attributes in [1, 4, 8, 0x800, 0x1000, 0x8000_0000] {
            assert!(!object_attributes_are_valid(0x30, attributes), "{attributes:#x}");
        }
    }

    #[test]
    fn a_user_mode_request_loses_the_kernel_attributes() {
        assert_eq!(user_mode_attributes(0x1_0242), 0x42);
        assert_eq!(user_mode_attributes(0x1f2), 0x1f2);
    }

    #[test]
    fn a_type_or_the_caller_can_ask_for_names_without_case() {
        assert!(!name_ignores_case(false, 0x82));
        assert!(name_ignores_case(false, 0xc2));
        assert!(name_ignores_case(true, 0));
    }

    #[test]
    fn the_root_directory_has_a_name_of_its_own() {
        for path in [&b"\\"[..], b"\\Device", b"\\Device\\Null", b"Global\\Event", b"Event"] {
            assert!(object_path_is_well_formed(path, 8), "{path:?}");
        }
        for path in [&b""[..], b"\\\\", b"\\Device\\", b"\\\\Device", b"A\\\\B", b"123456789"] {
            assert!(!object_path_is_well_formed(path, 8), "{path:?}");
        }
    }
}
