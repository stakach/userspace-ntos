//! Create and open decisions for an identity-bearing named object. The caller resolves the name in
//! the authoritative object namespace; this contract owns no second catalog.

const OBJ_OPENIF: u32 = 0x80;
const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
const STATUS_OBJECT_TYPE_MISMATCH: u32 = 0xC000_0024;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamedObjectAdmission {
    Create,
    Open(u64),
}

/// `existing` is the `(kind, identity)` already published at the requested name.
pub fn admit_named_create(
    existing: Option<(u8, u64)>,
    kind: u8,
    attributes: u32,
) -> Result<NamedObjectAdmission, u32> {
    let Some((existing_kind, identity)) = existing else {
        return Ok(NamedObjectAdmission::Create);
    };
    if existing_kind != kind {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    }
    if attributes & OBJ_OPENIF == 0 {
        return Err(STATUS_OBJECT_NAME_COLLISION);
    }
    if identity == 0 {
        return Err(STATUS_INVALID_HANDLE);
    }
    Ok(NamedObjectAdmission::Open(identity))
}

pub fn admit_named_open(existing: Option<(u8, u64)>, kind: u8) -> Result<u64, u32> {
    let (existing_kind, identity) = existing.ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
    if existing_kind != kind {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    }
    if identity == 0 {
        return Err(STATUS_INVALID_HANDLE);
    }
    Ok(identity)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVENT: u8 = 2;
    const MUTANT: u8 = 3;

    #[test]
    fn a_create_without_openif_collides_with_an_existing_name_of_any_type() {
        // ObInsertObject tests OBJ_OPENIF before the type (`ob/obhandle.c:3110-3142`).
        for kind in [EVENT, MUTANT] {
            assert_eq!(
                admit_named_create(Some((kind, 7)), EVENT, 0),
                Err(STATUS_OBJECT_NAME_COLLISION)
            );
        }
        assert_eq!(
            admit_named_create(Some((MUTANT, 7)), EVENT, OBJ_OPENIF),
            Err(STATUS_OBJECT_TYPE_MISMATCH)
        );
        assert_eq!(
            admit_named_create(Some((EVENT, 7)), EVENT, OBJ_OPENIF),
            Ok(NamedObjectAdmission::Open(7))
        );
    }
}
