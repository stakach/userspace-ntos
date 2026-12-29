//! A new ACL, one entry after the other.

use alloc::vec::Vec;

const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;
const ACL_REVISION: u8 = 2;

#[derive(Default)]
pub(super) struct AclBuilder(Vec<u8>);

impl AclBuilder {
    /// Add an allow, deny or audit entry for a native SID of exactly its own length.
    pub(super) fn push(&mut self, kind: u8, flags: u8, mask: u32, sid: &[u8]) -> Result<(), u32> {
        let acl = &mut self.0;
        if acl.is_empty() {
            append(acl, &[ACL_REVISION, 0, 0, 0, 0, 0, 0, 0])?;
        }
        let length = 8 + sid.len();
        let total = u16::try_from(acl.len() + length).map_err(|_| STATUS_INVALID_PARAMETER)?;
        append(acl, &[kind, flags])?;
        append(acl, &(length as u16).to_le_bytes())?;
        append(acl, &mask.to_le_bytes())?;
        append(acl, sid)?;
        let count = u16::from_le_bytes([acl[4], acl[5]]) + 1;
        acl[2..4].copy_from_slice(&total.to_le_bytes());
        acl[4..6].copy_from_slice(&count.to_le_bytes());
        Ok(())
    }

    /// `None` when it has no entry.
    pub(super) fn finish(self) -> Option<Vec<u8>> {
        (!self.0.is_empty()).then_some(self.0)
    }
}

pub(super) fn append(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), u32> {
    output.try_reserve(bytes.len()).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    output.extend_from_slice(bytes);
    Ok(())
}
