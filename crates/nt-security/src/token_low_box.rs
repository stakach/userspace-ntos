//! AppContainer ("low box") tokens: `NtCreateLowBoxToken`'s rules and package state.

use alloc::vec::Vec;

use crate::create_token::SE_GROUP_ENABLED;
use crate::token::{SidSet, SECURITY_MANDATORY_LOW_RID};
use crate::{AccessToken, NativeAcl, Sid, TokenGroup, STATUS_INVALID_PARAMETER};

pub const STATUS_INVALID_PACKAGE_SID_LENGTH: u32 = 0xC000_A202;

const APP_PACKAGE_AUTHORITY: u8 = 15;
const APP_PACKAGE_BASE_RID: u32 = 2;
const APP_PACKAGE_RID_COUNT: usize = 8;
const CHILD_PACKAGE_RID_COUNT: usize = 12;
const GENERIC_ALL: u32 = 0x1000_0000;

/// One `NtCreateLowBoxToken` call. The created token and every copy made from it share it, and
/// the handles that call kept live as long as any of them. Never reused.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LowBoxId(pub(crate) u64);

/// The package a token stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LowBox {
    pub id: LowBoxId,
    pub package: Sid,
    pub capabilities: Vec<TokenGroup>,
    /// `TokenAppContainerNumber`: names the package within `session_id`.
    pub number: u32,
    pub session_id: u32,
    all_packages: [Sid; 2],
}

impl LowBox {
    pub(crate) fn new(
        id: LowBoxId,
        package: Sid,
        capabilities: Vec<TokenGroup>,
        number: u32,
        session_id: u32,
    ) -> Self {
        Self {
            id,
            package,
            capabilities,
            number,
            session_id,
            all_packages: [
                Sid::all_application_packages(),
                Sid::all_restricted_application_packages(),
            ],
        }
    }

    /// The package itself, what stands for every package, and the enabled capabilities.
    pub(crate) fn sid_set(&self) -> SidSet<'_> {
        let base = || core::iter::once(&self.package).chain(&self.all_packages);
        let enabled = |group: &&TokenGroup| group.native_attributes() & SE_GROUP_ENABLED != 0;
        SidSet {
            allow: base()
                .chain(
                    self.capabilities
                        .iter()
                        .filter(enabled)
                        .map(|group| &group.sid),
                )
                .collect(),
            deny: base()
                .chain(
                    self.capabilities
                        .iter()
                        .filter(|group| enabled(group) || group.is_deny_only())
                        .map(|group| &group.sid),
                )
                .collect(),
        }
    }

    pub(crate) fn grants_same_access(&self, other: &Self) -> bool {
        self.package == other.package
            && self.capabilities.len() == other.capabilities.len()
            && self
                .capabilities
                .iter()
                .all(|capability| other.capabilities.contains(capability))
    }
}

/// `SepCheckPackageSid`: a package is `S-1-15-2-…` with 8 sub-authorities, a child package 12.
pub fn check_package_sid(sid: &Sid) -> Result<(), u32> {
    if sid.identifier_authority != [0, 0, 0, 0, 0, APP_PACKAGE_AUTHORITY]
        || sid.sub_authorities.first() != Some(&APP_PACKAGE_BASE_RID)
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    match sid.sub_authorities.len() {
        APP_PACKAGE_RID_COUNT | CHILD_PACKAGE_RID_COUNT => Ok(()),
        _ => Err(STATUS_INVALID_PACKAGE_SID_LENGTH),
    }
}

impl AccessToken {
    /// Put this token in `low_box`: at most Low integrity, and what it makes is open to the
    /// package as well as to whoever its default DACL already let in.
    pub(crate) fn enter_low_box(&mut self, low_box: LowBox) -> Result<(), u32> {
        self.default_dacl = Some(NativeAcl::with_allow_ace(
            self.default_dacl.as_ref(),
            GENERIC_ALL,
            &low_box.package,
        )?);
        self.integrity_level = self
            .integrity_level
            .map(|level| level.min(SECURITY_MANDATORY_LOW_RID));
        self.low_box = Some(low_box);
        Ok(())
    }
}
