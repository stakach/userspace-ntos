//! `SeExports` — the kernel's exported security data table (`SE_EXPORTS`) as an allocation-free
//! raw-memory primitive, plus the `SUBJECT_SECURITY_CONTEXT` capture/lock/release helpers.
//!
//! ntoskrnl exports a single `PSE_EXPORTS SeExports` global (`references/nt5/base/ntos/inc/se.h`
//! `struct _SE_EXPORTS`) that drivers read to obtain the well-known SID pointers (`SeWorldSid`,
//! `SeLocalSystemSid`, `SeAliasAdminsSid`, …) and the well-known privilege `LUID`s (`SeTcbPrivilege`,
//! `SeSecurityPrivilege`, …) without hand-encoding them. win32k.sys imports `SeExports` as a data
//! export and dereferences it (e.g. building the default security descriptor for the window-station
//! / desktop objects, and the shared-section ACL). Its subject-context group
//! (`SeCaptureSubjectContext` / `SeLockSubjectContext` / `SeUnlockSubjectContext` /
//! `SeReleaseSubjectContext`) captures the caller's token identity around an access check.
//!
//! Like [`win32k_ob`](../../nt_object_manager/win32k_ob) and
//! [`kevent`](../../nt_kernel_exec/kevent), this is a **const, allocation-free** primitive: the
//! win32k host component's bump heap is spent by the time win32k runs, so the real
//! [`AccessToken`](crate::AccessToken)/[`Sid`](crate::Sid) types (which use `alloc`) cannot be used
//! at win32k runtime. This module instead exposes the well-known SIDs as fixed `const` byte blobs in
//! the exact in-memory SID encoding and lays out the `SE_EXPORTS` struct into caller-owned memory
//! followed by the SIDs it points to. The *definitions* (SID bytes, LUID values, struct
//! offsets) live here, host-tested; the win32k glue (placing the blobs in the DATA region, pointing
//! win32k's import cell at the struct) stays in the host component.
//!
//! Real semantics reference: `references/windows-kits/.../km/ntifs.h` (`SE_EXPORTS` layout),
//! `references/nt5/base/ntos/se/` (`SeCaptureSubjectContext`), `references/windows-kits/.../km/wdm.h`
//! (`SE_*_PRIVILEGE` LUID values).

use core::mem::size_of;

/// In-memory encoding of a well-known SID: `Revision(1) SubAuthorityCount(1)
/// IdentifierAuthority[6, big-endian] SubAuthority[Count, little-endian u32]`. Fixed 32-byte storage
/// (the largest well-known SID here has 6 sub-authorities = 8+6*4 = 32 bytes); the used length is
/// [`len`](WellKnownSid::len).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WellKnownSid {
    bytes: [u8; 32],
    len: u8,
}

impl WellKnownSid {
    /// Build a well-known SID from its identifier authority + sub-authorities. `subs.len()` must be
    /// `<= 6` (all the SIDs `SE_EXPORTS` carries fit). Encodes the authority big-endian into the low
    /// 6 bytes (byte [7] holds the small authorities) and each sub-authority
    /// little-endian, matching the on-disk/in-memory SID format.
    pub const fn new(authority: u8, subs: &[u32]) -> Self {
        let mut bytes = [0u8; 32];
        bytes[0] = 1; // Revision
        bytes[1] = subs.len() as u8; // SubAuthorityCount
        bytes[7] = authority; // IdentifierAuthority[5] (big-endian; low byte)
                              // SubAuthority[] little-endian u32 starting at offset 8.
        let mut i = 0;
        while i < subs.len() {
            let s = subs[i];
            let off = 8 + i * 4;
            bytes[off] = s as u8;
            bytes[off + 1] = (s >> 8) as u8;
            bytes[off + 2] = (s >> 16) as u8;
            bytes[off + 3] = (s >> 24) as u8;
            i += 1;
        }
        WellKnownSid {
            bytes,
            len: (8 + subs.len() * 4) as u8,
        }
    }

    /// The encoded SID bytes (only the first [`len`](Self::len) are meaningful).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// The encoded SID length in bytes (`8 + 4 * SubAuthorityCount`).
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// A SID is never zero-length (`Revision + Count + Authority` is 8 bytes minimum).
    pub fn is_empty(&self) -> bool {
        false
    }
}

// --- well-known SIDs `SE_EXPORTS` carries (se.h order) ----------------------------------------

/// `S-1-0-0` — the null SID (`SeNullSid`).
pub const NULL_SID: WellKnownSid = WellKnownSid::new(0, &[0]);
/// `S-1-1-0` — Everyone / World (`SeWorldSid`).
pub const WORLD_SID: WellKnownSid = WellKnownSid::new(1, &[0]);
/// `S-1-2-0` — Local (`SeLocalSid`).
pub const LOCAL_SID: WellKnownSid = WellKnownSid::new(2, &[0]);
/// `S-1-3-0` — Creator Owner (`SeCreatorOwnerSid`).
pub const CREATOR_OWNER_SID: WellKnownSid = WellKnownSid::new(3, &[0]);
/// `S-1-3-1` — Creator Group (`SeCreatorGroupSid`).
pub const CREATOR_GROUP_SID: WellKnownSid = WellKnownSid::new(3, &[1]);
/// `S-1-5` — the NT Authority itself (`SeNtAuthoritySid`; no sub-authorities).
pub const NT_AUTHORITY_SID: WellKnownSid = WellKnownSid::new(5, &[]);
/// `S-1-5-11` — Authenticated Users (`SeAuthenticatedUsersSid`).
pub const AUTHENTICATED_USERS_SID: WellKnownSid = WellKnownSid::new(5, &[11]);
/// `S-1-5-18` — Local System (`SeLocalSystemSid`).
pub const LOCAL_SYSTEM_SID: WellKnownSid = WellKnownSid::new(5, &[18]);
/// `S-1-5-19` — Local Service (`SeLocalServiceSid`).
pub const LOCAL_SERVICE_SID: WellKnownSid = WellKnownSid::new(5, &[19]);
/// `S-1-5-20` — Network Service (`SeNetworkServiceSid`).
pub const NETWORK_SERVICE_SID: WellKnownSid = WellKnownSid::new(5, &[20]);
/// `S-1-5-32-544` — Builtin Administrators (`SeAliasAdminsSid`).
pub const ALIAS_ADMINS_SID: WellKnownSid = WellKnownSid::new(5, &[32, 544]);
/// `S-1-5-32-545` — Builtin Users (`SeAliasUsersSid`).
pub const ALIAS_USERS_SID: WellKnownSid = WellKnownSid::new(5, &[32, 545]);
/// `S-1-5-12` — Restricted code (`SeRestrictedSid`).
pub const RESTRICTED_SID: WellKnownSid = WellKnownSid::new(5, &[12]);
/// `S-1-5-80-…` — the TrustedInstaller service (`SeTrustedInstallerSid`).
pub const TRUSTED_INSTALLER_SID: WellKnownSid = WellKnownSid::new(
    5,
    &[
        80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464,
    ],
);

// --- well-known privilege LUID low-parts (wdm.h `SE_*_PRIVILEGE`) -----------------------------

/// `SE_TCB_PRIVILEGE` LUID low-part.
pub const LUID_TCB: u32 = 7;
/// `SE_SECURITY_PRIVILEGE` LUID low-part.
pub const LUID_SECURITY: u32 = 8;
/// `SE_TAKE_OWNERSHIP_PRIVILEGE` LUID low-part.
pub const LUID_TAKE_OWNERSHIP: u32 = 9;
/// `SE_LOAD_DRIVER_PRIVILEGE` LUID low-part.
pub const LUID_LOAD_DRIVER: u32 = 10;
/// `SE_CHANGE_NOTIFY_PRIVILEGE` LUID low-part.
pub const LUID_CHANGE_NOTIFY: u32 = 23;

// --- authentication LUID (logon session id) ---------------------------------------------------

/// `SYSTEM_LUID` — the well-known authentication (logon-session) LUID of the Local System account
/// (`0x000003E7`). `SeQueryAuthenticationIdToken(Token, *AuthenticationId)` returns this for the
/// SYSTEM subject that runs the win32k / smss / csrss init path. Matches
/// [`AccessToken::system`](crate::AccessToken)'s `authentication_id`.
pub const SYSTEM_AUTHENTICATION_LUID_LOW: u32 = 0x3e7;
/// High-part of [`SYSTEM_AUTHENTICATION_LUID_LOW`] (always 0 for the well-known LUIDs).
pub const SYSTEM_AUTHENTICATION_LUID_HIGH: i32 = 0;

// --- privilege checking (SePrivilegeCheck) ----------------------------------------------------

/// `SE_SHUTDOWN_PRIVILEGE` LUID low-part (`winnt.h`).
pub const LUID_SHUTDOWN: u32 = 19;
/// `SE_REMOTE_SHUTDOWN_PRIVILEGE` LUID low-part (`winnt.h`).
pub const LUID_REMOTE_SHUTDOWN: u32 = 24;

/// `PRIVILEGE_SET.Control` bit — every listed privilege must be held (`winnt.h`
/// `PRIVILEGE_SET_ALL_NECESSARY`). When clear, holding any one satisfies the set.
pub const PRIVILEGE_SET_ALL_NECESSARY: u32 = 1;

/// The privilege LUID low-parts the **Local System** subject holds. Windows' LocalSystem token
/// carries the 24 privileges installed by `SepCreateSystemProcessToken`. This list models
/// assignment only; callers that need effective-token semantics must also check the enabled bit.
pub const SYSTEM_PRIVILEGE_LUIDS: &[u32] = &[
    7, 2, 9, 15, 4, 3, 5, 14, 16, 20, 21, 8, 22, 23, 17, 18, 19, 10, 13, 12, 25, 28, 29, 30,
];

/// A standard interactive user's held privileges — only `SeChangeNotifyPrivilege`. The unprivileged
/// baseline for the deny side of a privilege check.
pub const USER_PRIVILEGE_LUIDS: &[u32] = &[LUID_CHANGE_NOTIFY];

/// `x64` `PRIVILEGE_SET` layout (`winnt.h`): `{ DWORD PrivilegeCount; DWORD Control;
/// LUID_AND_ATTRIBUTES Privilege[]; }` where `LUID_AND_ATTRIBUTES = { LUID Luid; DWORD Attributes; }`
/// is 12 bytes (`LowPart@0`, `HighPart@4`, `Attributes@8`).
pub mod privilege_set_offset {
    /// `ULONG PrivilegeCount`.
    pub const COUNT: usize = 0x00;
    /// `ULONG Control` (bit [`PRIVILEGE_SET_ALL_NECESSARY`](super::PRIVILEGE_SET_ALL_NECESSARY)).
    pub const CONTROL: usize = 0x04;
    /// First `LUID_AND_ATTRIBUTES`.
    pub const FIRST_PRIVILEGE: usize = 0x08;
    /// Stride between successive `LUID_AND_ATTRIBUTES` entries.
    pub const ENTRY_STRIDE: usize = 0x0C;
}

/// The `SePrivilegeCheck` decision: are the `required` privilege LUID low-parts satisfied by the
/// subject's `held` privileges? `all_necessary` mirrors `PRIVILEGE_SET_ALL_NECESSARY` — every
/// required privilege must be held; otherwise any one suffices. An empty requirement is vacuously
/// satisfied (matches NT).
pub fn se_privilege_check(held: &[u32], required: &[u32], all_necessary: bool) -> bool {
    if required.is_empty() {
        return true;
    }
    if all_necessary {
        required.iter().all(|r| held.contains(r))
    } else {
        required.iter().any(|r| held.contains(r))
    }
}

/// Run [`se_privilege_check`] against a raw x64 `PRIVILEGE_SET` in caller memory (the form win32k's
/// `HasPrivilege` passes to `SePrivilegeCheck`), using `held` as the subject's privilege LUIDs.
/// Reads `PrivilegeCount`/`Control` and each entry's LUID low-part; caps the count at `max_entries`
/// so a malformed set can never over-read.
///
/// # Safety
/// `privilege_set` must point to a valid `PRIVILEGE_SET` with at least `PrivilegeCount` (≤
/// `max_entries`) `LUID_AND_ATTRIBUTES` entries.
pub unsafe fn se_privilege_check_raw(
    privilege_set: *const u8,
    held: &[u32],
    max_entries: usize,
) -> bool {
    use privilege_set_offset as o;
    let count = core::ptr::read_unaligned(privilege_set.add(o::COUNT) as *const u32) as usize;
    let control = core::ptr::read_unaligned(privilege_set.add(o::CONTROL) as *const u32);
    let all_necessary = control & PRIVILEGE_SET_ALL_NECESSARY != 0;
    let count = count.min(max_entries);
    if count == 0 {
        return true;
    }
    // ALL_NECESSARY: every required LUID must be held. ANY: at least one.
    let mut any = false;
    for i in 0..count {
        let entry = privilege_set.add(o::FIRST_PRIVILEGE + i * o::ENTRY_STRIDE);
        let luid_low = core::ptr::read_unaligned(entry as *const u32);
        let held_it = held.contains(&luid_low);
        if all_necessary {
            if !held_it {
                return false;
            }
        } else if held_it {
            any = true;
        }
    }
    if all_necessary {
        true
    } else {
        any
    }
}

// --- SE_EXPORTS (ntifs.h) ---------------------------------------------------------------------

/// One 8-byte `SE_EXPORTS` member.
#[derive(Clone, Copy)]
enum Member {
    /// A privilege `LUID` with this low part; the high part is zero.
    Luid(u32),
    /// A `PSID`.
    Sid(WellKnownSid),
    /// A `PSID` that stays NULL.
    NoSid,
}

/// Every member in `ntifs.h` order. All are 8 bytes, so a member's offset is eight times its index.
const MEMBERS: [Member; 75] = {
    use Member::{Luid, NoSid, Sid};
    const fn nt(rid: u32) -> Member {
        Member::Sid(WellKnownSid::new(5, &[rid]))
    }
    const fn alias(rid: u32) -> Member {
        Member::Sid(WellKnownSid::new(5, &[32, rid]))
    }
    const fn mandatory(level: u32) -> Member {
        Member::Sid(WellKnownSid::new(16, &[level]))
    }
    [
        Luid(2),                    // SeCreateTokenPrivilege
        Luid(3),                    // SeAssignPrimaryTokenPrivilege
        Luid(4),                    // SeLockMemoryPrivilege
        Luid(5),                    // SeIncreaseQuotaPrivilege
        Luid(6),                    // SeUnsolicitedInputPrivilege
        Luid(LUID_TCB),             // SeTcbPrivilege
        Luid(LUID_SECURITY),        // SeSecurityPrivilege
        Luid(LUID_TAKE_OWNERSHIP),  // SeTakeOwnershipPrivilege
        Luid(LUID_LOAD_DRIVER),     // SeLoadDriverPrivilege
        Luid(15),                   // SeCreatePagefilePrivilege
        Luid(14),                   // SeIncreaseBasePriorityPrivilege
        Luid(11),                   // SeSystemProfilePrivilege
        Luid(12),                   // SeSystemtimePrivilege
        Luid(13),                   // SeProfileSingleProcessPrivilege
        Luid(16),                   // SeCreatePermanentPrivilege
        Luid(17),                   // SeBackupPrivilege
        Luid(18),                   // SeRestorePrivilege
        Luid(LUID_SHUTDOWN),        // SeShutdownPrivilege
        Luid(20),                   // SeDebugPrivilege
        Luid(21),                   // SeAuditPrivilege
        Luid(22),                   // SeSystemEnvironmentPrivilege
        Luid(LUID_CHANGE_NOTIFY),   // SeChangeNotifyPrivilege
        Luid(LUID_REMOTE_SHUTDOWN), // SeRemoteShutdownPrivilege
        Sid(NULL_SID),
        Sid(WORLD_SID),
        Sid(LOCAL_SID),
        Sid(CREATOR_OWNER_SID),
        Sid(CREATOR_GROUP_SID),
        Sid(NT_AUTHORITY_SID),
        nt(1), // SeDialupSid
        nt(2), // SeNetworkSid
        nt(3), // SeBatchSid
        nt(4), // SeInteractiveSid
        Sid(LOCAL_SYSTEM_SID),
        Sid(ALIAS_ADMINS_SID),
        Sid(ALIAS_USERS_SID),
        alias(546), // SeAliasGuestsSid
        alias(547), // SeAliasPowerUsersSid
        alias(548), // SeAliasAccountOpsSid
        alias(549), // SeAliasSystemOpsSid
        alias(550), // SeAliasPrintOpsSid
        alias(551), // SeAliasBackupOpsSid
        Sid(AUTHENTICATED_USERS_SID),
        Sid(RESTRICTED_SID),
        nt(7),    // SeAnonymousLogonSid
        Luid(25), // SeUndockPrivilege
        Luid(26), // SeSyncAgentPrivilege
        Luid(27), // SeEnableDelegationPrivilege
        Sid(LOCAL_SERVICE_SID),
        Sid(NETWORK_SERVICE_SID),
        Luid(28),                                        // SeManageVolumePrivilege
        Luid(29),                                        // SeImpersonatePrivilege
        Luid(30),                                        // SeCreateGlobalPrivilege
        Luid(31),                                        // SeTrustedCredManAccessPrivilege
        Luid(32),                                        // SeRelabelPrivilege
        Luid(33),                                        // SeIncreaseWorkingSetPrivilege
        Luid(34),                                        // SeTimeZonePrivilege
        Luid(35),                                        // SeCreateSymbolicLinkPrivilege
        nt(17),                                          // SeIUserSid
        mandatory(0x0000),                               // SeUntrustedMandatorySid
        mandatory(0x1000),                               // SeLowMandatorySid
        mandatory(0x2000),                               // SeMediumMandatorySid
        mandatory(0x3000),                               // SeHighMandatorySid
        mandatory(0x4000),                               // SeSystemMandatorySid
        Sid(WellKnownSid::new(3, &[4])),                 // SeOwnerRightsSid
        Sid(WellKnownSid::new(15, &[2, 1])),             // SeAllAppPackagesSid
        Sid(WellKnownSid::new(5, &[84, 0, 0, 0, 0, 0])), // SeUserModeDriversSid
        Sid(WellKnownSid::new(19, &[512, 8192])),        // SeProcTrustWinTcbSid
        Sid(TRUSTED_INSTALLER_SID),
        Luid(36), // SeDelegateSessionUserImpersonatePrivilege
        // There are no app silos.
        NoSid, // SeAppSiloSid
        NoSid, // SeAppSiloVolumeRootMinimalCapabilitySid
        NoSid, // SeAppSiloProfilesRootMinimalCapabilitySid
        NoSid, // SeAppSiloPromptForAccessCapabilitySid
        NoSid, // SeAppSiloAccessToPublisherDirectoryCapabilitySid
    ]
};

const STRUCT_BYTES: usize = MEMBERS.len() * 8;

/// Bytes [`build_se_exports`] writes: the `SE_EXPORTS` struct, then the SIDs it points to.
pub const SE_EXPORTS_BYTES: usize = {
    let mut bytes = STRUCT_BYTES;
    let mut index = 0;
    while index < MEMBERS.len() {
        if let Member::Sid(sid) = MEMBERS[index] {
            bytes += (sid.len as usize + 7) & !7;
        }
        index += 1;
    }
    bytes
};

/// Lay out `SE_EXPORTS` at `block`. `block_va` is where its readers see the block.
///
/// # Safety
/// `block` must be valid for [`SE_EXPORTS_BYTES`] writes, and `block_va` must be the address at
/// which the same bytes are visible to whoever reads the struct.
pub unsafe fn build_se_exports(block: *mut u8, block_va: u64) {
    let mut sid_offset = STRUCT_BYTES;
    for (index, member) in MEMBERS.iter().enumerate() {
        let value = match member {
            Member::Luid(low) => u64::from(*low),
            Member::Sid(sid) => {
                let bytes = sid.as_bytes();
                let va = block_va + sid_offset as u64;
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), block.add(sid_offset), bytes.len());
                sid_offset += (bytes.len() + 7) & !7;
                va
            }
            Member::NoSid => 0,
        };
        core::ptr::write_unaligned(block.add(index * 8) as *mut u64, value);
    }
}

// --- SUBJECT_SECURITY_CONTEXT (se.h) ----------------------------------------------------------

/// x64 `SECURITY_SUBJECT_CONTEXT` layout (`references/nt5/base/ntos/inc/se.h`): four pointer/enum
/// members — `{ PVOID ClientToken; SECURITY_IMPERSONATION_LEVEL ImpersonationLevel; PVOID
/// PrimaryToken; PVOID ProcessAuditId; }`. 0x20 bytes.
pub mod subject_context_offset {
    /// `PACCESS_TOKEN ClientToken` (impersonation token, or NULL when not impersonating).
    pub const CLIENT_TOKEN: usize = 0x00;
    /// `SECURITY_IMPERSONATION_LEVEL ImpersonationLevel`.
    pub const IMPERSONATION_LEVEL: usize = 0x08;
    /// `PACCESS_TOKEN PrimaryToken` (the process's primary token).
    pub const PRIMARY_TOKEN: usize = 0x10;
    /// `PVOID ProcessAuditId`.
    pub const PROCESS_AUDIT_ID: usize = 0x18;
    /// Total size of a captured subject context.
    pub const SIZE: usize = 0x20;
}

/// Capture a subject security context into caller-owned memory, modeling the **SYSTEM** subject
/// (the identity of the win32k / smss / csrss init path, which runs as Local System).
///
/// `SeCaptureSubjectContext` snapshots the current thread/process token identity into a
/// `SECURITY_SUBJECT_CONTEXT` for a subsequent access check. Here the init caller is Local System
/// with a primary token and no active impersonation, so `PrimaryToken = primary_token`,
/// `ClientToken = NULL`, `ImpersonationLevel = SecurityAnonymous(0)`. `primary_token` is an opaque
/// token handle/pointer the caller supplies (win32k stores + passes it back to the lock/release
/// helpers; it is never dereferenced by them).
///
/// # Safety
/// `ctx` must point to at least [`SIZE`](subject_context_offset::SIZE) writable bytes.
pub unsafe fn capture_system_subject_context(ctx: *mut u8, primary_token: u64) {
    use subject_context_offset as o;
    core::ptr::write_unaligned(ctx.add(o::CLIENT_TOKEN) as *mut u64, 0);
    core::ptr::write_unaligned(ctx.add(o::IMPERSONATION_LEVEL) as *mut u64, 0);
    core::ptr::write_unaligned(ctx.add(o::PRIMARY_TOKEN) as *mut u64, primary_token);
    core::ptr::write_unaligned(ctx.add(o::PROCESS_AUDIT_ID) as *mut u64, 0);
}

/// The effective client token of a captured subject context: the impersonation `ClientToken` if
/// present, else the `PrimaryToken` (`SeQuerySubjectContextToken` semantics).
///
/// # Safety
/// `ctx` must point to a captured [`SIZE`](subject_context_offset::SIZE)-byte subject context.
pub unsafe fn subject_context_token(ctx: *const u8) -> u64 {
    use subject_context_offset as o;
    let client = core::ptr::read_unaligned(ctx.add(o::CLIENT_TOKEN) as *const u64);
    if client != 0 {
        client
    } else {
        core::ptr::read_unaligned(ctx.add(o::PRIMARY_TOKEN) as *const u64)
    }
}

const _: () = assert!(subject_context_offset::SIZE == 0x20);
const _: () = assert!(size_of::<u64>() == 8);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn se_privilege_check_passes_for_system_denies_unprivileged() {
        // win32k's HasPrivilege(ShutdownPrivilege): a SYSTEM subject holds SeShutdownPrivilege → PASS.
        assert!(se_privilege_check(
            SYSTEM_PRIVILEGE_LUIDS,
            &[LUID_SHUTDOWN],
            true
        ));
        // An unprivileged (change-notify-only) user does NOT → DENY.
        assert!(!se_privilege_check(
            USER_PRIVILEGE_LUIDS,
            &[LUID_SHUTDOWN],
            true
        ));
        // ReactOS does not install SeRemoteShutdownPrivilege in its SYSTEM token.
        assert!(!se_privilege_check(
            SYSTEM_PRIVILEGE_LUIDS,
            &[LUID_SHUTDOWN, LUID_REMOTE_SHUTDOWN],
            true
        ));
        // A subject holding only ONE of two required → ALL_NECESSARY fails, ANY succeeds.
        assert!(!se_privilege_check(
            &[LUID_SHUTDOWN],
            &[LUID_SHUTDOWN, LUID_SECURITY],
            true
        ));
        assert!(se_privilege_check(
            &[LUID_SHUTDOWN],
            &[LUID_SHUTDOWN, LUID_SECURITY],
            false
        ));
        // Empty requirement is vacuously satisfied.
        assert!(se_privilege_check(USER_PRIVILEGE_LUIDS, &[], true));
    }

    #[test]
    fn system_privilege_set_agrees_with_system_token() {
        // The heap-free assigned set and alloc-based token agree on presence. Several privileges
        // are deliberately disabled in the initial token, so `has_privilege` is false for them.
        let sys = crate::AccessToken::system();
        for luid in [
            LUID_SHUTDOWN,
            LUID_LOAD_DRIVER,
            LUID_SECURITY,
            LUID_CHANGE_NOTIFY,
        ] {
            assert!(sys
                .privileges
                .iter()
                .any(|privilege| privilege.luid.low == luid));
            assert!(SYSTEM_PRIVILEGE_LUIDS.contains(&luid));
        }
        assert!(!sys.has_privilege(crate::SE_SHUTDOWN));
        assert!(sys.has_privilege(crate::SE_CHANGE_NOTIFY));
    }

    #[test]
    fn se_privilege_check_raw_parses_win32k_shutdown_privilege_set() {
        // Build the exact x64 PRIVILEGE_SET win32k's shutdown.c uses:
        // { PrivilegeCount=1, Control=PRIVILEGE_SET_ALL_NECESSARY, { {{SE_SHUTDOWN,0},0} } }.
        let mut ps = [0u8; 0x20];
        unsafe {
            core::ptr::write_unaligned(
                ps.as_mut_ptr().add(privilege_set_offset::COUNT) as *mut u32,
                1,
            );
            core::ptr::write_unaligned(
                ps.as_mut_ptr().add(privilege_set_offset::CONTROL) as *mut u32,
                PRIVILEGE_SET_ALL_NECESSARY,
            );
            core::ptr::write_unaligned(
                ps.as_mut_ptr().add(privilege_set_offset::FIRST_PRIVILEGE) as *mut u32,
                LUID_SHUTDOWN,
            );
            // SYSTEM passes; a change-notify-only user is denied.
            assert!(se_privilege_check_raw(
                ps.as_ptr(),
                SYSTEM_PRIVILEGE_LUIDS,
                8
            ));
            assert!(!se_privilege_check_raw(
                ps.as_ptr(),
                USER_PRIVILEGE_LUIDS,
                8
            ));
            // A malformed huge count is capped by max_entries (no over-read, treated as its entries).
            core::ptr::write_unaligned(
                ps.as_mut_ptr().add(privilege_set_offset::COUNT) as *mut u32,
                0xFFFF_FFFF,
            );
            // Only 1 entry fits in the buffer; cap at 1 so the single SE_SHUTDOWN entry is read.
            assert!(se_privilege_check_raw(
                ps.as_ptr(),
                SYSTEM_PRIVILEGE_LUIDS,
                1
            ));
        }
    }

    #[test]
    fn subject_context_round_trips_through_lock_release_sequence() {
        // HasPrivilege's sequence: capture → lock → check → unlock → release. Lock/unlock/release are
        // no-ops in the single-threaded host; the captured SYSTEM identity must survive unchanged so
        // the privilege check sees the right token.
        let mut ctx = [0u8; subject_context_offset::SIZE];
        let token = 0x5E5E_0001u64;
        unsafe {
            capture_system_subject_context(ctx.as_mut_ptr(), token);
            // (lock/unlock/release are win32k-glue no-ops — modeled here as leaving ctx untouched)
            assert_eq!(subject_context_token(ctx.as_ptr()), token);
            // Client token stays NULL (not impersonating); primary token stands as the effective token.
            assert_eq!(
                core::ptr::read_unaligned(
                    ctx.as_ptr().add(subject_context_offset::CLIENT_TOKEN) as *const u64
                ),
                0
            );
        }
    }

    #[test]
    fn well_known_sid_encoding_matches_windows_format() {
        // S-1-5-18 (LocalSystem): Rev=1, Count=1, Auth=5, Sub[0]=18.
        let s = LOCAL_SYSTEM_SID;
        assert_eq!(s.len(), 12);
        assert_eq!(
            s.as_bytes(),
            &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0],
            "LocalSystem S-1-5-18 in-memory encoding"
        );
        // S-1-5-32-544 (Administrators): Count=2, Sub={32,544}. 544 = 0x220.
        let a = ALIAS_ADMINS_SID;
        assert_eq!(a.len(), 16);
        assert_eq!(
            a.as_bytes(),
            &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0]
        );
        // S-1-1-0 (World): Count=1, Auth=1, Sub[0]=0.
        assert_eq!(WORLD_SID.as_bytes(), &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
        // S-1-5 (NtAuthority): Count=0 → 8 bytes, no sub-authority.
        assert_eq!(NT_AUTHORITY_SID.len(), 8);
        assert_eq!(NT_AUTHORITY_SID.as_bytes(), &[1, 0, 0, 0, 0, 0, 0, 5]);
    }

    #[test]
    fn se_exports_members_sit_where_ntifs_h_puts_them() {
        // Built at one address and read at another, as a driver's page is.
        let mut block = [0xAAu8; SE_EXPORTS_BYTES];
        let va = 0x1_0000u64;
        unsafe { build_se_exports(block.as_mut_ptr(), va) };
        let member =
            |offset: usize| u64::from_le_bytes(block[offset..offset + 8].try_into().unwrap());
        for (offset, luid) in [
            (0x00, 2),   // SeCreateTokenPrivilege
            (0x28, 7),   // SeTcbPrivilege
            (0x30, 8),   // SeSecurityPrivilege
            (0x38, 9),   // SeTakeOwnershipPrivilege
            (0x40, 10),  // SeLoadDriverPrivilege
            (0x48, 15),  // SeCreatePagefilePrivilege
            (0xA8, 23),  // SeChangeNotifyPrivilege
            (0xB0, 24),  // SeRemoteShutdownPrivilege
            (0x168, 25), // SeUndockPrivilege
            (0x198, 29), // SeImpersonatePrivilege
            (0x1C8, 35), // SeCreateSymbolicLinkPrivilege
            (0x228, 36), // SeDelegateSessionUserImpersonatePrivilege
        ] {
            assert_eq!(member(offset), luid, "{offset:#x}");
        }
        let sid = |offset: usize| {
            let start = (member(offset) - va) as usize;
            &block[start..start + 8 + usize::from(block[start + 1]) * 4]
        };
        for (offset, expected) in [
            (0xB8, NULL_SID),
            (0xC0, WORLD_SID),
            (0xD0, CREATOR_OWNER_SID),
            (0xE0, NT_AUTHORITY_SID),
            (0x108, LOCAL_SYSTEM_SID),
            (0x110, ALIAS_ADMINS_SID),
            (0x118, ALIAS_USERS_SID),
            (0x150, AUTHENTICATED_USERS_SID),
            (0x158, RESTRICTED_SID),
            (0x180, LOCAL_SERVICE_SID),
            (0x188, NETWORK_SERVICE_SID),
            (0x1D0, WellKnownSid::new(5, &[17])),
            (0x1F8, WellKnownSid::new(16, &[0x4000])),
            (0x220, TRUSTED_INSTALLER_SID),
        ] {
            assert_eq!(sid(offset), expected.as_bytes(), "{offset:#x}");
        }
        assert_eq!(member(0x230), 0);
    }

    #[test]
    fn every_sid_member_points_at_its_own_aligned_sid() {
        let mut block = [0u8; SE_EXPORTS_BYTES];
        unsafe { build_se_exports(block.as_mut_ptr(), 0) };
        let mut end = STRUCT_BYTES;
        for (index, member) in MEMBERS.iter().enumerate() {
            if let Member::Sid(sid) = member {
                let at = u64::from_le_bytes(block[index * 8..index * 8 + 8].try_into().unwrap());
                assert_eq!(at as usize, end);
                assert_eq!(at % 8, 0);
                assert_eq!(&block[end..end + sid.len()], sid.as_bytes());
                end += (sid.len() + 7) & !7;
            }
        }
        assert_eq!(end, SE_EXPORTS_BYTES);
    }

    #[test]
    fn system_authentication_luid_matches_system_token() {
        // SeQueryAuthenticationIdToken must return the SYSTEM logon-session LUID that the SYSTEM
        // access token carries (`AccessToken::system().authentication_id`).
        let sys = crate::AccessToken::system();
        assert_eq!(SYSTEM_AUTHENTICATION_LUID_LOW, sys.authentication_id.low);
        assert_eq!(SYSTEM_AUTHENTICATION_LUID_HIGH, sys.authentication_id.high);
        assert_eq!(SYSTEM_AUTHENTICATION_LUID_LOW, 0x3e7);
    }

    #[test]
    fn subject_context_captures_system_primary_token() {
        let mut ctx = [0u8; subject_context_offset::SIZE];
        let token = 0x1234_5678_9ABC_DEF0u64;
        unsafe {
            capture_system_subject_context(ctx.as_mut_ptr(), token);
            // No impersonation: ClientToken NULL, PrimaryToken set, level anonymous.
            assert_eq!(
                core::ptr::read_unaligned(
                    ctx.as_ptr().add(subject_context_offset::CLIENT_TOKEN) as *const u64
                ),
                0
            );
            assert_eq!(
                core::ptr::read_unaligned(
                    ctx.as_ptr().add(subject_context_offset::PRIMARY_TOKEN) as *const u64
                ),
                token
            );
            // Effective token = primary token when not impersonating.
            assert_eq!(subject_context_token(ctx.as_ptr()), token);
        }
    }

    #[test]
    fn subject_context_token_prefers_impersonation_client_token() {
        let mut ctx = [0u8; subject_context_offset::SIZE];
        unsafe {
            capture_system_subject_context(ctx.as_mut_ptr(), 0xAAAA);
            // Simulate an impersonation client token being present.
            core::ptr::write_unaligned(
                ctx.as_mut_ptr().add(subject_context_offset::CLIENT_TOKEN) as *mut u64,
                0xBBBB,
            );
            assert_eq!(subject_context_token(ctx.as_ptr()), 0xBBBB);
        }
    }
}
