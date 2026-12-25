//! `RtlQueryPackageIdentity`: the package a token belongs to.
//!
//! A packaged process carries its identity in the token's `WIN://SYSAPPID` claim, which only the
//! package activation service adds. This system installs no packages, and no token service can add
//! claims, so a token that can be queried has no package. NT answers `STATUS_NOT_FOUND` for such a
//! token, as Wine does for every token.

pub const STATUS_NOT_FOUND: u32 = 0xC000_0225;

/// `query` is `NtQueryInformationToken(TokenType)`: a bad handle, or one without `TOKEN_QUERY`,
/// keeps its own error. `packaged` is written only for a token that could be read.
pub fn query_package_identity(query: impl FnOnce() -> u32, packaged: Option<&mut u8>) -> u32 {
    let status = query();
    if status as i32 >= 0 {
        if let Some(packaged) = packaged {
            *packaged = 0;
        }
        return STATUS_NOT_FOUND;
    }
    status
}

/// `PHCM_APPLICATION_DEFAULT`. The mode changes only through
/// `RtlSetProcessPlaceholderCompatibilityMode`, which this ntdll and Wine's do not export.
pub const PLACEHOLDER_MODE_APPLICATION_DEFAULT: u8 = 0;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_without_a_package_is_not_found() {
        let mut packaged = 7;
        assert_eq!(query_package_identity(|| 0, Some(&mut packaged)), STATUS_NOT_FOUND);
        assert_eq!(packaged, 0);
        assert_eq!(query_package_identity(|| 0, None), STATUS_NOT_FOUND);
    }

    #[test]
    fn a_token_that_cannot_be_queried_keeps_its_error() {
        for status in [0xC000_0008, 0xC000_0022, 0xC000_0024] {
            let mut packaged = 7;
            assert_eq!(query_package_identity(|| status, Some(&mut packaged)), status);
            assert_eq!(packaged, 7);
        }
    }

    /// The caller asks for the mode to learn whether it differs from `PHCM_APPLICATION_DEFAULT`.
    #[test]
    fn a_process_has_the_default_placeholder_mode() {
        assert_eq!(PLACEHOLDER_MODE_APPLICATION_DEFAULT, 0);
    }
}
