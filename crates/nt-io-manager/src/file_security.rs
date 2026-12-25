//! `IRP_MJ_QUERY_SECURITY` and `IRP_MJ_SET_SECURITY` stack parameters.

/// Captured `Parameters.QuerySecurity`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct QuerySecurityParameters {
    pub security_information: u32,
    pub length: u32,
}

/// Captured `Parameters.SetSecurity`. The IRP carries the descriptor itself; `length` is its
/// self-relative size.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SetSecurityParameters {
    pub security_information: u32,
    pub length: u32,
}
