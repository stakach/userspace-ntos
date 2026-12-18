//! Named Token reference transitions across the object namespace and token store.
//!
//! The object namespace owns the name, generation, payload, and permanence. This module only
//! consumes a snapshot of that entry; it never caches a second name binding or handle count.

use nt_security::{TokenId, TokenStore};

const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
const STATUS_OBJECT_TYPE_MISMATCH: u32 = 0xC000_0024;
const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;

/// By-value fields read from the authoritative object namespace entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenNameSnapshot {
    identity: u64,
    token: TokenId,
    permanent: bool,
}

impl TokenNameSnapshot {
    /// Decode a live entry's generation and TokenId payload.
    pub fn from_entry(identity: u64, payload: u64, permanent: bool) -> Result<Self, u32> {
        let raw = u32::try_from(payload).map_err(|_| STATUS_INVALID_HANDLE)?;
        let token = TokenId::from_raw(raw).ok_or(STATUS_INVALID_HANDLE)?;
        if identity == 0 {
            return Err(STATUS_INVALID_HANDLE);
        }
        Ok(Self {
            identity,
            token,
            permanent,
        })
    }

    pub const fn identity(self) -> u64 {
        self.identity
    }

    pub const fn token_id(self) -> TokenId {
        self.token
    }

    /// Model the namespace decision after MakeTemporary validates the exact object payload.
    pub fn make_temporary(self, expected_token: TokenId) -> Result<Self, u32> {
        if self.token != expected_token {
            return Err(STATUS_INVALID_HANDLE);
        }
        Ok(Self {
            permanent: false,
            ..self
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamedTokenCreate {
    Create,
    Open(TokenNameSnapshot),
}

/// Decide whether an existing namespace entry admits a create or an OPENIF open.
pub fn admit_named_create(
    existing: Option<(u8, TokenNameSnapshot)>,
    token_kind: u8,
    openif: bool,
) -> Result<NamedTokenCreate, u32> {
    let Some((existing_kind, entry)) = existing else {
        return Ok(NamedTokenCreate::Create);
    };
    if !openif {
        return Err(STATUS_OBJECT_NAME_COLLISION);
    }
    if existing_kind != token_kind {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    }
    Ok(NamedTokenCreate::Open(entry))
}

/// Acquire the name's one independent token reference after the namespace publishes its entry.
/// The caller must publish that entry only once; the namespace remains the binding authority.
pub fn publish_name(
    tokens: &mut TokenStore,
    token: TokenId,
    entry: TokenNameSnapshot,
) -> Result<(), u32> {
    if token != entry.token {
        return Err(STATUS_INVALID_HANDLE);
    }
    tokens.retain(token)
}

/// A one-use request to release the name reference after exact namespace retirement.
#[derive(Debug)]
pub struct RetirementReceipt {
    identity: u64,
    token: TokenId,
}

/// Drop a handle or provisional create owner. A temporary final owner requests name retirement;
/// the separate name reference stays live until the namespace confirms the exact entry retired.
pub fn release_token_owner(
    tokens: &mut TokenStore,
    token: TokenId,
    entry: Option<TokenNameSnapshot>,
    last_handle: bool,
) -> Result<Option<RetirementReceipt>, u32> {
    if let Some(entry) = entry {
        if entry.token != token || tokens.reference_count(token).unwrap_or(0) < 2 {
            return Err(STATUS_INVALID_HANDLE);
        }
    }
    let retirement = entry
        .filter(|entry| last_handle && !entry.permanent)
        .map(|entry| RetirementReceipt {
            identity: entry.identity,
            token,
        });
    tokens.release(token)?;
    Ok(retirement)
}

/// Complete retirement only for the exact generation and TokenId that produced the receipt.
/// On mismatch or failed release, the receipt and name reference remain available for retry.
pub fn finish_name_retirement(
    tokens: &mut TokenStore,
    pending: &mut Option<RetirementReceipt>,
    retired_identity: u64,
    retired_token: TokenId,
) -> Result<bool, u32> {
    let receipt = pending.as_ref().ok_or(STATUS_INVALID_HANDLE)?;
    if receipt.identity != retired_identity || receipt.token != retired_token {
        return Err(STATUS_INVALID_HANDLE);
    }
    let destroyed = tokens.release(receipt.token)?;
    *pending = None;
    Ok(destroyed)
}
