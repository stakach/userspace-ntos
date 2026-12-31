//! What `NtQueryInformationToken` and `SeQueryInformationToken` answer for each class.

use crate::token_info::{
    encode_token_app_container_sid, encode_token_capabilities, encode_token_default_dacl,
    encode_token_groups, encode_token_groups_and_privileges, encode_token_owner,
    encode_token_restricted_sids, encode_token_statistics, InvalidTokenSid,
    TokenInformationEncoding,
};
use crate::{AccessToken, Sid, TokenId, TokenStore, TokenType};

const STATUS_INVALID_INFO_CLASS: u32 = 0xC000_0003;
const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
const STATUS_INVALID_SID: u32 = 0xC000_0078;

impl From<InvalidTokenSid> for u32 {
    fn from(_: InvalidTokenSid) -> Self {
        STATUS_INVALID_SID
    }
}

fn plain(bytes: &[u8], output: &mut [u8]) -> TokenInformationEncoding {
    let written = output.get_mut(..bytes.len()).map(|output| output.copy_from_slice(bytes));
    TokenInformationEncoding { required_length: bytes.len(), written: written.is_some() }
}

/// A SID behind a pointer to it; `attributes` follow the pointer in `SID_AND_ATTRIBUTES`.
fn sid_behind_pointer(
    sid: &Sid,
    attributes: Option<u32>,
    base: u64,
    output: &mut [u8],
) -> Result<TokenInformationEncoding, u32> {
    let header = if attributes.is_some() { 16 } else { 8 };
    let required_length = header + sid.native_len().ok_or(STATUS_INVALID_SID)?;
    let Some(output) = output.get_mut(..required_length) else {
        return Ok(TokenInformationEncoding { required_length, written: false });
    };
    output.fill(0);
    output[..8].copy_from_slice(&base.wrapping_add(header as u64).to_le_bytes());
    if let Some(attributes) = attributes {
        output[8..12].copy_from_slice(&attributes.to_le_bytes());
    }
    sid.write_native(&mut output[header..]).ok_or(STATUS_INVALID_SID)?;
    Ok(TokenInformationEncoding { required_length, written: true })
}

fn privileges(token: &AccessToken, output: &mut [u8]) -> TokenInformationEncoding {
    let required_length = 4 + token.privileges.len() * 12;
    let Some(output) = output.get_mut(..required_length) else {
        return TokenInformationEncoding { required_length, written: false };
    };
    output[..4].copy_from_slice(&(token.privileges.len() as u32).to_le_bytes());
    for (entry, privilege) in output[4..].chunks_exact_mut(12).zip(&token.privileges) {
        entry[..4].copy_from_slice(&privilege.luid.low.to_le_bytes());
        entry[4..8].copy_from_slice(&privilege.luid.high.to_le_bytes());
        entry[8..].copy_from_slice(&AccessToken::privilege_attributes(privilege).to_le_bytes());
    }
    TokenInformationEncoding { required_length, written: true }
}

impl TokenStore {
    /// Encode one class for a buffer that its reader has at `base`. A buffer that is too short is
    /// left alone, so an empty one asks for the length.
    pub fn encode_information(
        &self,
        id: TokenId,
        class: u32,
        base: u64,
        output: &mut [u8],
    ) -> Result<TokenInformationEncoding, u32> {
        let token = self.get(id).ok_or(STATUS_INVALID_HANDLE)?;
        let dword = |value: u32| value.to_le_bytes();
        let luid = |luid: crate::Luid| {
            let mut bytes = [0; 8];
            bytes[..4].copy_from_slice(&luid.low.to_le_bytes());
            bytes[4..].copy_from_slice(&luid.high.to_le_bytes());
            bytes
        };
        Ok(match class {
            1 => sid_behind_pointer(&token.user, Some(token.user_attributes), base, output)?,
            2 => encode_token_groups(token, base, output)?,
            3 => privileges(token, output),
            4 => encode_token_owner(token, base, output)?,
            5 => sid_behind_pointer(&token.primary_group, None, base, output)?,
            6 => encode_token_default_dacl(token, base, output),
            7 => {
                let source = self.source(id).ok_or(STATUS_INVALID_HANDLE)?;
                let mut bytes = [0; 16];
                bytes[..8].copy_from_slice(&source.name);
                bytes[8..].copy_from_slice(&luid(source.identifier));
                plain(&bytes, output)
            }
            8 => plain(&dword(token.token_type as u32), output),
            9 if token.token_type != TokenType::Impersonation => {
                return Err(STATUS_INVALID_INFO_CLASS)
            }
            9 => plain(&dword(token.impersonation_level as u32), output),
            10 => encode_token_statistics(
                self.statistics(id).ok_or(STATUS_INVALID_HANDLE)?,
                output,
            ),
            11 => encode_token_restricted_sids(token, base, output)?,
            12 => plain(&dword(token.session_id), output),
            13 => encode_token_groups_and_privileges(token, base, output)?,
            15 => plain(&dword(u32::from(token.sandbox_inert)), output),
            17 => plain(&luid(token.originating_logon_session), output),
            29 => plain(&dword(u32::from(token.low_box.is_some())), output),
            30 => encode_token_capabilities(token, base, output)?,
            31 => encode_token_app_container_sid(token, base, output)?,
            32 => {
                let number = token.low_box.as_ref().map_or(0, |low_box| low_box.number);
                plain(&dword(number), output)
            }
            _ => return Err(STATUS_INVALID_INFO_CLASS),
        })
    }
}

#[cfg(test)]
#[path = "token_query_tests.rs"]
mod tests;
