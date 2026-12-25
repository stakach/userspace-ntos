//! The SDDL subset `IoCreateDeviceSecure` accepts: a DACL of allow ACEs with no inheritance, as
//! the WDK's "SDDL for Device Objects" describes it. Anything else is refused, never skipped.

use super::bootstrap_directory_security::{descriptor_with_dacl, ADMIN, RESTRICTED, SYSTEM, WORLD};
use alloc::vec::Vec;

const SE_DACL_PROTECTED: u16 = 0x1000;
const LOCAL_SERVICE: [u8; 12] = nt_authority(19);
const NETWORK_SERVICE: [u8; 12] = nt_authority(20);
const NETWORK_LOGON: [u8; 12] = nt_authority(2);
const INTERACTIVE: [u8; 12] = nt_authority(4);
const SERVICE: [u8; 12] = nt_authority(6);
const ANONYMOUS: [u8; 12] = nt_authority(7);
const AUTHENTICATED: [u8; 12] = nt_authority(11);
const USERS: [u8; 16] = builtin(545);
const GUESTS: [u8; 16] = builtin(546);

const fn nt_authority(rid: u8) -> [u8; 12] {
    [1, 1, 0, 0, 0, 0, 0, 5, rid, 0, 0, 0]
}

const fn builtin(rid: u16) -> [u8; 16] {
    let rid = rid.to_le_bytes();
    [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, rid[0], rid[1], 0, 0]
}

/// The self-relative descriptor of `D:[P](A;;rights;;;sid)...`.
pub fn device_security_descriptor_from_sddl(sddl: &[u16]) -> Result<Vec<u8>, u32> {
    let mut text = Vec::new();
    text.try_reserve_exact(sddl.len()).map_err(|_| crate::create_token::STATUS_INSUFFICIENT_RESOURCES)?;
    for &unit in sddl {
        text.push(u8::try_from(unit).map_err(|_| crate::STATUS_INVALID_PARAMETER)?);
    }
    let mut rest = text.strip_prefix(b"D:").ok_or(crate::STATUS_INVALID_PARAMETER)?;
    let mut control = 0;
    if let Some(after) = rest.strip_prefix(b"P") {
        control = SE_DACL_PROTECTED;
        rest = after;
    }
    let mut aces: Vec<(Vec<u8>, u32, u8)> = Vec::new();
    while !rest.is_empty() {
        let body = rest.strip_prefix(b"(").ok_or(crate::STATUS_INVALID_PARAMETER)?;
        let end = body.iter().position(|&c| c == b')').ok_or(crate::STATUS_INVALID_PARAMETER)?;
        aces.push(ace(&body[..end])?);
        rest = &body[end + 1..];
    }
    let borrowed: Vec<_> =
        aces.iter().map(|(sid, mask, flags)| (sid.as_slice(), *mask, *flags)).collect();
    descriptor_with_dacl(&borrowed, control)
}

fn ace(body: &[u8]) -> Result<(Vec<u8>, u32, u8), u32> {
    let mut fields = body.split(|&c| c == b';');
    let mut next = || fields.next().ok_or(crate::STATUS_INVALID_PARAMETER);
    let (kind, flags, rights) = (next()?, next()?, next()?);
    let (object, inherited, sid) = (next()?, next()?, next()?);
    if kind != b"A"
        || !flags.is_empty()
        || !object.is_empty()
        || !inherited.is_empty()
        || fields.next().is_some()
    {
        return Err(crate::STATUS_INVALID_PARAMETER);
    }
    Ok((sid_bytes(sid)?, access_mask(rights)?, 0))
}

fn access_mask(rights: &[u8]) -> Result<u32, u32> {
    if let Some(hex) = rights.strip_prefix(b"0x") {
        let hex = core::str::from_utf8(hex).map_err(|_| crate::STATUS_INVALID_PARAMETER)?;
        if hex.is_empty() || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(crate::STATUS_INVALID_PARAMETER);
        }
        return u32::from_str_radix(hex, 16).map_err(|_| crate::STATUS_INVALID_PARAMETER);
    }
    if rights.is_empty() || rights.len() % 2 != 0 {
        return Err(crate::STATUS_INVALID_PARAMETER);
    }
    rights.chunks_exact(2).try_fold(0, |mask, right| {
        Ok(mask
            | match right {
                b"GA" => crate::GENERIC_ALL,
                b"GR" => crate::GENERIC_READ,
                b"GW" => crate::GENERIC_WRITE,
                b"GX" => crate::GENERIC_EXECUTE,
                b"SD" => 0x0001_0000,
                b"RC" => crate::READ_CONTROL,
                b"WD" => 0x0004_0000,
                b"WO" => 0x0008_0000,
                _ => return Err(crate::STATUS_INVALID_PARAMETER),
            })
    })
}

fn sid_bytes(sid: &[u8]) -> Result<Vec<u8>, u32> {
    let known: &[u8] = match sid {
        b"SY" => &SYSTEM,
        b"BA" => &ADMIN,
        b"WD" => &WORLD,
        b"RC" => &RESTRICTED,
        b"LS" => &LOCAL_SERVICE,
        b"NS" => &NETWORK_SERVICE,
        b"NU" => &NETWORK_LOGON,
        b"IU" => &INTERACTIVE,
        b"SU" => &SERVICE,
        b"AN" => &ANONYMOUS,
        b"AU" => &AUTHENTICATED,
        b"BU" => &USERS,
        b"BG" => &GUESTS,
        _ => return numeric_sid(sid),
    };
    Ok(known.to_vec())
}

/// `S-1-<authority>-<sub-authority>...`, in decimal.
fn numeric_sid(sid: &[u8]) -> Result<Vec<u8>, u32> {
    let text = core::str::from_utf8(sid).map_err(|_| crate::STATUS_INVALID_PARAMETER)?;
    let mut numbers = text.strip_prefix("S-1-").ok_or(crate::STATUS_INVALID_PARAMETER)?.split('-');
    let decimal = |part: &str| {
        (!part.is_empty() && part.bytes().all(|c| c.is_ascii_digit()))
            .then(|| part.parse::<u64>().ok())
            .flatten()
            .ok_or(crate::STATUS_INVALID_PARAMETER)
    };
    let authority = decimal(numbers.next().ok_or(crate::STATUS_INVALID_PARAMETER)?)?;
    if authority >> 48 != 0 {
        return Err(crate::STATUS_INVALID_PARAMETER);
    }
    let mut bytes = alloc::vec![1, 0];
    bytes.extend_from_slice(&authority.to_be_bytes()[2..]);
    for part in numbers {
        let value = u32::try_from(decimal(part)?).map_err(|_| crate::STATUS_INVALID_PARAMETER)?;
        bytes.extend_from_slice(&value.to_le_bytes());
        bytes[1] += 1;
        if bytes[1] > 15 {
            return Err(crate::STATUS_INVALID_PARAMETER);
        }
    }
    if bytes[1] == 0 {
        return Err(crate::STATUS_INVALID_PARAMETER);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{native_sd::parse_self_relative_descriptor, validate_security_descriptor_bytes};

    fn parse(text: &str) -> Result<Vec<u8>, u32> {
        device_security_descriptor_from_sddl(&text.encode_utf16().collect::<Vec<_>>())
    }

    /// (mask, SID) of each ACE.
    fn aces(descriptor: &[u8]) -> Vec<(u32, Vec<u8>)> {
        validate_security_descriptor_bytes(descriptor).unwrap();
        let at = u32::from_le_bytes(descriptor[16..20].try_into().unwrap()) as usize;
        let count = u16::from_le_bytes(descriptor[at + 4..at + 6].try_into().unwrap());
        let mut ace = at + 8;
        (0..count)
            .map(|_| {
                assert_eq!(descriptor[ace..ace + 2], [0, 0]);
                let size = u16::from_le_bytes(descriptor[ace + 2..ace + 4].try_into().unwrap());
                let mask = u32::from_le_bytes(descriptor[ace + 4..ace + 8].try_into().unwrap());
                let sid = descriptor[ace + 8..ace + size as usize].to_vec();
                ace += size as usize;
                (mask, sid)
            })
            .collect()
    }

    #[test]
    fn the_wdk_constants_parse() {
        let descriptor = parse("D:P(A;;GA;;;SY)(A;;GRGWGX;;;BA)(A;;GR;;;WD)(A;;GR;;;RC)").unwrap();
        assert_eq!(
            aces(&descriptor),
            [
                (0x1000_0000, SYSTEM.to_vec()),
                (0xe000_0000, ADMIN.to_vec()),
                (0x8000_0000, WORLD.to_vec()),
                (0x8000_0000, RESTRICTED.to_vec()),
            ]
        );
        assert_eq!(
            u16::from_le_bytes([descriptor[2], descriptor[3]]) & SE_DACL_PROTECTED,
            SE_DACL_PROTECTED
        );
        let parsed = parse_self_relative_descriptor(&descriptor).unwrap();
        assert!(parsed.owner.is_none() && parsed.group.is_none());
    }

    #[test]
    fn a_kernel_only_device_has_an_empty_dacl_not_a_missing_one() {
        let descriptor = parse("D:P").unwrap();
        assert_ne!(descriptor[16..20], [0; 4], "a missing DACL would grant everything");
        assert!(aces(&descriptor).is_empty());
    }

    #[test]
    fn hex_rights_and_numeric_sids_parse() {
        let descriptor = parse("D:(A;;0x12019f;;;S-1-5-32-544)(A;;SDRCWDWO;;;S-1-5-19)").unwrap();
        assert_eq!(
            aces(&descriptor),
            [(0x0012_019f, ADMIN.to_vec()), (0x000f_0000, LOCAL_SERVICE.to_vec())]
        );
    }

    #[test]
    fn anything_else_is_refused() {
        for text in [
            "",
            "P",
            "O:BAD:P",
            "D:P(A;;GA;;;SY",
            "D:P(A;;GA;;;SY)x",
            "D:PAI(A;;GA;;;SY)",
            "D:P(D;;GA;;;WD)",
            "D:P(A;OI;GA;;;SY)",
            "D:P(A;;;;;SY)",
            "D:P(A;;GAG;;;SY)",
            "D:P(A;;ZZ;;;SY)",
            "D:P(A;;0x;;;SY)",
            "D:P(A;;0x+1;;;SY)",
            "D:P(A;;0x100000000;;;SY)",
            "D:P(A;;GA;;;)",
            "D:P(A;;GA;;;QQ)",
            "D:P(A;;GA;;;S-1-5)",
            "D:P(A;;GA;;;S-1-5-+8)",
            "D:P(A;;GA;;;S-1-5-4294967296)",
            "D:P(A;;GA;;;S-2-5-18)",
            "D:P(A;;GA;;SY)",
            "D:P(A;;GA;;;SY;)",
            "D:P(A;;GA;;;\u{100}Y)",
        ] {
            assert_eq!(parse(text), Err(crate::STATUS_INVALID_PARAMETER), "{text:?}");
        }
        let many = alloc::format!("D:P(A;;GA;;;S-1-5{})", "-1".repeat(16));
        assert_eq!(parse(&many), Err(crate::STATUS_INVALID_PARAMETER));
    }
}
