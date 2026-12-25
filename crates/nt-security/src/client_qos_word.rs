//! A client's quality of service as one word, for the driver calls and the CREATE that carry it.
//! Zero means the client named none; every other value has [`PRESENT`] set.

use crate::{
    SecurityContextTrackingMode, SecurityImpersonationLevel, SecurityQualityOfService,
    STATUS_INVALID_PARAMETER,
};

const LEVEL: u32 = 0x3;
const DYNAMIC: u32 = 0x100;
const EFFECTIVE_ONLY: u32 = 0x200;
const PRESENT: u32 = 0x8000_0000;

pub fn encode(qos: Option<SecurityQualityOfService>) -> u32 {
    qos.map_or(0, |qos| {
        let dynamic = qos.tracking_mode == SecurityContextTrackingMode::Dynamic;
        PRESENT
            | qos.impersonation_level as u32
            | if dynamic { DYNAMIC } else { 0 }
            | if qos.effective_only { EFFECTIVE_ONLY } else { 0 }
    })
}

pub fn decode(word: u32) -> Result<Option<SecurityQualityOfService>, u32> {
    if word == 0 {
        return Ok(None);
    }
    if word & PRESENT == 0 || word & !(PRESENT | LEVEL | DYNAMIC | EFFECTIVE_ONLY) != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(Some(SecurityQualityOfService {
        impersonation_level: SecurityImpersonationLevel::try_from(word & LEVEL)?,
        tracking_mode: if word & DYNAMIC != 0 {
            SecurityContextTrackingMode::Dynamic
        } else {
            SecurityContextTrackingMode::Static
        },
        effective_only: word & EFFECTIVE_ONLY != 0,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_quality_of_service_survives_the_word() {
        assert_eq!(decode(encode(None)), Ok(None));
        for level in 0..4 {
            for tracking_mode in
                [SecurityContextTrackingMode::Static, SecurityContextTrackingMode::Dynamic]
            {
                for effective_only in [false, true] {
                    let qos = Some(SecurityQualityOfService {
                        impersonation_level: SecurityImpersonationLevel::try_from(level).unwrap(),
                        tracking_mode,
                        effective_only,
                    });
                    assert_ne!(encode(qos), 0);
                    assert_eq!(decode(encode(qos)), Ok(qos));
                    let native = qos.unwrap().to_native_bytes();
                    assert_eq!(SecurityQualityOfService::from_native_bytes(&native).ok(), qos);
                }
            }
        }
    }

    #[test]
    fn a_word_nobody_encodes_is_refused() {
        for word in [2, PRESENT | 4, PRESENT | 0x400, DYNAMIC] {
            assert_eq!(decode(word), Err(STATUS_INVALID_PARAMETER), "{word:#x}");
        }
    }
}
