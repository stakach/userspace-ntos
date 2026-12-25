//! A UTF-16 name sent to a driver domain in registers, a few units per reply.

/// UTF-16 units one reply carries.
pub const UNITS: usize = 8;

/// The units of `name` from `offset`, zero-padded.
pub fn encode(name: &[u16], offset: usize) -> [u64; 2] {
    let mut words = [0u64; 2];
    for (index, unit) in name.iter().skip(offset).take(UNITS).enumerate() {
        words[index / 4] |= u64::from(*unit) << (16 * (index % 4));
    }
    words
}

/// The units of one reply.
pub fn decode(words: [u64; 2]) -> [u16; UNITS] {
    core::array::from_fn(|index| (words[index / 4] >> (16 * (index % 4))) as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_survives_its_chunks() {
        let name: [u16; 19] = core::array::from_fn(|index| 0xff00 + index as u16);
        let mut read = [0u16; 24];
        for offset in (0..name.len()).step_by(UNITS) {
            read[offset..offset + UNITS].copy_from_slice(&decode(encode(&name, offset)));
        }
        assert_eq!(read[..19], name);
        assert_eq!(read[19..], [0; 5]);
        assert_eq!(encode(&name, 19), [0, 0]);
        assert_eq!(encode(&name, usize::MAX), [0, 0]);
    }
}
