//! `RtlUniform`, `RtlRandom` and `RtlRandomEx`: numbers for callers that need no secret.

/// `RtlUniform`: one step of the linear generator, `(x * 0x7fffffed + 0x7fffffc3) mod 0x7fffffff`.
/// The new value is also the new seed.
pub fn uniform(seed: &mut u32) -> u32 {
    *seed = ((u64::from(*seed) * 0x7fff_ffed + 0x7fff_ffc3) % 0x7fff_ffff) as u32;
    *seed
}

/// `RtlRandom`: a value in `[0, 0x7fffffff)`. NT mixes the generator's values through a table; the
/// order that gives is not part of the contract, so this is the generator itself.
pub fn random(seed: &mut u32) -> u32 {
    uniform(seed)
}

/// `RtlRandomEx`: as [`random`].
pub fn random_ex(seed: &mut u32) -> u32 {
    uniform(seed)
}
