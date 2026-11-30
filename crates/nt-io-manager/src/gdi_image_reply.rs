//! Defined reply words for the hosted GDI image service.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GdiImageReply {
    pub status: u32,
    pub handle: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyError {
    Malformed,
}

/// The service replies with exactly status and handle. Registers beyond `words`
/// belong to the caller's prior request and have no reply meaning.
pub fn decode(words: u64, registers: [u64; 4]) -> Result<GdiImageReply, ReplyError> {
    if words != 2 {
        return Err(ReplyError::Malformed);
    }
    let status = u32::try_from(registers[0]).map_err(|_| ReplyError::Malformed)?;
    let handle = registers[1];
    if (status == 0 && handle == 0) || (status != 0 && (status & 0x8000_0000 == 0 || handle != 0)) {
        return Err(ReplyError::Malformed);
    }
    Ok(GdiImageReply { status, handle })
}
