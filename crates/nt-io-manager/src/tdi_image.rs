//! A TDI request as one block of bytes that works at any address.
//!
//! The block holds the stack location's parameters, the structures they point to, and the data of
//! the request. Its pointers are offsets until [`bind`] adds the address at which the provider
//! holds it. The provider then uses the block in place, so the block also returns the answer.
//! [`answer`] works out the layout again from the request: of what the provider may have written,
//! it uses only lengths and bytes.

use alloc::vec::Vec;

use crate::tdi_request::{
    ConnectionInformation, Data, Part, SenderMemoryMut, TdiError, TdiRequest,
    CONNECTION_INFORMATION_BYTES, PARAMETERS_BYTES,
};

const TOTAL: usize = 0;
const MINOR: usize = 4;
const DATA_OFFSET: usize = 8;
const DATA_LENGTH: usize = 12;
const PARAMETERS: usize = 16;
const POINTER_COUNT: usize = PARAMETERS + PARAMETERS_BYTES;
const POINTERS: usize = POINTER_COUNT + 4;
/// Three in the parameters, and three in each of two connection informations.
const MAX_POINTERS: usize = 9;
const BODY: usize = POINTERS + MAX_POINTERS * 4;

const _: () = assert!(BODY % 8 == 0);

/// Where the three parts of a connection information are; zero is no buffer.
#[derive(Clone, Copy)]
struct InformationLayout {
    at: usize,
    parts: [(usize, usize); 3],
}

struct Layout {
    target: Option<InformationLayout>,
    returns: Option<InformationLayout>,
    timeout: Option<usize>,
    data: usize,
    total: usize,
}

struct Cursor(usize);

impl Cursor {
    /// Room for `bytes`, at an address that suits any structure.
    fn take(&mut self, bytes: usize) -> Result<usize, TdiError> {
        let at = self.0.checked_add(7).ok_or(TdiError::Length)? & !7;
        self.0 = at.checked_add(bytes).ok_or(TdiError::Length)?;
        Ok(at)
    }

    fn information(
        &mut self,
        information: &ConnectionInformation,
    ) -> Result<InformationLayout, TdiError> {
        let at = self.take(CONNECTION_INFORMATION_BYTES)?;
        let mut placed = [(0, 0); 3];
        for (place, part) in placed.iter_mut().zip(parts(information)) {
            if let Part::Bytes(bytes) = part {
                *place = (self.take(bytes.len())?, bytes.len());
            }
        }
        Ok(InformationLayout { at, parts: placed })
    }
}

fn parts(information: &ConnectionInformation) -> [&Part; 3] {
    [
        &information.user_data,
        &information.options,
        &information.remote_address,
    ]
}

fn target(request: &TdiRequest) -> Option<&ConnectionInformation> {
    match request {
        TdiRequest::Connect { target, .. }
        | TdiRequest::Listen { target, .. }
        | TdiRequest::Disconnect { target, .. }
        | TdiRequest::SendDatagram { target, .. }
        | TdiRequest::ReceiveDatagram { from: target, .. }
        | TdiRequest::QueryInformation {
            connection: target, ..
        } => target.as_ref(),
        _ => None,
    }
}

fn timeout(request: &TdiRequest) -> Option<i64> {
    match request {
        TdiRequest::Connect { timeout, .. } | TdiRequest::Disconnect { timeout, .. } => *timeout,
        _ => None,
    }
}

fn layout(request: &TdiRequest, data_length: usize) -> Result<Layout, TdiError> {
    let mut cursor = Cursor(BODY);
    let target = target(request)
        .map(|information| cursor.information(information))
        .transpose()?;
    let returns = request
        .returns()
        .map(|returns| cursor.information(&returns.present))
        .transpose()?;
    let timeout = timeout(request).map(|_| cursor.take(8)).transpose()?;
    let data = cursor.take(data_length)?;
    let total = cursor.0;
    u32::try_from(total).map_err(|_| TdiError::Length)?;
    Ok(Layout {
        target,
        returns,
        timeout,
        data,
        total,
    })
}

/// The size of the block for a request whose MDL describes `data_length` bytes.
pub fn image_bytes(request: &TdiRequest, data_length: usize) -> Result<usize, TdiError> {
    Ok(layout(request, data_length)?.total)
}

struct Builder(Vec<u8>);

impl Builder {
    fn u32(&mut self, at: usize, value: u32) {
        self.0[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn u64(&mut self, at: usize, value: u64) {
        self.0[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn pointer(&mut self, at: usize, to: usize) {
        let count = u32_at(&self.0, POINTER_COUNT) as usize;
        self.u32(POINTERS + count * 4, at as u32);
        self.u32(POINTER_COUNT, count as u32 + 1);
        self.u64(at, to as u64);
    }

    /// The structure's lengths, and its parts with pointers to them.
    fn information(&mut self, layout: InformationLayout, information: &ConnectionInformation) {
        let placed = layout.parts.into_iter().zip(parts(information));
        for (index, ((at, _), part)) in placed.enumerate() {
            let field = layout.at + index * 16;
            match part {
                Part::Absent { length } => self.u32(field, *length),
                Part::Bytes(bytes) => {
                    self.u32(field, bytes.len() as u32);
                    self.pointer(field + 8, at);
                    self.0[at..at + bytes.len()].copy_from_slice(bytes);
                }
            }
        }
    }
}

/// Lay out a request. `data_length` is what the sender's MDL describes; `data` is what the
/// provider may read there, and is empty for a request that only receives.
pub fn build(request: &TdiRequest, data_length: usize, data: &[u8]) -> Result<Vec<u8>, TdiError> {
    let expected = if request.data() == Data::ToProvider {
        data_length
    } else {
        0
    };
    if data.len() != expected {
        return Err(TdiError::Length);
    }
    let layout = layout(request, data_length)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(layout.total)
        .map_err(|_| TdiError::InsufficientResources)?;
    bytes.resize(layout.total, 0);
    let mut image = Builder(bytes);
    image.u32(TOTAL, layout.total as u32);
    image.u32(MINOR, u32::from(request.minor()));
    image.u32(DATA_OFFSET, layout.data as u32);
    image.u32(DATA_LENGTH, data_length as u32);
    image.0[layout.data..layout.data + data.len()].copy_from_slice(data);
    match *request {
        TdiRequest::AssociateAddress { handle } => image.u64(PARAMETERS, handle),
        TdiRequest::DisassociateAddress => {}
        TdiRequest::Connect { flags, .. }
        | TdiRequest::Listen { flags, .. }
        | TdiRequest::Disconnect { flags, .. } => image.u32(PARAMETERS, flags),
        TdiRequest::Send { length, flags } | TdiRequest::Receive { length, flags } => {
            image.u32(PARAMETERS, length);
            image.u32(PARAMETERS + 4, flags);
        }
        TdiRequest::SendDatagram { length, .. } => image.u32(PARAMETERS, length),
        TdiRequest::ReceiveDatagram { length, flags, .. } => {
            image.u32(PARAMETERS, length);
            image.u32(PARAMETERS + 24, flags);
        }
        TdiRequest::QueryInformation { query, .. } => image.u32(PARAMETERS, query),
    }
    if let (Some(place), Some(information)) = (layout.target, target(request)) {
        image.pointer(PARAMETERS + 8, place.at);
        image.information(place, information);
    }
    if let (Some(place), Some(returns)) = (layout.returns, request.returns()) {
        image.pointer(PARAMETERS + 16, place.at);
        image.information(place, &returns.present);
    }
    if let (Some(at), Some(timeout)) = (layout.timeout, timeout(request)) {
        image.pointer(PARAMETERS + 24, at);
        image.u64(at, timeout as u64);
    }
    Ok(image.0)
}

/// What the provider's stack location and MDL are made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bound {
    pub minor: u8,
    pub parameters: [u8; PARAMETERS_BYTES],
    /// The address and length of the data, when there is any.
    pub data: Option<(u64, u32)>,
}

/// Turn the offsets of an image into pointers, once. `base` is the image's address.
pub fn bind(image: &mut [u8], base: u64) -> Option<Bound> {
    if image.len() < BODY
        || base == 0
        || base % 8 != 0
        || u32_at(image, TOTAL) as usize != image.len()
        || base.checked_add(image.len() as u64).is_none()
    {
        return None;
    }
    let count = u32_at(image, POINTER_COUNT) as usize;
    let data = u32_at(image, DATA_OFFSET) as usize;
    let data_length = u32_at(image, DATA_LENGTH) as usize;
    if count > MAX_POINTERS || data < BODY || data.checked_add(data_length) != Some(image.len()) {
        return None;
    }
    let minor = u8::try_from(u32_at(image, MINOR)).ok()?;
    for index in 0..count {
        let at = u32_at(image, POINTERS + index * 4) as usize;
        let field = image.get_mut(at..at.checked_add(8)?)?;
        let to = u64::from_le_bytes(field.try_into().ok()?);
        let in_parameters = (PARAMETERS..POINTER_COUNT).contains(&at);
        if !(in_parameters || at >= BODY) || to < BODY as u64 || to > data as u64 {
            return None;
        }
        field.copy_from_slice(&(base + to).to_le_bytes());
    }
    Some(Bound {
        minor,
        parameters: image[PARAMETERS..POINTER_COUNT].try_into().ok()?,
        data: (data_length != 0).then_some((base + data as u64, data_length as u32)),
    })
}

/// What a finished request gives back to its sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer<'a> {
    /// The bytes that the provider wrote through the MDL.
    pub data: &'a [u8],
    /// User data, options and remote address, for the sender's `ReturnConnectionInformation`.
    pub returns: Option<[&'a [u8]; 3]>,
}

impl Answer<'_> {
    /// Give the answer to the sender. `data` is the address that the sender's MDL describes. The
    /// buffers for the remote end are the ones the sender's structure names now.
    pub fn deliver(&self, request: &TdiRequest, data: u64, memory: &impl SenderMemoryMut) -> bool {
        if !self.data.is_empty() && !memory.write(data, self.data) {
            return false;
        }
        let (Some(returns), Some(answered)) = (request.returns(), self.returns) else {
            return true;
        };
        parts(&returns.present)
            .into_iter()
            .zip(answered)
            .enumerate()
            .all(|(index, (part, bytes))| {
                if matches!(part, Part::Absent { .. }) {
                    return true;
                }
                let field = returns.address + index as u64 * 16;
                let mut buffer = [0; 8];
                memory.read(field + 8, &mut buffer)
                    && (bytes.is_empty() || memory.write(u64::from_le_bytes(buffer), bytes))
                    && memory.write(field, &(bytes.len() as u32).to_le_bytes())
            })
    }
}

/// Read a provider's answer. A length that does not fit the sender's buffer is refused.
pub fn answer<'a>(
    request: &TdiRequest,
    data_length: usize,
    information: u64,
    image: &'a [u8],
) -> Result<Answer<'a>, TdiError> {
    let layout = layout(request, data_length)?;
    if image.len() != layout.total {
        return Err(TdiError::Length);
    }
    let written = match request.data() {
        Data::None | Data::ToProvider => 0,
        Data::FromProvider => usize::try_from(information).map_err(|_| TdiError::Length)?,
        Data::WholeFromProvider => data_length,
    };
    if written > data_length {
        return Err(TdiError::Length);
    }
    let returns = match layout.returns {
        None => None,
        Some(place) => {
            let mut parts: [&[u8]; 3] = [&[]; 3];
            for (index, (part, (at, room))) in parts.iter_mut().zip(place.parts).enumerate() {
                let length = u32_at(image, place.at + index * 16) as usize;
                if room == 0 {
                    continue;
                }
                if length > room {
                    return Err(TdiError::Length);
                }
                *part = &image[at..at + length];
            }
            Some(parts)
        }
    };
    Ok(Answer {
        data: &image[layout.data..layout.data + written],
        returns,
    })
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

#[cfg(test)]
#[path = "tdi_image_tests.rs"]
mod tests;
