//! TDI requests between drivers: `IRP_MJ_INTERNAL_DEVICE_CONTROL` with a TDI minor code.
//!
//! The parameters of such a request are in the stack location and contain pointers into the
//! sender's memory. Some of that memory is released as soon as the call returns. [`capture`]
//! copies everything before that, so the request can go to a driver in another address space. The
//! layouts are those of the x64 `tdikrnl.h`.

use alloc::vec::Vec;

const TDI_ASSOCIATE_ADDRESS: u8 = 0x01;
const TDI_DISASSOCIATE_ADDRESS: u8 = 0x02;
const TDI_CONNECT: u8 = 0x03;
const TDI_LISTEN: u8 = 0x04;
const TDI_DISCONNECT: u8 = 0x06;
const TDI_SEND: u8 = 0x07;
const TDI_RECEIVE: u8 = 0x08;
const TDI_SEND_DATAGRAM: u8 = 0x09;
const TDI_RECEIVE_DATAGRAM: u8 = 0x0A;
const TDI_QUERY_INFORMATION: u8 = 0x0C;

/// The size of the stack location's `Parameters`, and of a `TDI_CONNECTION_INFORMATION`.
pub const PARAMETERS_BYTES: usize = 32;
pub const CONNECTION_INFORMATION_BYTES: usize = 48;

/// The most that one part of a connection information may hold. Addresses and options of the
/// protocols are far smaller; a larger length is a corrupt structure.
pub const MAX_PART_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TdiError {
    /// A request that cannot be carried to another address space, such as an event handler.
    Unsupported,
    /// The sender's structure cannot be read.
    Unreadable,
    /// A length is negative, or larger than any protocol uses.
    Length,
    InsufficientResources,
    /// The bytes are not an encoded request.
    Malformed,
}

/// The sender's memory.
pub trait SenderMemory {
    fn read(&self, address: u64, bytes: &mut [u8]) -> bool;
}

/// One buffer of a connection information. A sender may state a length and pass no buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part {
    Absent { length: u32 },
    Bytes(Vec<u8>),
}

/// What a request says about its remote end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionInformation {
    pub user_data: Part,
    pub options: Part,
    pub remote_address: Part,
}

/// Where the provider's answer about the remote end goes, and how much of it fits. The address
/// is the sender's structure, which stays valid until the request completes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReturnInformation {
    pub address: u64,
    pub user_data_length: u32,
    pub options_length: u32,
    pub remote_address_length: u32,
}

/// What the request's MDL is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Data {
    None,
    ToProvider,
    /// The provider writes as many bytes as it reports in `Information`.
    FromProvider,
    /// The provider writes the buffer and reports no length.
    WholeFromProvider,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TdiRequest {
    AssociateAddress {
        handle: u64,
    },
    DisassociateAddress,
    Connect {
        flags: u32,
        target: Option<ConnectionInformation>,
        returns: Option<ReturnInformation>,
        timeout: Option<i64>,
    },
    Listen {
        flags: u32,
        target: Option<ConnectionInformation>,
        returns: Option<ReturnInformation>,
    },
    Disconnect {
        flags: u32,
        target: Option<ConnectionInformation>,
        returns: Option<ReturnInformation>,
        timeout: Option<i64>,
    },
    Send {
        length: u32,
        flags: u32,
    },
    Receive {
        length: u32,
        flags: u32,
    },
    SendDatagram {
        length: u32,
        target: Option<ConnectionInformation>,
    },
    ReceiveDatagram {
        length: u32,
        flags: u32,
        from: Option<ConnectionInformation>,
        returns: Option<ReturnInformation>,
    },
    QueryInformation {
        query: u32,
        connection: Option<ConnectionInformation>,
    },
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]])
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from(u32_at(bytes, offset)) | u64::from(u32_at(bytes, offset + 4)) << 32
}

fn part_length(bytes: &[u8], offset: usize) -> Result<u32, TdiError> {
    let length = u32_at(bytes, offset);
    if length as usize > MAX_PART_BYTES {
        return Err(TdiError::Length);
    }
    Ok(length)
}

fn buffer(length: u32) -> Result<Vec<u8>, TdiError> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length as usize).map_err(|_| TdiError::InsufficientResources)?;
    bytes.resize(length as usize, 0);
    Ok(bytes)
}

struct Sender<'a, M> {
    parameters: &'a [u8; PARAMETERS_BYTES],
    memory: &'a M,
}

impl<M: SenderMemory> Sender<'_, M> {
    fn structure(
        &self,
        offset: usize,
    ) -> Result<Option<(u64, [u8; CONNECTION_INFORMATION_BYTES])>, TdiError> {
        let address = u64_at(self.parameters, offset);
        if address == 0 {
            return Ok(None);
        }
        let mut bytes = [0; CONNECTION_INFORMATION_BYTES];
        if !self.memory.read(address, &mut bytes) {
            return Err(TdiError::Unreadable);
        }
        Ok(Some((address, bytes)))
    }

    fn part(&self, structure: &[u8], offset: usize) -> Result<Part, TdiError> {
        let length = part_length(structure, offset)?;
        let address = u64_at(structure, offset + 8);
        if length == 0 || address == 0 {
            return Ok(Part::Absent { length });
        }
        let mut bytes = buffer(length)?;
        if !self.memory.read(address, &mut bytes) {
            return Err(TdiError::Unreadable);
        }
        Ok(Part::Bytes(bytes))
    }

    fn information(&self, offset: usize) -> Result<Option<ConnectionInformation>, TdiError> {
        let Some((_, structure)) = self.structure(offset)? else {
            return Ok(None);
        };
        Ok(Some(ConnectionInformation {
            user_data: self.part(&structure, 0)?,
            options: self.part(&structure, 16)?,
            remote_address: self.part(&structure, 32)?,
        }))
    }

    fn returns(&self, offset: usize) -> Result<Option<ReturnInformation>, TdiError> {
        let Some((address, structure)) = self.structure(offset)? else {
            return Ok(None);
        };
        Ok(Some(ReturnInformation {
            address,
            user_data_length: part_length(&structure, 0)?,
            options_length: part_length(&structure, 16)?,
            remote_address_length: part_length(&structure, 32)?,
        }))
    }

    /// `RequestSpecific` of a connect or disconnect: a pointer to a relative or absolute time.
    fn timeout(&self) -> Result<Option<i64>, TdiError> {
        let address = u64_at(self.parameters, 24);
        if address == 0 {
            return Ok(None);
        }
        let mut bytes = [0; 8];
        if !self.memory.read(address, &mut bytes) {
            return Err(TdiError::Unreadable);
        }
        Ok(Some(i64::from_le_bytes(bytes)))
    }
}

/// Copy a request out of the sender's stack location and memory, before its call returns.
pub fn capture(
    minor: u8,
    parameters: &[u8; PARAMETERS_BYTES],
    memory: &impl SenderMemory,
) -> Result<TdiRequest, TdiError> {
    let sender = Sender { parameters, memory };
    let first = u32_at(parameters, 0);
    let second = u32_at(parameters, 4);
    Ok(match minor {
        TDI_ASSOCIATE_ADDRESS => TdiRequest::AssociateAddress { handle: u64_at(parameters, 0) },
        TDI_DISASSOCIATE_ADDRESS => TdiRequest::DisassociateAddress,
        TDI_CONNECT => TdiRequest::Connect {
            flags: first,
            target: sender.information(8)?,
            returns: sender.returns(16)?,
            timeout: sender.timeout()?,
        },
        TDI_LISTEN => TdiRequest::Listen {
            flags: first,
            target: sender.information(8)?,
            returns: sender.returns(16)?,
        },
        TDI_DISCONNECT => TdiRequest::Disconnect {
            flags: first,
            target: sender.information(8)?,
            returns: sender.returns(16)?,
            timeout: sender.timeout()?,
        },
        TDI_SEND => TdiRequest::Send { length: first, flags: second },
        TDI_RECEIVE => TdiRequest::Receive { length: first, flags: second },
        TDI_SEND_DATAGRAM => {
            TdiRequest::SendDatagram { length: first, target: sender.information(8)? }
        }
        TDI_RECEIVE_DATAGRAM => TdiRequest::ReceiveDatagram {
            length: first,
            flags: u32_at(parameters, 24),
            from: sender.information(8)?,
            returns: sender.returns(16)?,
        },
        TDI_QUERY_INFORMATION => {
            TdiRequest::QueryInformation { query: first, connection: sender.information(8)? }
        }
        _ => return Err(TdiError::Unsupported),
    })
}

impl TdiRequest {
    pub fn minor(&self) -> u8 {
        match self {
            Self::AssociateAddress { .. } => TDI_ASSOCIATE_ADDRESS,
            Self::DisassociateAddress => TDI_DISASSOCIATE_ADDRESS,
            Self::Connect { .. } => TDI_CONNECT,
            Self::Listen { .. } => TDI_LISTEN,
            Self::Disconnect { .. } => TDI_DISCONNECT,
            Self::Send { .. } => TDI_SEND,
            Self::Receive { .. } => TDI_RECEIVE,
            Self::SendDatagram { .. } => TDI_SEND_DATAGRAM,
            Self::ReceiveDatagram { .. } => TDI_RECEIVE_DATAGRAM,
            Self::QueryInformation { .. } => TDI_QUERY_INFORMATION,
        }
    }

    /// Whether the call returns `STATUS_PENDING` even when the request has already completed. A
    /// sender finishes its own request in the completion routine, and again if the call returns
    /// anything else.
    pub fn always_pends(&self) -> bool {
        !matches!(
            self,
            Self::AssociateAddress { .. }
                | Self::DisassociateAddress
                | Self::QueryInformation { .. }
        )
    }

    pub fn data(&self) -> Data {
        match self {
            Self::Send { .. } | Self::SendDatagram { .. } => Data::ToProvider,
            Self::Receive { .. } | Self::ReceiveDatagram { .. } => Data::FromProvider,
            Self::QueryInformation { .. } => Data::WholeFromProvider,
            _ => Data::None,
        }
    }

    /// Where the provider's answer about the remote end goes.
    pub fn returns(&self) -> Option<ReturnInformation> {
        match self {
            Self::Connect { returns, .. }
            | Self::Listen { returns, .. }
            | Self::Disconnect { returns, .. }
            | Self::ReceiveDatagram { returns, .. } => *returns,
            _ => None,
        }
    }

    /// The request as bytes, for another address space.
    pub fn encode(&self) -> Result<Vec<u8>, TdiError> {
        let mut out = Encoder(Vec::new());
        out.bytes(&[self.minor()])?;
        match self {
            Self::AssociateAddress { handle } => out.u64(*handle)?,
            Self::DisassociateAddress => {}
            Self::Connect { flags, target, returns, timeout }
            | Self::Disconnect { flags, target, returns, timeout } => {
                out.u32(*flags)?;
                out.information(target)?;
                out.returns(returns)?;
                out.present(timeout.is_some())?;
                if let Some(timeout) = timeout {
                    out.u64(*timeout as u64)?;
                }
            }
            Self::Listen { flags, target, returns } => {
                out.u32(*flags)?;
                out.information(target)?;
                out.returns(returns)?;
            }
            Self::Send { length, flags } | Self::Receive { length, flags } => {
                out.u32(*length)?;
                out.u32(*flags)?;
            }
            Self::SendDatagram { length, target } => {
                out.u32(*length)?;
                out.information(target)?;
            }
            Self::ReceiveDatagram { length, flags, from, returns } => {
                out.u32(*length)?;
                out.u32(*flags)?;
                out.information(from)?;
                out.returns(returns)?;
            }
            Self::QueryInformation { query, connection } => {
                out.u32(*query)?;
                out.information(connection)?;
            }
        }
        Ok(out.0)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, TdiError> {
        let mut input = Decoder(bytes);
        let request = match input.take(1)?[0] {
            TDI_ASSOCIATE_ADDRESS => Self::AssociateAddress { handle: input.u64()? },
            TDI_DISASSOCIATE_ADDRESS => Self::DisassociateAddress,
            TDI_CONNECT => Self::Connect {
                flags: input.u32()?,
                target: input.information()?,
                returns: input.returns()?,
                timeout: input.timeout()?,
            },
            TDI_LISTEN => Self::Listen {
                flags: input.u32()?,
                target: input.information()?,
                returns: input.returns()?,
            },
            TDI_DISCONNECT => Self::Disconnect {
                flags: input.u32()?,
                target: input.information()?,
                returns: input.returns()?,
                timeout: input.timeout()?,
            },
            TDI_SEND => Self::Send { length: input.u32()?, flags: input.u32()? },
            TDI_RECEIVE => Self::Receive { length: input.u32()?, flags: input.u32()? },
            TDI_SEND_DATAGRAM => {
                Self::SendDatagram { length: input.u32()?, target: input.information()? }
            }
            TDI_RECEIVE_DATAGRAM => Self::ReceiveDatagram {
                length: input.u32()?,
                flags: input.u32()?,
                from: input.information()?,
                returns: input.returns()?,
            },
            TDI_QUERY_INFORMATION => {
                Self::QueryInformation { query: input.u32()?, connection: input.information()? }
            }
            _ => return Err(TdiError::Malformed),
        };
        if !input.0.is_empty() {
            return Err(TdiError::Malformed);
        }
        Ok(request)
    }
}

struct Encoder(Vec<u8>);

impl Encoder {
    fn bytes(&mut self, bytes: &[u8]) -> Result<(), TdiError> {
        self.0.try_reserve(bytes.len()).map_err(|_| TdiError::InsufficientResources)?;
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn u32(&mut self, value: u32) -> Result<(), TdiError> {
        self.bytes(&value.to_le_bytes())
    }

    fn u64(&mut self, value: u64) -> Result<(), TdiError> {
        self.bytes(&value.to_le_bytes())
    }

    fn present(&mut self, present: bool) -> Result<(), TdiError> {
        self.bytes(&[u8::from(present)])
    }

    fn part(&mut self, part: &Part) -> Result<(), TdiError> {
        match part {
            Part::Absent { length } => {
                self.present(false)?;
                self.u32(*length)
            }
            Part::Bytes(bytes) => {
                self.present(true)?;
                self.u32(bytes.len() as u32)?;
                self.bytes(bytes)
            }
        }
    }

    fn information(&mut self, value: &Option<ConnectionInformation>) -> Result<(), TdiError> {
        self.present(value.is_some())?;
        if let Some(value) = value {
            self.part(&value.user_data)?;
            self.part(&value.options)?;
            self.part(&value.remote_address)?;
        }
        Ok(())
    }

    fn returns(&mut self, value: &Option<ReturnInformation>) -> Result<(), TdiError> {
        self.present(value.is_some())?;
        if let Some(value) = value {
            self.u64(value.address)?;
            self.u32(value.user_data_length)?;
            self.u32(value.options_length)?;
            self.u32(value.remote_address_length)?;
        }
        Ok(())
    }
}

struct Decoder<'a>(&'a [u8]);

impl<'a> Decoder<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], TdiError> {
        if count > self.0.len() {
            return Err(TdiError::Malformed);
        }
        let (taken, rest) = self.0.split_at(count);
        self.0 = rest;
        Ok(taken)
    }

    fn u32(&mut self) -> Result<u32, TdiError> {
        Ok(u32_at(self.take(4)?, 0))
    }

    fn u64(&mut self) -> Result<u64, TdiError> {
        Ok(u64_at(self.take(8)?, 0))
    }

    fn present(&mut self) -> Result<bool, TdiError> {
        match self.take(1)?[0] {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(TdiError::Malformed),
        }
    }

    fn length(&mut self) -> Result<u32, TdiError> {
        self.u32().and_then(|length| {
            if length as usize > MAX_PART_BYTES { Err(TdiError::Malformed) } else { Ok(length) }
        })
    }

    fn part(&mut self) -> Result<Part, TdiError> {
        if !self.present()? {
            return Ok(Part::Absent { length: self.length()? });
        }
        let length = self.length()?;
        let source = self.take(length as usize)?;
        let mut bytes = buffer(length)?;
        bytes.copy_from_slice(source);
        Ok(Part::Bytes(bytes))
    }

    fn information(&mut self) -> Result<Option<ConnectionInformation>, TdiError> {
        if !self.present()? {
            return Ok(None);
        }
        Ok(Some(ConnectionInformation {
            user_data: self.part()?,
            options: self.part()?,
            remote_address: self.part()?,
        }))
    }

    fn returns(&mut self) -> Result<Option<ReturnInformation>, TdiError> {
        if !self.present()? {
            return Ok(None);
        }
        Ok(Some(ReturnInformation {
            address: self.u64()?,
            user_data_length: self.length()?,
            options_length: self.length()?,
            remote_address_length: self.length()?,
        }))
    }

    fn timeout(&mut self) -> Result<Option<i64>, TdiError> {
        if !self.present()? {
            return Ok(None);
        }
        Ok(Some(self.u64()? as i64))
    }
}

#[cfg(test)]
#[path = "tdi_request_tests.rs"]
mod tests;
