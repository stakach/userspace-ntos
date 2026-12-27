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
const TDI_ACCEPT: u8 = 0x05;
const TDI_DISCONNECT: u8 = 0x06;
const TDI_SEND: u8 = 0x07;
const TDI_RECEIVE: u8 = 0x08;
const TDI_SEND_DATAGRAM: u8 = 0x09;
const TDI_RECEIVE_DATAGRAM: u8 = 0x0A;
const TDI_QUERY_INFORMATION: u8 = 0x0C;

/// Whether the call returns `STATUS_PENDING` even when the request has already completed. A
/// transport marks these requests pending before it looks at them. A sender finishes its own
/// request in the completion routine, and does so again if the call returns a final status.
pub fn always_pends(minor: u8) -> bool {
    matches!(
        minor,
        TDI_CONNECT
            | TDI_LISTEN
            | TDI_ACCEPT
            | TDI_DISCONNECT
            | TDI_SEND
            | TDI_RECEIVE
            | TDI_SEND_DATAGRAM
            | TDI_RECEIVE_DATAGRAM
    )
}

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
/// is the sender's structure, which stays valid until the request completes. A part without a
/// buffer has no room.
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
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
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
    bytes
        .try_reserve_exact(length as usize)
        .map_err(|_| TdiError::InsufficientResources)?;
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
        let room = |offset| {
            let length = part_length(&structure, offset)?;
            Ok(if u64_at(&structure, offset + 8) == 0 {
                0
            } else {
                length
            })
        };
        Ok(Some(ReturnInformation {
            address,
            user_data_length: room(0)?,
            options_length: room(16)?,
            remote_address_length: room(32)?,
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
        TDI_ASSOCIATE_ADDRESS => TdiRequest::AssociateAddress {
            handle: u64_at(parameters, 0),
        },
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
        TDI_SEND => TdiRequest::Send {
            length: first,
            flags: second,
        },
        TDI_RECEIVE => TdiRequest::Receive {
            length: first,
            flags: second,
        },
        TDI_SEND_DATAGRAM => TdiRequest::SendDatagram {
            length: first,
            target: sender.information(8)?,
        },
        TDI_RECEIVE_DATAGRAM => TdiRequest::ReceiveDatagram {
            length: first,
            flags: u32_at(parameters, 24),
            from: sender.information(8)?,
            returns: sender.returns(16)?,
        },
        TDI_QUERY_INFORMATION => TdiRequest::QueryInformation {
            query: first,
            connection: sender.information(8)?,
        },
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
}

#[cfg(test)]
#[path = "tdi_request_tests.rs"]
mod tests;
