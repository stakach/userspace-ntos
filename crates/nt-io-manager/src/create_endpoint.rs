//! What a CREATE opens: a file, or the server end of a named pipe or mailslot with its
//! parameters (`IoCreateFile`'s `CREATE_FILE_TYPE`).

use nt_io_abi::{major, CreateEndpointBlock};
use nt_status::NtStatus;

const FILE_SHARE_WRITE: u32 = 0x02;
const FILE_SHARE_DELETE: u32 = 0x04;
/// `FILE_VALID_PIPE_OPTION_FLAGS` and `FILE_VALID_MAILSLOT_OPTION_FLAGS`.
const VALID_ENDPOINT_OPTIONS: u32 = 0x32;

/// `NAMED_PIPE_CREATE_PARAMETERS`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NamedPipeParameters {
    pub pipe_type: u32,
    pub read_mode: u32,
    pub completion_mode: u32,
    pub maximum_instances: u32,
    pub inbound_quota: u32,
    pub outbound_quota: u32,
    /// `None` when the caller gave no time-out (`TimeoutSpecified` is FALSE).
    pub default_timeout: Option<i64>,
}

/// `MAILSLOT_CREATE_PARAMETERS`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MailslotParameters {
    pub quota: u32,
    pub maximum_message_size: u32,
    /// `None` when the caller gave no time-out (`TimeoutSpecified` is FALSE).
    pub read_timeout: Option<i64>,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum CreateEndpoint {
    #[default]
    File,
    NamedPipe(NamedPipeParameters),
    Mailslot(MailslotParameters),
}

impl CreateEndpoint {
    pub const fn major(&self) -> u8 {
        match self {
            Self::File => major::IRP_MJ_CREATE,
            Self::NamedPipe(_) => major::IRP_MJ_CREATE_NAMED_PIPE,
            Self::Mailslot(_) => major::IRP_MJ_CREATE_MAILSLOT,
        }
    }

    /// `IopCreateFile`'s checks of a pipe or mailslot create from user mode.
    pub fn validate(
        &self,
        share_access: u32,
        disposition: u32,
        create_options: u32,
    ) -> Result<(), NtStatus> {
        let valid = match self {
            Self::File => true,
            Self::NamedPipe(pipe) => {
                pipe.pipe_type <= 1
                    && pipe.read_mode <= 1
                    && pipe.completion_mode <= 1
                    && share_access & FILE_SHARE_DELETE == 0
                    && (nt_fs::FILE_OPEN..=nt_fs::FILE_OPEN_IF).contains(&disposition)
                    && create_options & !VALID_ENDPOINT_OPTIONS == 0
            }
            Self::Mailslot(_) => {
                share_access & FILE_SHARE_DELETE == 0
                    && share_access & !FILE_SHARE_WRITE != 0
                    && disposition == nt_fs::FILE_CREATE
                    && create_options & !VALID_ENDPOINT_OPTIONS == 0
            }
        };
        if valid { Ok(()) } else { Err(NtStatus::INVALID_PARAMETER) }
    }

    /// The parameters in the WDK's layout, for the driver's CREATE stack location.
    pub fn block(&self) -> CreateEndpointBlock {
        let mut block = CreateEndpointBlock::default();
        match *self {
            Self::File => {}
            Self::NamedPipe(pipe) => {
                block.0[0] = pair(pipe.pipe_type, pipe.read_mode);
                block.0[1] = pair(pipe.completion_mode, pipe.maximum_instances);
                block.0[2] = pair(pipe.inbound_quota, pipe.outbound_quota);
                block.0[3] = pipe.default_timeout.unwrap_or(0) as u64;
                block.0[4] = u64::from(pipe.default_timeout.is_some());
            }
            Self::Mailslot(slot) => {
                block.0[0] = pair(slot.quota, slot.maximum_message_size);
                block.0[1] = slot.read_timeout.unwrap_or(0) as u64;
                block.0[2] = u64::from(slot.read_timeout.is_some());
            }
        }
        block
    }
}

/// Two consecutive ULONGs.
fn pair(first: u32, second: u32) -> u64 {
    u64::from(first) | u64::from(second) << 32
}

#[cfg(test)]
mod tests {
    use super::*;
    use nt_fs::{FILE_CREATE, FILE_OPEN, FILE_OPEN_IF, FILE_SUPERSEDE};

    const PIPE: NamedPipeParameters = NamedPipeParameters {
        pipe_type: 0,
        read_mode: 1,
        completion_mode: 1,
        maximum_instances: 3,
        inbound_quota: 0x200,
        outbound_quota: 0x400,
        default_timeout: Some(-500_000),
    };
    const SLOT: MailslotParameters =
        MailslotParameters { quota: 0, maximum_message_size: 0x1a8, read_timeout: Some(-1) };

    fn bytes(endpoint: CreateEndpoint) -> alloc::vec::Vec<u8> {
        let size = nt_io_abi::create_endpoint_size(endpoint.major()).unwrap();
        let block = endpoint.block();
        block.0.iter().flat_map(|word| word.to_le_bytes()).take(size).collect()
    }

    #[test]
    fn pipe_parameters_have_the_wdk_layout() {
        let bytes = bytes(CreateEndpoint::NamedPipe(PIPE));
        assert_eq!(bytes.len(), 0x28);
        let ulong = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        assert_eq!([0, 4, 8, 12, 16, 20].map(ulong), [0, 1, 1, 3, 0x200, 0x400]);
        assert_eq!(bytes[0x18..0x20], (-500_000i64).to_le_bytes());
        assert_eq!(bytes[0x20], 1);
        let unset = CreateEndpoint::NamedPipe(NamedPipeParameters { default_timeout: None, ..PIPE });
        assert_eq!(unset.block().0[3..], [0, 0]);
    }

    #[test]
    fn mailslot_parameters_have_the_wdk_layout() {
        let bytes = bytes(CreateEndpoint::Mailslot(SLOT));
        assert_eq!(bytes.len(), 0x18);
        assert_eq!(bytes[..8], [0, 0, 0, 0, 0xa8, 1, 0, 0]);
        assert_eq!(bytes[8..16], (-1i64).to_le_bytes());
        assert_eq!(bytes[16], 1);
    }

    #[test]
    fn a_file_has_no_block() {
        assert_eq!(CreateEndpoint::File.block(), CreateEndpointBlock::default());
        assert_eq!(nt_io_abi::create_endpoint_size(major::IRP_MJ_CREATE), None);
    }

    #[test]
    fn invalid_pipe_creates_are_refused() {
        let check = |pipe, share, disposition, options| {
            CreateEndpoint::NamedPipe(pipe).validate(share, disposition, options)
        };
        assert_eq!(check(PIPE, 3, FILE_OPEN_IF, 0x20), Ok(()));
        assert_eq!(check(PIPE, 0, FILE_CREATE, 0), Ok(()));
        for (pipe, share, disposition, options) in [
            (NamedPipeParameters { pipe_type: 2, ..PIPE }, 3, FILE_OPEN_IF, 0),
            (NamedPipeParameters { read_mode: 2, ..PIPE }, 3, FILE_OPEN_IF, 0),
            (NamedPipeParameters { completion_mode: 2, ..PIPE }, 3, FILE_OPEN_IF, 0),
            (PIPE, 7, FILE_OPEN_IF, 0),
            (PIPE, 3, FILE_SUPERSEDE, 0),
            (PIPE, 3, 4, 0),
            (PIPE, 3, FILE_OPEN_IF, 1),
        ] {
            assert_eq!(check(pipe, share, disposition, options), Err(NtStatus::INVALID_PARAMETER));
        }
    }

    #[test]
    fn invalid_mailslot_creates_are_refused() {
        let check = |share, disposition, options| {
            CreateEndpoint::Mailslot(SLOT).validate(share, disposition, options)
        };
        assert_eq!(check(3, FILE_CREATE, 0x20), Ok(()));
        for (share, disposition, options) in
            [(7, FILE_CREATE, 0), (2, FILE_CREATE, 0), (3, FILE_OPEN, 0), (3, FILE_CREATE, 1)]
        {
            assert_eq!(check(share, disposition, options), Err(NtStatus::INVALID_PARAMETER));
        }
    }
}
