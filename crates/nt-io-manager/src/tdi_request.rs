//! TDI requests between drivers: `IRP_MJ_INTERNAL_DEVICE_CONTROL` with a TDI minor code and the
//! file object of a transport address or connection.

const TDI_CONNECT: u8 = 0x03;
const TDI_LISTEN: u8 = 0x04;
const TDI_ACCEPT: u8 = 0x05;
const TDI_DISCONNECT: u8 = 0x06;
const TDI_SEND: u8 = 0x07;
const TDI_RECEIVE: u8 = 0x08;
const TDI_SEND_DATAGRAM: u8 = 0x09;
const TDI_RECEIVE_DATAGRAM: u8 = 0x0A;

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

#[cfg(test)]
mod tests {
    use super::always_pends;

    #[test]
    fn transfers_and_connections_always_pend() {
        let pending: alloc::vec::Vec<u8> = (0..=u8::MAX).filter(|minor| always_pends(*minor)).collect();
        assert_eq!(pending, [3, 4, 5, 6, 7, 8, 9, 10]);
    }
}
