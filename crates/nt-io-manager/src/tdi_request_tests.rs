use super::*;
use alloc::{vec, vec::Vec};

/// Memory at fixed addresses; a read must lie inside one block.
struct Memory(Vec<(u64, Vec<u8>)>);

impl SenderMemory for Memory {
    fn read(&self, address: u64, bytes: &mut [u8]) -> bool {
        self.0.iter().any(|(base, block)| {
            let Some(offset) = address.checked_sub(*base).map(|offset| offset as usize) else {
                return false;
            };
            let Some(source) = block.get(offset..offset + bytes.len()) else {
                return false;
            };
            bytes.copy_from_slice(source);
            true
        })
    }
}

fn parameters(fields: &[(usize, u64, usize)]) -> [u8; PARAMETERS_BYTES] {
    let mut bytes = [0; PARAMETERS_BYTES];
    for &(offset, value, width) in fields {
        bytes[offset..offset + width].copy_from_slice(&value.to_le_bytes()[..width]);
    }
    bytes
}

fn information(user: (i32, u64), options: (i32, u64), address: (i32, u64)) -> Vec<u8> {
    let mut bytes = vec![0; CONNECTION_INFORMATION_BYTES];
    for (at, (length, pointer)) in [user, options, address].into_iter().enumerate() {
        bytes[at * 16..at * 16 + 4].copy_from_slice(&length.to_le_bytes());
        bytes[at * 16 + 8..at * 16 + 16].copy_from_slice(&pointer.to_le_bytes());
    }
    bytes
}

const NOTHING: (i32, u64) = (0, 0);

fn there_and_back(request: &TdiRequest) {
    let bytes = request.encode().unwrap();
    assert_eq!(TdiRequest::decode(&bytes).as_ref(), Ok(request));
    for cut in 0..bytes.len() {
        assert_eq!(TdiRequest::decode(&bytes[..cut]), Err(TdiError::Malformed), "cut at {cut}");
    }
    let mut longer = bytes;
    longer.push(0);
    assert_eq!(TdiRequest::decode(&longer), Err(TdiError::Malformed));
}

#[test]
fn requests_without_pointers() {
    let none = Memory(vec![]);
    let associate = capture(1, &parameters(&[(0, 0x8000_0abc, 8)]), &none).unwrap();
    assert_eq!(associate, TdiRequest::AssociateAddress { handle: 0x8000_0abc });
    let disassociate = capture(2, &parameters(&[]), &none).unwrap();
    assert_eq!(disassociate, TdiRequest::DisassociateAddress);
    let send = capture(7, &parameters(&[(0, 100, 4), (4, 0x20, 4)]), &none).unwrap();
    assert_eq!(send, TdiRequest::Send { length: 100, flags: 0x20 });
    let receive = capture(8, &parameters(&[(0, 4096, 4), (4, 0x40, 4)]), &none).unwrap();
    assert_eq!(receive, TdiRequest::Receive { length: 4096, flags: 0x40 });
    for request in [associate, disassociate, send, receive] {
        there_and_back(&request);
    }
}

#[test]
fn a_datagram_carries_a_copy_of_its_target() {
    let memory = Memory(vec![
        (0x1000, information(NOTHING, NOTHING, (22, 0x2000))),
        (0x2000, (0..22).collect()),
    ]);
    let request = capture(9, &parameters(&[(0, 300, 4), (8, 0x1000, 8)]), &memory).unwrap();
    let TdiRequest::SendDatagram { length: 300, target: Some(target) } = &request else {
        panic!("{request:?}");
    };
    assert_eq!(target.remote_address, Part::Bytes((0..22).collect()));
    assert_eq!(target.options, Part::Absent { length: 0 });
    there_and_back(&request);
}

#[test]
fn a_datagram_receive_keeps_where_the_address_goes() {
    let memory = Memory(vec![(0x1000, information(NOTHING, NOTHING, (22, 0x2000)))]);
    let fields = [(0, 1500, 4), (8, 0, 8), (16, 0x1000, 8), (24, 0x20, 4)];
    let request = capture(10, &parameters(&fields), &memory).unwrap();
    let returns = ReturnInformation {
        address: 0x1000,
        user_data_length: 0,
        options_length: 0,
        remote_address_length: 22,
    };
    assert_eq!(request, TdiRequest::ReceiveDatagram {
        length: 1500, flags: 0x20, from: None, returns: Some(returns),
    });
    assert_eq!(request.returns(), Some(returns));
    there_and_back(&request);
}

#[test]
fn a_connect_carries_both_ends_and_the_timeout() {
    let memory = Memory(vec![
        // afd states four bytes of options and passes no buffer.
        (0x1000, information(NOTHING, (4, 0), (22, 0x2000))),
        (0x2000, vec![7; 22]),
        (0x3000, (-5_000_000i64).to_le_bytes().to_vec()),
    ]);
    let fields = [(0, 3, 4), (8, 0x1000, 8), (16, 0x1000, 8), (24, 0x3000, 8)];
    for (minor, disconnect) in [(3, false), (6, true)] {
        let request = capture(minor, &parameters(&fields), &memory).unwrap();
        let (flags, target, returns, timeout) = match &request {
            TdiRequest::Connect { flags, target, returns, timeout } if !disconnect => {
                (flags, target, returns, timeout)
            }
            TdiRequest::Disconnect { flags, target, returns, timeout } if disconnect => {
                (flags, target, returns, timeout)
            }
            other => panic!("{other:?}"),
        };
        assert_eq!((*flags, *timeout), (3, Some(-5_000_000)));
        assert_eq!(target.as_ref().unwrap().options, Part::Absent { length: 4 });
        assert_eq!(returns.unwrap().options_length, 4);
        there_and_back(&request);
    }
}

#[test]
fn a_listen_does_not_read_a_timeout() {
    let none = Memory(vec![]);
    let request = capture(4, &parameters(&[(0, 1, 4), (24, 0xdead, 8)]), &none).unwrap();
    assert_eq!(request, TdiRequest::Listen { flags: 1, target: None, returns: None });
    there_and_back(&request);
}

#[test]
fn a_query_names_its_type() {
    let none = Memory(vec![]);
    let request = capture(12, &parameters(&[(0, 3, 4)]), &none).unwrap();
    assert_eq!(request, TdiRequest::QueryInformation { query: 3, connection: None });
    there_and_back(&request);
}

#[test]
fn a_request_that_needs_a_callback_is_refused() {
    let none = Memory(vec![]);
    for minor in [0, 5, 11, 13, 14, 0x27, 0x29, 0xff] {
        assert_eq!(capture(minor, &parameters(&[]), &none), Err(TdiError::Unsupported), "{minor}");
    }
}

#[test]
fn corrupt_information_is_refused() {
    let connect = |memory: Vec<(u64, Vec<u8>)>, timeout: u64| {
        capture(3, &parameters(&[(8, 0x1000, 8), (24, timeout, 8)]), &Memory(memory))
    };
    assert_eq!(connect(vec![], 0), Err(TdiError::Unreadable));
    let missing = information(NOTHING, NOTHING, (22, 0x2000));
    assert_eq!(connect(vec![(0x1000, missing)], 0), Err(TdiError::Unreadable));
    for length in [-1, MAX_PART_BYTES as i32 + 1] {
        let bad = information(NOTHING, NOTHING, (length, 0x2000));
        assert_eq!(connect(vec![(0x1000, bad)], 0), Err(TdiError::Length));
    }
    let good = information(NOTHING, NOTHING, NOTHING);
    assert_eq!(connect(vec![(0x1000, good)], 0x3000), Err(TdiError::Unreadable));
}

/// afd completes its own request a second time if one of these returns a final status.
#[test]
fn transfers_and_connections_are_always_pending() {
    let none = Memory(vec![]);
    for (minor, pends) in
        [(1, false), (2, false), (3, true), (4, true), (6, true), (7, true), (8, true), (9, true),
         (10, true), (12, false)]
    {
        let request = capture(minor, &parameters(&[]), &none).unwrap();
        assert_eq!(request.minor(), minor);
        assert_eq!(request.always_pends(), pends, "{minor}");
    }
}

#[test]
fn the_data_goes_one_way() {
    let none = Memory(vec![]);
    for (minor, expected) in [
        (1, Data::None), (3, Data::None), (7, Data::ToProvider), (8, Data::FromProvider),
        (9, Data::ToProvider), (10, Data::FromProvider), (12, Data::WholeFromProvider),
    ] {
        assert_eq!(capture(minor, &parameters(&[]), &none).unwrap().data(), expected, "{minor}");
    }
}
