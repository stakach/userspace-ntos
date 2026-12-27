use super::*;
use crate::tdi_request::{ReturnInformation, SenderMemory};
use alloc::{vec, vec::Vec};
use core::cell::RefCell;

const BASE: u64 = 0x1_0000_4000;

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// Follow a pointer that the provider would follow.
fn at_address(image: &[u8], address: u64) -> &[u8] {
    &image[(address - BASE) as usize..]
}

fn address(bytes: Vec<u8>) -> ConnectionInformation {
    ConnectionInformation {
        user_data: Part::Absent { length: 0 },
        options: Part::Absent { length: 4 },
        remote_address: Part::Bytes(bytes),
    }
}

fn returns(present: Vec<u8>) -> ReturnInformation {
    ReturnInformation {
        address: 0x5000,
        present: address(present),
    }
}

/// The sender's memory from address 0x5000.
struct Memory(RefCell<Vec<u8>>);

impl SenderMemory for Memory {
    fn read(&self, address: u64, bytes: &mut [u8]) -> bool {
        let at = (address - 0x5000) as usize;
        bytes.copy_from_slice(&self.0.borrow()[at..at + bytes.len()]);
        true
    }
}

impl SenderMemoryMut for Memory {
    fn write(&self, address: u64, bytes: &[u8]) -> bool {
        let at = (address - 0x5000) as usize;
        self.0.borrow_mut()[at..at + bytes.len()].copy_from_slice(bytes);
        true
    }
}

/// The remote address goes where the sender's structure points now, and nothing else changes.
#[test]
fn an_answer_is_delivered_to_the_sender() {
    let request = TdiRequest::ReceiveDatagram {
        length: 8,
        flags: 0,
        from: None,
        returns: Some(returns(vec![1; 22])),
    };
    let mut before = vec![0xee; 0x100];
    before[40..48].copy_from_slice(&0x5080u64.to_le_bytes());
    let memory = Memory(RefCell::new(before.clone()));
    let answered = Answer {
        data: b"abc",
        returns: Some([&[], &[], &[9; 14]]),
    };
    assert!(answered.deliver(&request, 0x50c0, &memory));
    let mut expected = before;
    expected[0xc0..0xc3].copy_from_slice(b"abc");
    expected[0x80..0x8e].fill(9);
    expected[32..36].copy_from_slice(&14u32.to_le_bytes());
    assert_eq!(memory.0.into_inner(), expected);
}

/// NT leaves the sender's structure alone if the provider does.
#[test]
fn what_the_provider_does_not_write_stays_as_it_was() {
    let request = TdiRequest::Connect {
        flags: 0,
        target: None,
        returns: Some(returns((1..=22).collect())),
        timeout: None,
    };
    let mut image = build(&request, 0, &[]).unwrap();
    bind(&mut image, BASE).unwrap();
    let answered = answer(&request, 0, 0, &image).unwrap();
    let present: Vec<u8> = (1..=22).collect();
    assert_eq!(answered.returns, Some([&[][..], &[][..], &present[..]]));
}

#[test]
fn a_datagram_is_bound_to_the_providers_addresses() {
    let peer: Vec<u8> = (1..=22).collect();
    let request = TdiRequest::SendDatagram {
        length: 5,
        target: Some(address(peer.clone())),
    };
    let mut image = build(&request, 5, b"hello").unwrap();
    assert_eq!(image.len(), image_bytes(&request, 5).unwrap());
    let bound = bind(&mut image, BASE).unwrap();
    assert_eq!(bound.minor, 9);
    assert_eq!(u32_at(&bound.parameters, 0), 5);
    let information = at_address(&image, u64_at(&bound.parameters, 8));
    assert_eq!((u32_at(information, 0), u64_at(information, 8)), (0, 0));
    assert_eq!((u32_at(information, 16), u64_at(information, 24)), (4, 0));
    assert_eq!(u32_at(information, 32), 22);
    assert_eq!(&at_address(&image, u64_at(information, 40))[..22], &peer);
    let (data, length) = bound.data.unwrap();
    assert_eq!(length, 5);
    assert_eq!(&at_address(&image, data)[..5], b"hello");
    // The sender gets nothing back but the status.
    assert_eq!(
        answer(&request, 5, 5, &image),
        Ok(Answer {
            data: &[],
            returns: None
        })
    );
}

#[test]
fn a_received_datagram_returns_its_bytes_and_sender() {
    let request = TdiRequest::ReceiveDatagram {
        length: 100,
        flags: 0x20,
        from: None,
        returns: Some(returns(vec![0; 22])),
    };
    let mut image = build(&request, 100, &[]).unwrap();
    let bound = bind(&mut image, BASE).unwrap();
    assert_eq!(
        (u32_at(&bound.parameters, 24), u64_at(&bound.parameters, 8)),
        (0x20, 0)
    );
    // The provider writes the data, the sender's address and the address's length.
    let data = (bound.data.unwrap().0 - BASE) as usize;
    image[data..data + 3].copy_from_slice(b"abc");
    let structure = (u64_at(&bound.parameters, 16) - BASE) as usize;
    let peer = (u64_at(&image, structure + 40) - BASE) as usize;
    image[peer..peer + 14].copy_from_slice(&[9; 14]);
    image[structure + 32..structure + 36].copy_from_slice(&14u32.to_le_bytes());
    let answered = answer(&request, 100, 3, &image).unwrap();
    assert_eq!(answered.data, b"abc");
    assert_eq!(answered.returns, Some([&[][..], &[][..], &[9; 14][..]]));
    assert_eq!(answer(&request, 100, 101, &image), Err(TdiError::Length));
    image[structure + 32..structure + 36].copy_from_slice(&23u32.to_le_bytes());
    assert_eq!(answer(&request, 100, 3, &image), Err(TdiError::Length));
}

/// A provider can write anything into the block, also over the pointers.
#[test]
fn an_answer_does_not_follow_the_blocks_pointers() {
    let request = TdiRequest::ReceiveDatagram {
        length: 8,
        flags: 0,
        from: None,
        returns: Some(returns(vec![0; 4])),
    };
    let mut image = build(&request, 8, &[]).unwrap();
    bind(&mut image, BASE).unwrap();
    let structure = (u64_at(&image, PARAMETERS + 16) - BASE) as usize;
    let expected = answer(&request, 8, 8, &image)
        .unwrap()
        .returns
        .map(|parts| parts[2].as_ptr());
    image[..BODY].fill(0xff);
    image[structure + 40..structure + 48].fill(0xff);
    let answered = answer(&request, 8, 8, &image).unwrap();
    assert_eq!(answered.returns.map(|parts| parts[2].as_ptr()), expected);
    assert_eq!(answer(&request, 8, 8, &image[1..]), Err(TdiError::Length));
}

#[test]
fn a_connect_carries_both_ends_and_the_timeout() {
    let request = TdiRequest::Connect {
        flags: 1,
        target: Some(address(vec![7; 22])),
        returns: Some(returns(vec![0; 22])),
        timeout: Some(-5),
    };
    let mut image = build(&request, 0, &[]).unwrap();
    let bound = bind(&mut image, BASE).unwrap();
    assert_eq!(bound.data, None);
    assert_ne!(u64_at(&bound.parameters, 8), u64_at(&bound.parameters, 16));
    assert_eq!(
        u64_at(at_address(&image, u64_at(&bound.parameters, 24)), 0) as i64,
        -5
    );
}

/// The answer to a query has no length: `Information` stays zero.
#[test]
fn a_query_returns_its_whole_buffer() {
    let request = TdiRequest::QueryInformation {
        query: 3,
        connection: None,
    };
    let mut image = build(&request, 24, &[]).unwrap();
    let bound = bind(&mut image, BASE).unwrap();
    let data = (bound.data.unwrap().0 - BASE) as usize;
    image[data..data + 24].fill(6);
    assert_eq!(answer(&request, 24, 0, &image).unwrap().data, &[6; 24]);
}

#[test]
fn an_association_is_only_its_handle() {
    let request = TdiRequest::AssociateAddress {
        handle: 0xffff_8000_0000_0abc,
    };
    let mut image = build(&request, 0, &[]).unwrap();
    let bound = bind(&mut image, BASE).unwrap();
    assert_eq!(u64_at(&bound.parameters, 0), 0xffff_8000_0000_0abc);
    assert_eq!(&bound.parameters[8..], &[0; 24]);
}

#[test]
fn data_must_match_the_direction() {
    let send = TdiRequest::Send {
        length: 4,
        flags: 0,
    };
    assert_eq!(build(&send, 4, b"abc"), Err(TdiError::Length));
    let receive = TdiRequest::Receive {
        length: 4,
        flags: 0,
    };
    assert_eq!(build(&receive, 4, b"abcd"), Err(TdiError::Length));
}

#[test]
fn a_damaged_image_is_not_bound() {
    let request = TdiRequest::SendDatagram {
        length: 1,
        target: Some(address(vec![1; 22])),
    };
    let good = build(&request, 1, b"x").unwrap();
    assert!(bind(&mut good.clone(), BASE).is_some());
    assert_eq!(bind(&mut good.clone(), BASE + 4), None);
    assert_eq!(bind(&mut good.clone(), 0), None);
    assert_eq!(
        bind(&mut good.clone()[..good.len() - 1].to_vec(), BASE),
        None
    );
    for (at, value) in [
        (TOTAL, 1),
        (MINOR, 0x100),
        (DATA_OFFSET, 8),
        (DATA_LENGTH, 2),
        (POINTER_COUNT, MAX_POINTERS as u32 + 1),
        // A pointer field in the header, across its end, and past the image.
        (POINTERS, DATA_OFFSET as u32),
        (POINTERS, POINTER_COUNT as u32),
        (POINTERS, good.len() as u32 - 7),
        // The first pointer leads out of the image.
        (PARAMETERS + 8, good.len() as u32),
    ] {
        let mut bad = good.clone();
        bad[at..at + 4].copy_from_slice(&value.to_le_bytes());
        assert_eq!(bind(&mut bad, BASE), None, "{at}: {value}");
    }
    // Binding twice would add the address twice.
    let mut twice = good;
    bind(&mut twice, BASE).unwrap();
    assert_eq!(bind(&mut twice, BASE), None);
}
