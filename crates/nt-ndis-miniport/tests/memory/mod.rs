//! Two address spaces, each with a few separate allocations.
#![allow(dead_code)]

use nt_ndis_miniport::Domain;
use std::cell::RefCell;

pub struct Space {
    blocks: RefCell<Vec<(u64, Vec<u8>)>>,
}

impl Space {
    pub fn new(blocks: &[(u64, usize)]) -> Self {
        // Not zero, so that what a copy leaves unset shows.
        let filled = blocks.iter().map(|&(base, size)| (base, vec![0xCC; size]));
        Self { blocks: RefCell::new(filled.collect()) }
    }

    pub fn bytes(&self, address: u64, length: usize) -> Vec<u8> {
        let mut bytes = vec![0; length];
        assert!(self.read(address, &mut bytes), "{address:#x}");
        bytes
    }

    pub fn put(&self, address: u64, bytes: &[u8]) {
        assert!(self.write(address, bytes), "{address:#x}");
    }

    pub fn clear(&self, address: u64, length: usize) {
        self.put(address, &vec![0; length]);
    }

    pub fn put_u32(&self, address: u64, value: u32) {
        self.put(address, &value.to_le_bytes());
    }

    pub fn put_u64(&self, address: u64, value: u64) {
        self.put(address, &value.to_le_bytes());
    }

    pub fn u16(&self, address: u64) -> u16 {
        u16::from_le_bytes(self.bytes(address, 2).try_into().unwrap())
    }

    pub fn u32(&self, address: u64) -> u32 {
        u32::from_le_bytes(self.bytes(address, 4).try_into().unwrap())
    }

    pub fn u64(&self, address: u64) -> u64 {
        u64::from_le_bytes(self.bytes(address, 8).try_into().unwrap())
    }

    /// An `NDIS_OBJECT_HEADER` with `size` cleared bytes.
    pub fn object(&self, address: u64, kind: u8, revision: u8, size: u16) {
        self.clear(address, size.into());
        let [low, high] = size.to_le_bytes();
        self.put(address, &[kind, revision, low, high]);
    }

    fn with<R>(&self, address: u64, length: usize, act: impl FnOnce(&mut [u8]) -> R) -> Option<R> {
        self.blocks.borrow_mut().iter_mut().find_map(|(base, bytes)| {
            let start = usize::try_from(address.checked_sub(*base)?).ok()?;
            bytes.get_mut(start..start.checked_add(length)?)
        })
        .map(act)
    }
}

impl Domain for Space {
    fn read(&self, address: u64, into: &mut [u8]) -> bool {
        self.with(address, into.len(), |bytes| into.copy_from_slice(bytes)).is_some()
    }
    fn write(&self, address: u64, from: &[u8]) -> bool {
        self.with(address, from.len(), |bytes| bytes.copy_from_slice(from)).is_some()
    }
}
