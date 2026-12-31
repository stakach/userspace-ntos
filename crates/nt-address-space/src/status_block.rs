//! The address of a caller's I/O status block, with its form.
//!
//! For asynchronous I/O of a 32-bit program, `wow64.dll` passes the program's own block: 8 bytes
//! at an address below 4 GB, which a later completion fills in. Everywhere else the block has the
//! native 16 bytes. The word that carries the address through a pending request tells the two
//! apart by its top bit. No user address has it, so code that takes the word for a plain address
//! fails and writes nothing. A caller can pass such a word too, so the first check of a block
//! takes the 32-bit form only from a WOW64 process.

const COMPAT: u64 = 1 << 63;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusBlock {
    Native(u64),
    Compat(u32),
}

impl StatusBlock {
    pub const fn from_word(word: u64) -> Self {
        // Any other word with the top bit is an address that no program can use.
        if word >> 32 == COMPAT >> 32 {
            Self::Compat(word as u32)
        } else {
            Self::Native(word)
        }
    }

    pub const fn word(self) -> u64 {
        match self {
            Self::Native(address) => address,
            Self::Compat(address) => COMPAT | address as u64,
        }
    }

    /// What the program knows the block by.
    pub const fn address(self) -> u64 {
        match self {
            Self::Native(address) => address,
            Self::Compat(address) => address as u64,
        }
    }

    pub const fn bytes(self) -> u64 {
        match self {
            Self::Native(_) => 16,
            Self::Compat(_) => 8,
        }
    }

    pub const fn is_aligned(self) -> bool {
        self.address() & (self.bytes() / 2 - 1) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_keeps_the_address_and_the_form() {
        for block in [StatusBlock::Native(0x7fff_ffff_0010), StatusBlock::Compat(0xffff_fff8)] {
            assert_eq!(StatusBlock::from_word(block.word()), block);
        }
        assert_eq!(StatusBlock::Native(0x1234).word(), 0x1234);
        assert_eq!(StatusBlock::Compat(0x1234).address(), 0x1234);
        assert!(StatusBlock::Compat(0x1234).word() > 0x7fff_ffff_ffff);
    }

    #[test]
    fn an_address_of_the_kernel_half_is_no_32_bit_block() {
        for word in [u64::MAX, 0xffff_8000_0000_0000, COMPAT | 1 << 32] {
            assert_eq!(StatusBlock::from_word(word), StatusBlock::Native(word));
        }
    }

    #[test]
    fn a_32_bit_block_has_4_byte_fields() {
        assert_eq!(StatusBlock::Native(0).bytes(), 16);
        assert_eq!(StatusBlock::Compat(0).bytes(), 8);
        assert!(StatusBlock::Compat(0x1004).is_aligned());
        assert!(!StatusBlock::Compat(0x1002).is_aligned());
        assert!(!StatusBlock::Native(0x1004).is_aligned());
    }
}
