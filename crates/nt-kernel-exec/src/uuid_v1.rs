//! The kernel's version 1 UUID allocator (ReactOS `ntoskrnl/ex/uuid.c`), shared by
//! `ExUuidCreate`, `NtAllocateUuids` and `NtSetUuidSeed`.
//!
//! Every UUID timestamp is a 100 ns interval that has already elapsed, and each is handed out once
//! for a given sequence number.

/// Informational NTSTATUS returned by ExUuidCreate without a globally unique node.
pub const RPC_NT_UUID_LOCAL_ONLY: i32 = 0x4002_0056;
/// No interval has elapsed since the last allocation.
pub const STATUS_RETRY: i32 = 0xC000_022Du32 as i32;

const UUID_EPOCH_FROM_NT_100NS: u64 = 5_748_192_000_000_000;
/// The most timestamps one allocation returns.
const RANGE_LIMIT: u64 = 10_000;
/// Elapsed time older than this (one second) is not handed out.
const BACKLOG_LIMIT: u64 = 1_000 * RANGE_LIMIT;
/// Set in the first node byte when the node is not a network card address.
const LOCAL_NODE_BIT: u8 = 0x80;
const LOCAL_NODE: [u8; 6] = [LOCAL_NODE_BIT, b'n', b'o', b'n', b'i', b'c'];

/// Consecutive timestamps owned by one caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UuidRange {
    /// NT system time of the first timestamp.
    pub time: u64,
    pub count: u32,
    pub sequence: u32,
}

pub struct UuidAllocator {
    last_allocated: u64,
    sequence: u32,
    node: [u8; 6],
    /// The unused part of the range `create` draws from.
    cached: Option<UuidRange>,
}

impl UuidAllocator {
    /// Time before `now` is never handed out. With no saved sequence number, `sequence` must be
    /// unpredictable enough to differ from the previous boot's.
    pub const fn new(now: u64, sequence: u32) -> Self {
        Self { last_allocated: now, sequence, node: LOCAL_NODE, cached: None }
    }

    pub const fn node(&self) -> [u8; 6] {
        self.node
    }

    pub fn set_node(&mut self, node: [u8; 6]) {
        self.node = node;
    }

    pub fn allocate_range(&mut self, now: u64) -> Result<UuidRange, i32> {
        if now < self.last_allocated {
            // The clock went back, so earlier timestamps may repeat under a new sequence number.
            self.sequence = self.sequence.wrapping_add(1);
            self.last_allocated = now.saturating_sub(2 * RANGE_LIMIT);
        }
        let backlog = (now - self.last_allocated).min(BACKLOG_LIMIT);
        if backlog == 0 {
            return Err(STATUS_RETRY);
        }
        let time = now - backlog;
        let count = backlog.min(RANGE_LIMIT);
        self.last_allocated = time + count;
        Ok(UuidRange { time, count: count as u32, sequence: self.sequence })
    }

    /// One UUID as in-memory x64 GUID bytes, with STATUS_SUCCESS or `RPC_NT_UUID_LOCAL_ONLY`.
    pub fn create(&mut self, now: u64) -> Result<([u8; 16], i32), i32> {
        let range = match self.cached.take() {
            Some(range) => range,
            None => self.allocate_range(now)?,
        };
        if range.count > 1 {
            self.cached =
                Some(UuidRange { time: range.time + 1, count: range.count - 1, ..range });
        }
        let timestamp = range.time.wrapping_add(UUID_EPOCH_FROM_NT_100NS);
        let mut uuid = [0u8; 16];
        uuid[0..4].copy_from_slice(&(timestamp as u32).to_le_bytes());
        uuid[4..6].copy_from_slice(&((timestamp >> 32) as u16).to_le_bytes());
        uuid[6..8].copy_from_slice(&(((timestamp >> 48) as u16 & 0x0fff) | 0x1000).to_le_bytes());
        uuid[8] = 0x80 | ((range.sequence >> 8) as u8 & 0x3f);
        uuid[9] = range.sequence as u8;
        uuid[10..16].copy_from_slice(&self.node);
        let status = if self.node[0] & LOCAL_NODE_BIT == 0 { 0 } else { RPC_NT_UUID_LOCAL_ONLY };
        Ok((uuid, status))
    }
}
