//! `SYSTEM_PROCESS_INFORMATION` with its thread records, and `SYSTEM_PROCESS_ID_INFORMATION`.

use super::{put_u16, put_u32, put_u64};
use crate::STATUS_INFO_LENGTH_MISMATCH;
use alloc::vec::Vec;

pub const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
pub const SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS: u32 = 57;
pub const SYSTEM_PROCESS_ID_INFORMATION_CLASS: u32 = 88;

pub const VM_COUNTERS_EX_SIZE: usize = 0x60;
pub const VM_COUNTERS_EX2_SIZE: usize = 0x70;
pub const SYSTEM_PROCESS_ID_INFORMATION_SIZE: usize = 0x18;

const PROCESS_SIZE: usize = 0x100;
const THREAD_SIZE: usize = 0x50;
const EXTENDED_THREAD_SIZE: usize = 0x88;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;

/// `VM_COUNTERS_EX2`, which begins with `VM_COUNTERS_EX`. Page faults, pool quota and the
/// commitment of shared sections are not counted here and are zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmCounters {
    pub virtual_bytes: u64,
    pub working_set_bytes: u64,
    /// The part of the working set that no other process can share.
    pub private_working_set_bytes: u64,
    pub private_bytes: u64,
    pub peak_private_bytes: u64,
}

impl VmCounters {
    /// The peaks of the virtual size and the working set are not recorded: the present value is
    /// the highest one known.
    pub fn encode(self) -> [u8; VM_COUNTERS_EX2_SIZE] {
        let mut output = [0; VM_COUNTERS_EX2_SIZE];
        put_u64(&mut output, 0x00, self.virtual_bytes);
        put_u64(&mut output, 0x08, self.virtual_bytes);
        put_u64(&mut output, 0x18, self.working_set_bytes);
        put_u64(&mut output, 0x20, self.working_set_bytes);
        put_u64(&mut output, 0x48, self.private_bytes);
        put_u64(&mut output, 0x50, self.peak_private_bytes);
        put_u64(&mut output, 0x58, self.private_bytes);
        put_u64(&mut output, 0x60, self.private_working_set_bytes);
        output
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemProcess {
    pub process_id: u64,
    pub parent_process_id: u64,
    pub session_id: u32,
    pub handle_count: u32,
    pub base_priority: i32,
    pub create_time_100ns: i64,
    pub user_time_100ns: i64,
    pub kernel_time_100ns: i64,
    pub memory: VmCounters,
    /// In the order of `IO_COUNTERS`.
    pub io: [u64; 6],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemThread {
    pub process_id: u64,
    pub thread_id: u64,
    pub create_time_100ns: i64,
    pub user_time_100ns: i64,
    pub kernel_time_100ns: i64,
    pub start_address: u64,
    pub win32_start_address: u64,
    pub teb_base: u64,
    pub priority: i32,
    pub base_priority: i32,
    pub state: u32,
    pub wait_reason: u32,
}

/// Builds the process list for a buffer at `address`. The records are complete even when the
/// caller's buffer is too small, because that caller is told how much it needs.
pub struct ProcessListEncoder {
    address: u64,
    extended: bool,
    output: Vec<u8>,
    last: Option<usize>,
}

impl ProcessListEncoder {
    /// `class` is `SystemProcessInformation` or `SystemExtendedProcessInformation`.
    pub fn new(class: u32, address: u64) -> Self {
        let extended = class == SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS;
        Self { address, extended, output: Vec::new(), last: None }
    }

    /// A process without a name has a null name pointer.
    pub fn push(
        &mut self,
        process: SystemProcess,
        name: &[u16],
        threads: impl Iterator<Item = SystemThread>,
    ) {
        let start = self.output.len();
        if let Some(last) = self.last.replace(start) {
            put_u32(&mut self.output, last, (start - last) as u32);
        }
        self.output.resize(start + PROCESS_SIZE, 0);
        let mut count = 0;
        for thread in threads {
            self.push_thread(thread);
            count += 1;
        }
        let name_at = self.output.len();
        self.output.extend(name.iter().flat_map(|unit| unit.to_le_bytes()));
        if !name.is_empty() {
            self.output.resize((self.output.len() + 2).next_multiple_of(8), 0);
        }
        let name_capacity = self.output.len() - name_at;

        let record = &mut self.output[start..];
        put_u32(record, 0x04, count);
        put_u64(record, 0x08, process.memory.private_working_set_bytes);
        put_u64(record, 0x20, process.create_time_100ns as u64);
        put_u64(record, 0x28, process.user_time_100ns as u64);
        put_u64(record, 0x30, process.kernel_time_100ns as u64);
        if !name.is_empty() {
            put_u16(record, 0x38, (name.len() * 2) as u16);
            put_u16(record, 0x3a, name_capacity as u16);
            put_u64(record, 0x40, self.address.wrapping_add(name_at as u64));
        }
        put_u32(record, 0x48, process.base_priority as u32);
        put_u64(record, 0x50, process.process_id);
        put_u64(record, 0x58, process.parent_process_id);
        put_u32(record, 0x60, process.handle_count);
        put_u32(record, 0x64, process.session_id);
        put_u64(record, 0x68, process.process_id);
        record[0x70..0x70 + VM_COUNTERS_EX_SIZE]
            .copy_from_slice(&process.memory.encode()[..VM_COUNTERS_EX_SIZE]);
        for (index, value) in process.io.into_iter().enumerate() {
            put_u64(record, 0xd0 + index * 8, value);
        }
    }

    /// The stack bounds of the extended record are those of the kernel stack. Hosted threads
    /// have none.
    fn push_thread(&mut self, thread: SystemThread) {
        let start = self.output.len();
        let size = if self.extended { EXTENDED_THREAD_SIZE } else { THREAD_SIZE };
        self.output.resize(start + size, 0);
        let record = &mut self.output[start..];
        put_u64(record, 0x00, thread.kernel_time_100ns as u64);
        put_u64(record, 0x08, thread.user_time_100ns as u64);
        put_u64(record, 0x10, thread.create_time_100ns as u64);
        put_u64(record, 0x20, thread.start_address);
        put_u64(record, 0x28, thread.process_id);
        put_u64(record, 0x30, thread.thread_id);
        put_u32(record, 0x38, thread.priority as u32);
        put_u32(record, 0x3c, thread.base_priority as u32);
        put_u32(record, 0x44, thread.state);
        put_u32(record, 0x48, thread.wait_reason);
        if self.extended {
            put_u64(record, 0x60, thread.win32_start_address);
            put_u64(record, 0x68, thread.teb_base);
        }
    }

    pub fn finish(self) -> Vec<u8> {
        self.output
    }
}

/// The caller's `SYSTEM_PROCESS_ID_INFORMATION`: a process id and an empty string to fill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemProcessIdRequest {
    pub process_id: u64,
    maximum_length: u16,
    pub buffer: u64,
}

/// What to write for a process whose image has the NT path `name`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemProcessIdReply {
    pub status: u32,
    /// `Length` and `MaximumLength`, at [`Self::LENGTHS_OFFSET`] of the caller's record.
    pub lengths: [u8; 4],
    /// The name with its terminator, for the caller's string buffer.
    pub name: Vec<u8>,
}

impl SystemProcessIdReply {
    pub const LENGTHS_OFFSET: u64 = 0x08;
}

impl SystemProcessIdRequest {
    pub fn decode(record: &[u8; SYSTEM_PROCESS_ID_INFORMATION_SIZE]) -> Result<Self, u32> {
        let word = |at: usize| u16::from_le_bytes([record[at], record[at + 1]]);
        let long = |at: usize| u64::from_le_bytes(core::array::from_fn(|byte| record[at + byte]));
        if word(0x08) != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(Self { process_id: long(0), maximum_length: word(0x0a), buffer: long(0x10) })
    }

    /// A buffer that is too small learns the size it needs.
    pub fn answer(&self, name: &[u16]) -> SystemProcessIdReply {
        let needed = ((name.len() + 1) * 2).min(usize::from(u16::MAX - 1)) as u16;
        let fits = (name.len() + 1) * 2 <= usize::from(self.maximum_length);
        let mut lengths = [0; 4];
        put_u16(&mut lengths, 0, if fits { needed - 2 } else { 0 });
        put_u16(&mut lengths, 2, needed);
        SystemProcessIdReply {
            status: if fits { 0 } else { STATUS_INFO_LENGTH_MISMATCH },
            lengths,
            name: if fits {
                name.iter().chain(&[0]).flat_map(|unit| unit.to_le_bytes()).collect()
            } else {
                Vec::new()
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: u64 = 0x10_0000;

    fn long(output: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(output[at..at + 8].try_into().unwrap())
    }
    fn word(output: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(output[at..at + 4].try_into().unwrap())
    }

    fn process(process_id: u64) -> SystemProcess {
        SystemProcess {
            process_id,
            parent_process_id: 4,
            session_id: 1,
            handle_count: 33,
            base_priority: 8,
            create_time_100ns: 0x111,
            user_time_100ns: 0x222,
            kernel_time_100ns: 0x333,
            memory: VmCounters {
                virtual_bytes: 0x9000,
                working_set_bytes: 0x5000,
                private_working_set_bytes: 0x2000,
                private_bytes: 0x3000,
                peak_private_bytes: 0x4000,
            },
            io: [1, 2, 3, 4, 5, 6],
        }
    }

    fn thread(thread_id: u64) -> SystemThread {
        SystemThread {
            process_id: 0x20,
            thread_id,
            create_time_100ns: 0x44,
            user_time_100ns: 0x55,
            kernel_time_100ns: 0x66,
            start_address: 0x7000,
            win32_start_address: 0x8000,
            teb_base: 0x9000,
            priority: 10,
            base_priority: 8,
            state: 5,
            wait_reason: 6,
        }
    }

    #[test]
    fn records_link_name_and_count_as_in_nt() {
        let mut list = ProcessListEncoder::new(SYSTEM_PROCESS_INFORMATION_CLASS, ADDRESS);
        list.push(SystemProcess::default(), &[], [SystemThread::default()].into_iter());
        list.push(process(0x20), &[0x61, 0x62, 0x63, 0x64], [thread(0x24), thread(0x28)].into_iter());
        list.push(process(0x30), &[0x65], core::iter::empty());
        let output = list.finish();

        // The Idle process has no name.
        assert_eq!((word(&output, 0), word(&output, 4)), (0x150, 1));
        assert_eq!((word(&output, 0x38), long(&output, 0x40)), (0, 0));

        let second = &output[0x150..];
        assert_eq!((word(second, 0), word(second, 4)), (0x1b0, 2));
        assert_eq!([long(second, 0x20), long(second, 0x28), long(second, 0x30)], [0x111, 0x222, 0x333]);
        // Four characters and a terminator take ten bytes, rounded up to sixteen.
        assert_eq!(word(second, 0x38), 16 << 16 | 8);
        assert_eq!(long(second, 0x40), ADDRESS + 0x150 + 0x1a0);
        assert_eq!(second[0x1a0..0x1aa], [0x61, 0, 0x62, 0, 0x63, 0, 0x64, 0, 0, 0]);
        assert_eq!(word(second, 0x48), 8);
        assert_eq!((long(second, 0x50), long(second, 0x58)), (0x20, 4));
        assert_eq!((word(second, 0x60), word(second, 0x64)), (33, 1));
        assert_eq!([long(second, 0x70), long(second, 0x78)], [0x9000; 2]);
        assert_eq!([long(second, 0x88), long(second, 0x90)], [0x5000; 2]);
        assert_eq!([long(second, 0xb8), long(second, 0xc0), long(second, 0xc8)], [0x3000, 0x4000, 0x3000]);

        assert_eq!(long(second, 0x08), 0x2000);
        assert_eq!([0xd0, 0xd8, 0xe0, 0xe8, 0xf0, 0xf8].map(|at| long(second, at)), [1, 2, 3, 4, 5, 6]);

        let first_thread = &second[0x100..];
        assert_eq!([long(first_thread, 0), long(first_thread, 8), long(first_thread, 0x10)], [0x66, 0x55, 0x44]);
        assert_eq!([long(first_thread, 0x20), long(first_thread, 0x28), long(first_thread, 0x30)], [0x7000, 0x20, 0x24]);
        assert_eq!([word(first_thread, 0x38), word(first_thread, 0x3c)], [10, 8]);
        assert_eq!([word(first_thread, 0x44), word(first_thread, 0x48)], [5, 6]);
        assert_eq!(long(first_thread, 0x50 + 0x30), 0x28);

        // The last record ends the list, and the list ends with it.
        let third = &second[0x1b0..];
        assert_eq!((word(third, 0), word(third, 4)), (0, 0));
        assert_eq!(third.len(), 0x108);
    }

    #[test]
    fn memory_counters_end_with_the_private_working_set() {
        let output = process(0x20).memory.encode();
        assert_eq!(output.len(), 0x70);
        assert_eq!([0x18, 0x20, 0x58, 0x60, 0x68].map(|at| long(&output, at)), [0x5000, 0x5000, 0x3000, 0x2000, 0]);
    }

    #[test]
    fn the_extended_class_has_longer_thread_records() {
        let mut list = ProcessListEncoder::new(SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS, ADDRESS);
        list.push(process(0x20), &[], [thread(0x24), thread(0x28)].into_iter());
        let output = list.finish();
        assert_eq!(output.len(), 0x100 + 2 * 0x88);
        assert_eq!([long(&output, 0x150), long(&output, 0x158)], [0, 0]);
        assert_eq!([long(&output, 0x160), long(&output, 0x168)], [0x8000, 0x9000]);
        assert_eq!(long(&output, 0x188 + 0x30), 0x28);
    }

    #[test]
    fn a_process_id_is_answered_with_its_image_name() {
        let mut record = [0; SYSTEM_PROCESS_ID_INFORMATION_SIZE];
        record[0] = 0x24;
        record[0x0a] = 6;
        record[0x11] = 0x70;
        let request = SystemProcessIdRequest::decode(&record).unwrap();
        assert_eq!((request.process_id, request.buffer), (0x24, 0x7000));

        let reply = request.answer(&[0x41, 0x42]);
        assert_eq!((reply.status, reply.lengths), (0, [4, 0, 6, 0]));
        assert_eq!(reply.name, [0x41, 0, 0x42, 0, 0, 0]);

        let reply = request.answer(&[0x41, 0x42, 0x43]);
        assert_eq!((reply.status, reply.lengths), (STATUS_INFO_LENGTH_MISMATCH, [0, 0, 8, 0]));
        assert!(reply.name.is_empty());

        record[0x08] = 2;
        assert_eq!(SystemProcessIdRequest::decode(&record), Err(STATUS_INVALID_PARAMETER));
    }
}
