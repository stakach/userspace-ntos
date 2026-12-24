/// Where a blocked AMD64 thread resumes once a user APC routine returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserApcContinuation {
    /// Inside ntdll's native-call stub, which takes its status from the saved registers.
    NativeCall,
    Fault {
        resume_ip: u64,
        resume_sp: u64,
        resume_flags: u64,
    },
}

/// How `NtQueueApcThreadEx2` asked for an APC to be delivered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserApcOptions {
    /// `QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC`: does not wait for an alertable wait, and does not
    /// deliver the thread's other APCs when it returns.
    pub special: bool,
    /// `QUEUE_USER_APC_CALLBACK_DATA_CONTEXT`: the second argument points to an
    /// `APC_CALLBACK_DATA` that carries the caller's argument and the interrupted `CONTEXT`.
    pub callback_data: bool,
}

impl UserApcOptions {
    pub const NONE: Self = Self {
        special: false,
        callback_data: false,
    };
    const SPECIAL: u32 = 0x0000_0001;
    const CALLBACK_DATA: u32 = 0x0001_0000;

    /// Decode `QUEUE_USER_APC_FLAGS`; `None` if a flag is unknown.
    pub const fn from_flags(flags: u32) -> Option<Self> {
        if flags & !(Self::SPECIAL | Self::CALLBACK_DATA) != 0 {
            return None;
        }
        Some(Self {
            special: flags & Self::SPECIAL != 0,
            callback_data: flags & Self::CALLBACK_DATA != 0,
        })
    }
}
