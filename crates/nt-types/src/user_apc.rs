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
