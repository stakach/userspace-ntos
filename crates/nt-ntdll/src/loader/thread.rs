//! Which modules get `DLL_THREAD_ATTACH` and `DLL_THREAD_DETACH`.

pub const LDRP_IMAGE_DLL: u32 = 0x0000_0004;
pub const LDRP_DONT_CALL_FOR_THREADS: u32 = 0x0004_0000;
pub const LDRP_PROCESS_ATTACH_CALLED: u32 = 0x0008_0000;

/// What the loader knows of a module in the attach order.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ThreadModuleState {
    pub entry_point_rva: u32,
    /// The flags of its loader entry.
    pub flags: u32,
    pub is_ntdll: bool,
}

impl ThreadModuleState {
    pub fn gets_thread_calls(&self) -> bool {
        let required = LDRP_IMAGE_DLL | LDRP_PROCESS_ATTACH_CALLED;
        self.entry_point_rva != 0
            && !self.is_ntdll
            && self.flags & (required | LDRP_DONT_CALL_FOR_THREADS) == required
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_attached_dll_with_an_entry_point_gets_thread_calls() {
        let module = ThreadModuleState {
            entry_point_rva: 0x100,
            flags: LDRP_IMAGE_DLL | LDRP_PROCESS_ATTACH_CALLED,
            is_ntdll: false,
        };
        assert!(module.gets_thread_calls());
        for other in [
            ThreadModuleState {
                entry_point_rva: 0,
                ..module
            },
            ThreadModuleState {
                flags: module.flags | LDRP_DONT_CALL_FOR_THREADS,
                ..module
            },
            ThreadModuleState {
                flags: LDRP_IMAGE_DLL,
                ..module
            },
            ThreadModuleState {
                flags: LDRP_PROCESS_ATTACH_CALLED,
                ..module
            },
            ThreadModuleState {
                is_ntdll: true,
                ..module
            },
        ] {
            assert!(!other.gets_thread_calls());
        }
    }
}
