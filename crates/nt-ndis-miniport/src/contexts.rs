//! Which device a miniport's context stands for.
//!
//! `ndis.sys` calls a miniport with nothing but the context the miniport chose. The device has to
//! be known before the call, because it decides which hardware the miniport may touch.

use alloc::vec::Vec;

use crate::Refusal;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContextKind {
    Adapter,
    Interrupt,
}

/// A miniport driver as one `ndis.sys` knows it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Miniport {
    pub ndis: usize,
    pub driver: usize,
}

struct Context {
    miniport: Miniport,
    kind: ContextKind,
    value: u64,
    device: u64,
}

#[derive(Default)]
pub struct Contexts(Vec<Context>);

impl Contexts {
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    fn position(&self, miniport: Miniport, kind: ContextKind, value: u64) -> Option<usize> {
        self.0
            .iter()
            .position(|row| row.miniport == miniport && row.kind == kind && row.value == value)
    }

    /// `value` stands for `device` from now on. One context cannot stand for two devices.
    /// Returns whether it did not already.
    pub fn name(
        &mut self,
        miniport: Miniport,
        kind: ContextKind,
        value: u64,
        device: u64,
    ) -> Result<bool, Refusal> {
        if let Some(index) = self.position(miniport, kind, value) {
            return if self.0[index].device == device { Ok(false) } else { Err(Refusal::BadObject) };
        }
        self.0.try_reserve(1).map_err(|_| Refusal::NoRoom)?;
        self.0.push(Context { miniport, kind, value, device });
        Ok(true)
    }

    pub fn device(&self, miniport: Miniport, kind: ContextKind, value: u64) -> Option<u64> {
        self.position(miniport, kind, value).map(|index| self.0[index].device)
    }

    pub fn forget(&mut self, miniport: Miniport, kind: ContextKind, value: u64) {
        self.0
            .retain(|row| row.miniport != miniport || row.kind != kind || row.value != value);
    }

    /// No call with a context of this kind can come for `device` any more.
    pub fn forget_device(&mut self, miniport: Miniport, kind: ContextKind, device: u64) {
        self.0
            .retain(|row| row.miniport != miniport || row.kind != kind || row.device != device);
    }

    /// The driver, or the `ndis.sys`, in `instance` is gone.
    pub fn forget_instance(&mut self, instance: usize) {
        self.0
            .retain(|row| row.miniport.ndis != instance && row.miniport.driver != instance);
    }
}
