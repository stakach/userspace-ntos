//! Pages of win32k's pool and stacks that other drivers have mapped, at win32k's own addresses.
//!
//! In NT a kernel address means the same memory to every driver. win32k hands out addresses of its
//! pool (canonical process and thread bodies among them) and of its stacks, and no other component
//! has anything there. A driver gets such a page when it first uses it, or before it is given a
//! body, and keeps it until it is unloaded: the frames stay with the same addresses for good.

use super::*;
use nt_memory_manager::alias_transition::{AliasTransition, AliasTransitionIo};
use nt_memory_manager::retained_alias::AliasRetirementIo;

struct Row {
    domain: HostedDomainIdentity,
    pml4: u64,
    page: u64,
    source: u64,
    alias: AliasTransition,
    retiring: bool,
}
static mut ROWS: Vec<Row> = Vec::new();

pub(super) fn contains(body: u64, bytes: usize) -> bool {
    let base = crate::win32k_subsystem::WIN32K_POOL_VADDR;
    let limit = base + crate::win32k_subsystem::WIN32K_POOL_FRAMES * 0x1000;
    body >= base && body.checked_add(bytes as u64).is_some_and(|end| end <= limit)
}

/// The root's capability to the frame behind a page of win32k's pool or of a lane's stack.
unsafe fn source_of(page: u64) -> Option<u64> {
    if contains(page, 0x1000) {
        let base = crate::WIN32K_POOL_FRAME_BASE.load(Ordering::Acquire);
        return (base != 0).then(|| base + (page - crate::win32k_subsystem::WIN32K_POOL_VADDR) / 0x1000);
    }
    crate::win32k_glue::win32k_stack_frame(page)
}

/// Whether win32k alone places memory at `address`.
pub(super) fn is_win32k_address(address: u64) -> bool {
    use nt_executive_layout::root::{PROVIDER_LARGE_POOL, PROVIDER_POOL, WIN32K_STACKS};
    [PROVIDER_POOL, PROVIDER_LARGE_POOL, WIN32K_STACKS].iter().any(|band| band.contains(address, 1))
}

/// A driver has used `address`, which is one of win32k's and not mapped for it. An error where
/// win32k has no page, such as beside a stack, or none that it can share.
pub(super) unsafe fn grant_for_access(domain: HostedDomainIdentity, pml4: u64, address: u64) -> Result<(), u32> {
    grant_page(domain, pml4, address & !0xfff)
}

/// The caller has validated these exact body addresses against a retained canonical PM actor.
pub(super) unsafe fn grant(inst: DriverInstance, body: u64, bytes: usize) -> Result<(), u32> {
    let invalid = nt_process::STATUS_INVALID_HANDLE;
    if !contains(body, bytes) { return Err(invalid); }
    let domain = instance_domain_identity(inst).ok_or(invalid)?;
    let mut page = body & !0xfff;
    while page < body + bytes as u64 {
        grant_page(domain, inst.pml4, page)?;
        page += 0x1000;
    }
    Ok(())
}

unsafe fn grant_page(domain: HostedDomainIdentity, pml4: u64, page: u64) -> Result<(), u32> {
    let invalid = nt_process::STATUS_INVALID_HANDLE;
    if !matches_ps_provider_root(domain, pml4) { return Err(invalid); }
    let source = source_of(page).ok_or(invalid)?;
    let rows = &mut *core::ptr::addr_of_mut!(ROWS);
    let index = match rows.iter().position(|row| row.domain == domain && row.pml4 == pml4 && row.page == page) {
        Some(index) => index,
        None => {
            rows.try_reserve(1).map_err(|_| nt_process::STATUS_INSUFFICIENT_RESOURCES)?;
            rows.push(Row { domain, pml4, page, source, alias: AliasTransition::empty(), retiring: false });
            rows.len() - 1
        }
    };
    let row = &mut rows[index];
    if row.retiring || row.source != source { return Err(invalid); }
    if row.alias.live().is_none() {
        let mut io = Io { domain, pml4, page, source };
        if !row.alias.is_empty() { row.alias.recover(&mut io)?; }
        row.alias.replace(RW_NX, &mut io)?;
    }
    Ok(())
}

pub(super) unsafe fn retire(inst: DriverInstance) -> Result<(), u32> {
    let domain = instance_domain_identity(inst).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    for row in &mut *core::ptr::addr_of_mut!(ROWS) {
        if row.domain != domain || row.pml4 != inst.pml4 { continue; }
        row.retiring = true;
        row.alias.retire(&mut Io { domain, pml4: row.pml4, page: row.page, source: row.source })?;
    }
    Ok(())
}

pub(super) fn owns_cap(cap: u64) -> bool {
    unsafe { (&*core::ptr::addr_of!(ROWS)).iter().any(|row| row.alias.snapshot().capabilities().any(|owned| owned == cap)) }
}

struct Io { domain: HostedDomainIdentity, pml4: u64, page: u64, source: u64 }
fn status(value: u64) -> Result<(), u32> {
    if value == 0 { Ok(()) } else { Err(value as u32) }
}
impl AliasTransitionIo for Io {
    fn copy(&mut self) -> (u64, u32) {
        let Some(slot) = (unsafe { crate::try_alloc_slot() }) else {
            return (0, nt_process::STATUS_INSUFFICIENT_RESOURCES);
        };
        (slot, unsafe { copy_cap_into_r(self.source, slot) } as u32)
    }
    fn map(&mut self, cap: u64, rights: u64) -> Result<(), u32> {
        if !matches_ps_provider_root(self.domain, self.pml4)
            || !unsafe { ensure_paging(self.page, self.pml4, self.domain) }
        { return Err(nt_process::STATUS_INVALID_HANDLE); }
        status(unsafe { page_map_r(cap, self.page, rights, self.pml4) })
    }
}
impl AliasRetirementIo for Io {
    fn unmap(&mut self, cap: u64) -> Result<(), u32> { status(unsafe { page_unmap_r(cap) }) }
    fn delete(&mut self, cap: u64) -> Result<(), u32> { status(unsafe { cnode_delete_r(cap) }) }
    fn recycle_slot(&mut self, cap: u64) -> Result<(), u32> { self.recycle_unretyped_slot(cap) }
    fn recycle_unretyped_slot(&mut self, cap: u64) -> Result<(), u32> {
        unsafe { crate::root_slot_recycle::publish_unretyped(cap) }.map_err(|_| nt_process::STATUS_INVALID_HANDLE)
    }
}
