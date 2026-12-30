//! Frames between `ndis.sys` and an NDIS 6 miniport (#1164).
//!
//! The reader of a list gets a copy in its own memory. `ndis.sys` has the copy of a received list
//! until the indication returns. The miniport has the copy of a list to send until it completes
//! it, and the frames of that copy lie where the card can fetch them.

use super::*;
use hosted_ndis6::{contexts, has_returned, status, Memory};
use hosted_packet_dma::{card_window, PacketMemory, FRAME_ALIGNMENT};
use nt_mdl::MdlKey;
use nt_ndis_miniport::{
    buffer_lengths, carry_list, complete_list, fail_list, link_list, mdl_bytes, next_list,
    BufferPlace, ContextKind, Domain, Miniport, LIST_BYTES, MAX_BUFFERS, NET_BUFFER_BYTES,
};

/// A longer chain leads back into itself.
const MAX_LISTS: usize = 4096;

/// A copy of one list in the pool of the driver that reads it.
struct ListCopy {
    reader: usize,
    inst: DriverInstance,
    /// The list, its buffers and, unless the card reads them, the frames. Zero once it is freed.
    block: u64,
    /// `IoBuildPartialMdl` takes only an MDL that is a pool block of its own.
    mdls: Vec<u64>,
    frames: Option<PacketMemory>,
}

/// Copies that could not be freed because another thread held the pool.
static mut OWED: Vec<ListCopy> = Vec::new();

unsafe fn owed() -> &'static mut Vec<ListCopy> {
    &mut *core::ptr::addr_of_mut!(OWED)
}

unsafe fn free_owed() {
    owed().retain_mut(|copy| !copy.release());
}

impl ListCopy {
    /// Copy the list at `list`. `card` is the card's window when the card reads the frames.
    unsafe fn make(
        source: &Memory,
        list: u64,
        reader: usize,
        inst: DriverInstance,
        card: Option<HostedProviderMarshalWindow>,
    ) -> Result<Self, i32> {
        let mut copy = Self { reader, inst, block: 0, mdls: Vec::new(), frames: None };
        match copy.fill(source, list, card) {
            Ok(()) => Ok(copy),
            Err(status) => {
                copy.discard();
                Err(status)
            }
        }
    }

    unsafe fn fill(
        &mut self, source: &Memory, list: u64, card: Option<HostedProviderMarshalWindow>,
    ) -> Result<(), i32> {
        let mut lengths = [0; MAX_BUFFERS];
        let count = buffer_lengths(source, list, &mut lengths).map_err(status)?;
        let lengths = &lengths[..count];
        let head = (LIST_BYTES + NET_BUFFER_BYTES * count as u64)
            .next_multiple_of(FRAME_ALIGNMENT);
        let frames: u64 =
            lengths.iter().map(|&length| u64::from(length).next_multiple_of(FRAME_ALIGNMENT)).sum();

        let in_block = if card.is_some() { 0 } else { frames };
        self.block = hosted_instance_pool_alloc(self.inst, head + in_block)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        let mut data = self.block + head;
        if card.is_some() && frames != 0 {
            let memory = PacketMemory::take(self.reader, self.inst, frames)?;
            data = memory.address;
            self.frames = Some(memory);
        }

        self.mdls.try_reserve_exact(count).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        let mut places = [BufferPlace { mdl: 0, data: 0 }; MAX_BUFFERS];
        for (place, &length) in places.iter_mut().zip(lengths) {
            let mdl = hosted_instance_pool_alloc(self.inst, mdl_bytes(length))
                .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
            self.mdls.push(mdl);
            *place = BufferPlace { mdl, data };
            data += u64::from(length).next_multiple_of(FRAME_ALIGNMENT);
        }
        let places = &places[..count];
        let target = Memory { instance: self.reader, inst: self.inst, windows: [None; 2], card };
        carry_list(source, list, &target, self.block, places).map_err(status)?;
        for (place, &length) in places.iter().zip(lengths) {
            let key = mdl_key(self.inst, place.mdl).ok_or(STATUS_DEVICE_NOT_READY)?;
            register_hosted_projected_mdl(self.inst, key, place.data, length.into())
                .map_err(|status| status.raw())?;
        }
        Ok(())
    }

    /// Free what can be freed now. Whether nothing is left.
    unsafe fn release(&mut self) -> bool {
        if let Some(frames) = self.frames.take() {
            frames.release();
        }
        let inst = self.inst;
        self.mdls.retain(|&mdl| !free_mdl(inst, mdl));
        if self.block != 0 && release_hosted_instance_pool_allocation_if_live(inst, self.block) {
            self.block = 0;
        }
        self.block == 0 && self.mdls.is_empty()
    }

    /// The reader is done with the copy.
    unsafe fn discard(mut self) {
        if !self.release() {
            let _durable = crate::allocator::enter_durable();
            owed().push(self);
        }
    }
}

fn mdl_key(inst: DriverInstance, address: u64) -> Option<MdlKey> {
    let domain = instance_domain_identity(inst)?;
    MdlKey::new(domain.domain_id.raw(), domain.cookie, address)
}

unsafe fn free_mdl(inst: DriverInstance, mdl: u64) -> bool {
    let registered = mdl_key(inst, mdl)
        .filter(|key| hosted_mdl_registry_mut().id_for(*key).is_some());
    if registered.is_some_and(|key| hosted_mdl_registry_mut().can_free_key(key).is_err())
        || !release_hosted_instance_pool_allocation_if_live(inst, mdl)
    {
        return false;
    }
    registered.is_none_or(|key| hosted_mdl_registry_mut().free_key(key).is_ok())
}

/// Link `list` behind `last`, which is zero for the first of a chain. Returns the new last.
fn append(memory: &Memory, head: &mut u64, last: u64, list: u64) -> Result<u64, i32> {
    if last == 0 {
        *head = list;
    } else {
        link_list(memory, last, list).map_err(status)?;
    }
    Ok(list)
}

/// The lists of the chain that starts at `first`.
fn chain(memory: &Memory, first: u64) -> Result<Vec<u64>, i32> {
    let mut lists = Vec::new();
    let mut list = first;
    while list != 0 {
        if lists.len() == MAX_LISTS {
            return Err(STATUS_INVALID_PARAMETER);
        }
        lists.try_reserve(1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        lists.push(list);
        list = next_list(memory, list).map_err(status)?;
    }
    Ok(lists)
}

/// The copies of one indication, which `ndis.sys` has until it returns.
struct Indication {
    indicated: Indicated,
    copies: Vec<ListCopy>,
}

/// Which indication a call is.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Indicated {
    ndis: usize,
    first: u64,
}

impl Indicated {
    /// The first list, in the memory of `ndis.sys`.
    pub(super) fn first(self) -> u64 {
        self.first
    }

    /// The call has returned, or never reached `ndis.sys`.
    pub(super) unsafe fn end(self) {
        if let Some(index) = indications().iter().position(|row| row.indicated == self) {
            for copy in indications().swap_remove(index).copies {
                copy.discard();
            }
        }
    }
}

static mut INDICATIONS: Vec<Indication> = Vec::new();

unsafe fn indications() -> &'static mut Vec<Indication> {
    &mut *core::ptr::addr_of_mut!(INDICATIONS)
}

/// Copy the frames of an indication. None when they are lost: a card's frames may be, and the driver has to get its lists back either way.
pub(super) unsafe fn indicate(
    miniport: Miniport,
    ndis_inst: DriverInstance,
    driver: Memory,
    first: u64,
) -> Option<Indicated> {
    let _durable = crate::allocator::enter_durable();
    free_owed();
    // The frames lie where the card stored them.
    let driver = Memory { card: card_window(miniport.driver, driver.inst).ok(), ..driver };
    let mut copies = Vec::new();
    match copy_received(miniport, ndis_inst, &driver, first, &mut copies) {
        Ok(first) if first != 0 => {
            let indicated = Indicated { ndis: miniport.ndis, first };
            indications().push(Indication { indicated, copies });
            Some(indicated)
        }
        ended => {
            for copy in copies {
                copy.discard();
            }
            if let Err(status) = ended {
                static LOST: AtomicU64 = AtomicU64::new(0);
                trace(b"[ndis6-receive-lost]", &LOST, status);
            }
            None
        }
    }
}

unsafe fn copy_received(
    miniport: Miniport,
    ndis_inst: DriverInstance,
    driver: &Memory,
    first: u64,
    copies: &mut Vec<ListCopy>,
) -> Result<u64, i32> {
    let ndis = Memory::of(miniport.ndis, ndis_inst);
    let lists = chain(driver, first)?;
    copies.try_reserve_exact(lists.len()).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let (mut head, mut last) = (0, 0);
    for list in lists {
        let copy = ListCopy::make(driver, list, miniport.ndis, ndis_inst, None)?;
        let block = copy.block;
        copies.push(copy);
        last = append(&ndis, &mut head, last, block)?;
    }
    Ok(head)
}

/// A list the miniport has to complete.
struct Lent {
    miniport: Miniport,
    device: u64,
    ndis: Memory,
    /// The list of `ndis.sys`. It stays in its place until the miniport completes the copy.
    original: u64,
    copy: ListCopy,
}

/// A list that did not reach the miniport. `MiniportSendNetBufferLists` cannot say so, so
/// `ndis.sys` gets the list back with the next one the miniport completes.
struct Unsent {
    miniport: Miniport,
    device: u64,
    original: u64,
}

static mut LENT: Vec<Lent> = Vec::new();
static mut UNSENT: Vec<Unsent> = Vec::new();

unsafe fn lent() -> &'static mut Vec<Lent> {
    &mut *core::ptr::addr_of_mut!(LENT)
}

unsafe fn unsent() -> &'static mut Vec<Unsent> {
    &mut *core::ptr::addr_of_mut!(UNSENT)
}

unsafe fn lent_position(miniport: Miniport, block: u64) -> Option<usize> {
    lent().iter().position(|row| row.miniport == miniport && row.copy.block == block)
}

unsafe fn not_sent(miniport: Miniport, device: u64, ndis: &Memory, original: u64, error: i32) {
    static UNSENT_LISTS: AtomicU64 = AtomicU64::new(0);
    trace(b"[ndis6-send-refused]", &UNSENT_LISTS, error);
    let _ = fail_list(ndis, original, error);
    let _durable = crate::allocator::enter_durable();
    unsent().push(Unsent { miniport, device, original });
}

/// Run `MiniportSendNetBufferLists`.
pub(super) unsafe fn service_send(
    dispatch: &mut HostedProviderCallbackDispatcher<'_>,
    miniport: Miniport,
    ndis: Memory,
    record: HostedProviderCallbackRecord,
    driver_inst: DriverInstance,
    exec_code_va: u64,
    [context, first, port, flags]: [u64; 4],
) -> Result<u64, i32> {
    let device = current_hosted_device_dispatch_binding(miniport.driver)
        .ok_or(STATUS_INVALID_DEVICE_REQUEST)?
        .device_id;
    let mut blocks = Vec::new();
    let mut head = 0;
    {
        let _durable = crate::allocator::enter_durable();
        free_owed();
        let driver = Memory::of(miniport.driver, driver_inst);
        let card = card_window(miniport.driver, driver_inst);
        let mut last = 0;
        for original in chain(&ndis, first)? {
            let sent = card.and_then(|card| {
                ListCopy::make(&ndis, original, miniport.driver, driver_inst, Some(card))
            });
            match sent {
                Ok(copy) => {
                    let block = copy.block;
                    blocks.push(block);
                    // Without the windows of this call: the list is completed in another.
                    let ndis = Memory::of(miniport.ndis, ndis.inst);
                    lent().push(Lent { miniport, device, ndis, original, copy });
                    last = append(&driver, &mut head, last, block)?;
                }
                Err(status) => not_sent(miniport, device, &ndis, original, status),
            }
        }
    }
    if head == 0 {
        return Ok(0);
    }
    with_tail(dispatch, |dispatch| dispatch_dependent_provider_callback(
        dispatch, record, driver_inst, exec_code_va, [context, head, port, flags],
        [0; PROVIDER_CALLBACK_STACK_QWORDS],
    ), move |_dispatch, result| {
        // The driver never ran. One that stopped inside may still use what it was given.
        if let Err(status) = result {
            if has_returned(miniport.driver) {
                for block in blocks {
                    if let Some(index) = lent_position(miniport, block) {
                        let Lent { ndis, original, copy, .. } = lent().swap_remove(index);
                        copy.discard();
                        not_sent(miniport, device, &ndis, original, status);
                    }
                }
            }
        }
        result
    })
}

/// The driver could not be called with the lists at `first`.
pub(super) unsafe fn send_undelivered(
    miniport: Miniport, ndis: Memory, context: u64, first: u64, error: i32,
) {
    let Some(device) = contexts().device(miniport, ContextKind::Adapter, context) else { return };
    for original in chain(&ndis, first).unwrap_or_default() {
        not_sent(miniport, device, &ndis, original, error);
    }
}

/// `NdisMSendNetBufferListsComplete` of the copies at `first`: the lists of `ndis.sys` they stand
/// for, in the same order, and then those that were not sent. They stay lent until
/// [`send_completes`].
pub(super) unsafe fn completed_lists(
    miniport: Miniport, driver: &Memory, adapter: u64, first: u64,
) -> Result<u64, i32> {
    let ndis_inst = instance(miniport.ndis).ok_or(STATUS_DEVICE_NOT_READY)?;
    let ndis = Memory::of(miniport.ndis, ndis_inst);
    let (device, _) = contexts().adapter(miniport, adapter).ok_or(STATUS_INVALID_PARAMETER)?;
    let blocks = chain(driver, first)?;
    let (mut head, mut last) = (0, 0);
    for block in blocks {
        let index = lent_position(miniport, block).ok_or(STATUS_INVALID_PARAMETER)?;
        last = append(&ndis, &mut head, last, lent()[index].original)?;
    }
    for row in unsent().iter().filter(|row| row.miniport == miniport && row.device == device) {
        last = append(&ndis, &mut head, last, row.original)?;
    }
    if last != 0 {
        link_list(&ndis, last, 0).map_err(status)?;
    }
    Ok(head)
}

/// `ndis.sys` is about to get the lists that [`completed_lists`] linked, and frees them in there.
pub(super) unsafe fn send_completes(
    miniport: Miniport, driver_inst: DriverInstance, adapter: u64, first: u64,
) {
    let driver = Memory::of(miniport.driver, driver_inst);
    for block in chain(&driver, first).unwrap_or_default() {
        if let Some(index) = lent_position(miniport, block) {
            let Lent { ndis, original, copy, .. } = lent().swap_remove(index);
            let _ = complete_list(&driver, block, &ndis, original);
            copy.discard();
        }
    }
    if let Some((device, _)) = contexts().adapter(miniport, adapter) {
        unsent().retain(|row| row.miniport != miniport || row.device != device);
    }
}

/// `MiniportHaltEx` has returned: the card is stopped, and nobody completes anything any more.
pub(super) unsafe fn halted(miniport: Miniport, device: u64) {
    while let Some(index) = lent()
        .iter()
        .position(|row| row.miniport == miniport && row.device == device)
    {
        lent().swap_remove(index).copy.discard();
    }
    unsent().retain(|row| row.miniport != miniport || row.device != device);
}

/// The memory of the driver or the `ndis.sys` in `instance` is gone, and every copy in it.
pub(super) unsafe fn forget_instance(instance: usize) {
    let elsewhere =
        |miniport: Miniport| miniport.ndis != instance && miniport.driver != instance;
    owed().retain(|copy| copy.reader != instance);
    indications().retain(|row| row.indicated.ndis != instance);
    lent().retain(|row| elsewhere(row.miniport));
    unsent().retain(|row| elsewhere(row.miniport));
}

fn trace(name: &[u8], count: &AtomicU64, status: i32) {
    let n = count.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 8 && !n.is_power_of_two() {
        return;
    }
    print_str(name);
    print_str(b" n/status=");
    print_u64(n);
    print_str(b"/0x");
    print_hex(status as u32);
    print_str(b"\n");
}
