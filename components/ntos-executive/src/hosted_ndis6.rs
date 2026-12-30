//! The NDIS 6 miniport interface between the one `ndis.sys` and the driver of a card (#1164).
//!
//! `ndis.sys` holds the driver's routines, and each side passes the other structures of its own
//! memory. Here a structure is copied to where the other side can read it, and every call into
//! the driver finds the device it is about. `nt-ndis-miniport` knows the structures.

use super::*;
use nt_hosted_runtime::Ndis6Argument;
use nt_ndis_miniport::{
    adapter_attributes, adapter_context, carry, carry_oid_request, finish_oid_request,
    oid_request_bytes, Argument, ContextKind, Contexts, Domain, DriverHandler, InterruptHandler,
    Miniport, Refusal, Shape,
};

const NDIS_STATUS_PENDING: u32 = 0x103;

const INTERRUPT_TYPE: u64 = 80;
const INTERRUPT_MESSAGE_TABLE: u64 = 88;
const DMA_LIST_BYTES: u64 = 32;

/// Room for a structure `ndis.sys` shows the driver. The largest has the card's resource list.
const SHOWN_OBJECT_BYTES: u64 = 0x800;
/// No routine takes more.
const CALL_ARGUMENTS: usize = 5;

/// One driver's memory, and the windows of the call that is being served.
#[derive(Clone, Copy)]
pub(super) struct Memory {
    pub instance: usize,
    pub inst: DriverInstance,
    pub windows: [Option<HostedProviderMarshalWindow>; 2],
    /// The DMA window of the driver's card, for frames.
    pub card: Option<HostedProviderMarshalWindow>,
}

impl Memory {
    /// Only what the driver has between calls.
    pub(super) fn of(instance: usize, inst: DriverInstance) -> Self {
        Self { instance, inst, windows: [None; 2], card: None }
    }

    fn at(&self, address: u64, bytes: u64) -> Option<u64> {
        self.windows
            .iter()
            .chain(core::iter::once(&self.card))
            .flatten()
            .find_map(|window| window.component_to_exec(address, bytes))
            .or_else(|| component_to_exec_va_for_instance(self.instance, self.inst, address, bytes))
    }
}

impl Domain for Memory {
    fn read(&self, address: u64, into: &mut [u8]) -> bool {
        let Some(from) = self.at(address, into.len() as u64) else { return false };
        // SAFETY: `at` found all of the range in memory that stays mapped while its driver runs.
        unsafe { copy_bytes(into.as_mut_ptr() as u64, from, into.len() as u64) };
        true
    }

    fn write(&self, address: u64, from: &[u8]) -> bool {
        let Some(to) = self.at(address, from.len() as u64) else { return false };
        // SAFETY: as in `read`.
        unsafe { copy_bytes(to, from.as_ptr() as u64, from.len() as u64) };
        true
    }
}

pub(super) fn status(refusal: Refusal) -> i32 {
    refusal.status()
}

static mut CONTEXTS: Contexts = Contexts::new();

pub(super) unsafe fn contexts() -> &'static mut Contexts {
    &mut *core::ptr::addr_of_mut!(CONTEXTS)
}

/// The context a call gives the driver's device, kept with the call until it has ended.
#[derive(Clone, Copy)]
pub(super) struct NamedContext {
    miniport: Miniport,
    kind: ContextKind,
    value: u64,
    device: u64,
    adapter: u64,
    /// This call named it, so the call's failure takes it back.
    new: bool,
}

impl NamedContext {
    pub(super) unsafe fn of_current_device(
        miniport: Miniport, kind: ContextKind, value: u64, adapter: u64,
    ) -> Result<Self, i32> {
        let device = current_hosted_device_dispatch_binding(miniport.driver)
            .ok_or(STATUS_INVALID_DEVICE_REQUEST)?
            .device_id;
        Ok(Self { miniport, kind, value, device, adapter, new: false })
    }

    pub(super) unsafe fn name(mut self) -> Result<Self, i32> {
        let _durable = crate::allocator::enter_durable();
        self.new = contexts()
            .name(self.miniport, self.kind, self.value, self.device, self.adapter)
            .map_err(status)?;
        Ok(self)
    }

    /// `ndis.sys` did not take the registration.
    pub(super) unsafe fn withdraw(self) {
        if self.new {
            contexts().forget(self.miniport, self.kind, self.value);
        }
    }
}

/// Copy the `shape` at `address` into what is left of the export's window.
unsafe fn show_ndis(
    state: &mut ProviderMarshalState,
    window: HostedProviderMarshalWindow,
    shape: &Shape,
    driver: &Memory,
    ndis: &Memory,
    address: u64,
) -> Result<u64, i32> {
    let start = provider_marshal_align8(state.cursor)
        .filter(|start| *start < window.capacity)
        .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    let to = window.component_base + start;
    let used = carry(shape, driver, address, ndis, to, window.capacity - start).map_err(status)?;
    state.cursor = start + used;
    Ok(to)
}

/// Give `ndis.sys` a routine of its own for the driver's `target`.
pub(super) unsafe fn routine_for_ndis(
    state: &ProviderMarshalState,
    miniport: Miniport,
    target: u64,
    offset: u64,
    kind: u8,
) -> Result<u64, i32> {
    let thunk =
        provider_marshal_emit_callback_thunk(miniport.ndis, miniport.driver, target, offset, kind)?;
    if !retain_hosted_provider_callback_parent_binding(
        state.callback_parent_construction_index, thunk.binding,
    ) {
        let _ = release_instance_executable_thunk_binding(thunk.binding, true);
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    Ok(thunk.run_va)
}

/// Have `ndis.sys` write `bytes` at `offset` of the driver's structure as well as of its copy.
fn answer(
    state: &mut ProviderMarshalState,
    driver: &Memory,
    ndis: &Memory,
    original: u64,
    copy: u64,
    offset: u64,
    bytes: u64,
) -> Result<(), i32> {
    let to = original.checked_add(offset).and_then(|at| driver.at(at, bytes));
    let from = ndis.at(copy + offset, bytes);
    let (Some(to), Some(from)) = (to, from) else { return Err(STATUS_INVALID_PARAMETER) };
    provider_marshal_add_copyout(state, to, from, bytes).ok_or(STATUS_INSUFFICIENT_RESOURCES)
}

/// Turn argument `index` of an export into what `ndis.sys` can use.
pub(super) unsafe fn prepare_argument(
    state: &mut ProviderMarshalState,
    argument: Ndis6Argument,
    ndis_instance: usize,
    driver_instance: usize,
    driver_inst: DriverInstance,
    window: HostedProviderMarshalWindow,
    args: &[u64; HOSTED_PROVIDER_EXPORT_ARG_CAP],
    index: usize,
) -> Result<u64, i32> {
    let address = args[index];
    let miniport = Miniport { ndis: ndis_instance, driver: driver_instance };
    let driver =
        Memory { windows: state.source_windows, ..Memory::of(driver_instance, driver_inst) };
    let ndis_inst = instance(ndis_instance).ok_or(STATUS_DEVICE_NOT_READY)?;
    let ndis = Memory { windows: [Some(window), None], ..Memory::of(ndis_instance, ndis_inst) };
    let shape = match argument {
        Ndis6Argument::DriverCharacteristics => &Shape::DRIVER,
        Ndis6Argument::AdapterAttributes => adapter_attributes(&driver, address).map_err(status)?,
        Ndis6Argument::ScatterGatherDescription => &Shape::SG_DMA,
        Ndis6Argument::InterruptCharacteristics { .. } => &Shape::INTERRUPT,
        Ndis6Argument::StatusIndication => &Shape::STATUS,
        Ndis6Argument::LentOidRequest => {
            return lent_requests()
                .iter()
                .find(|lent| lent.miniport == miniport && lent.block == address)
                .map(|lent| lent.request)
                .ok_or(STATUS_INVALID_PARAMETER);
        }
        Ndis6Argument::ReceivedLists => {
            state.ndis6_indicated =
                hosted_ndis6_lists::indicate(miniport, ndis_inst, driver, address);
            return Ok(state.ndis6_indicated.map_or(0, |indicated| indicated.first()));
        }
        Ndis6Argument::ReturnRoutine => {
            // `ndis.sys` has no such argument.
            return tell_return_routine(miniport, &driver, args[0], address).map(|()| 0);
        }
        Ndis6Argument::LentLists => {
            return hosted_ndis6_lists::completed_lists(miniport, &driver, args[0], address);
        }
    };
    let shown = show_ndis(state, window, shape, &driver, &ndis, address)?;
    match argument {
        Ndis6Argument::DriverCharacteristics => {
            state.callback_parent_construction_index = reserve_hosted_provider_callback_parent(
                ndis_instance, driver_instance, HOSTED_PROVIDER_CALLBACK_PARENT_KIND_MINIPORT)?;
            for &handler in DriverHandler::ALL {
                let target = handler.get(&ndis, shown).map_err(status)?;
                if target != 0 {
                    let routine = routine_for_ndis(state, miniport, target, handler.offset(),
                        HOSTED_PROVIDER_CALLBACK_KIND_NDIS6_MINIPORT)?;
                    handler.set(&ndis, shown, routine).map_err(status)?;
                }
            }
        }
        Ndis6Argument::AdapterAttributes => {
            if let Some(value) = adapter_context(&driver, address).map_err(status)? {
                state.ndis6_context = Some(
                    NamedContext::of_current_device(
                        miniport, ContextKind::Adapter, value, args[0])?);
            }
        }
        Ndis6Argument::ScatterGatherDescription => {
            answer(state, &driver, &ndis, address, shown, DMA_LIST_BYTES, 4)?;
        }
        Ndis6Argument::InterruptCharacteristics { context_arg } => {
            state.callback_parent_construction_index = reserve_hosted_provider_callback_parent(
                ndis_instance, driver_instance,
                HOSTED_PROVIDER_CALLBACK_PARENT_KIND_NDIS6_INTERRUPT)?;
            for &handler in InterruptHandler::ALL {
                let target = handler.get(&ndis, shown).map_err(status)?;
                if target != 0 {
                    let routine = routine_for_ndis(state, miniport, target, handler.offset(),
                        HOSTED_PROVIDER_CALLBACK_KIND_NDIS6_INTERRUPT)?;
                    handler.set(&ndis, shown, routine).map_err(status)?;
                }
            }
            answer(state, &driver, &ndis, address, shown, INTERRUPT_TYPE, 4)?;
            // Only a message interrupt has a table, and none can be connected here.
            if !driver.write(address + INTERRUPT_MESSAGE_TABLE, &[0; 8]) {
                return Err(STATUS_INVALID_PARAMETER);
            }
            // The card may interrupt before the registration returns.
            state.ndis6_context = Some(
                NamedContext::of_current_device(
                    miniport, ContextKind::Interrupt, args[usize::from(context_arg)], args[0],
                )?.name()?);
        }
        Ndis6Argument::StatusIndication
        | Ndis6Argument::LentOidRequest
        | Ndis6Argument::ReceivedLists
        | Ndis6Argument::ReturnRoutine
        | Ndis6Argument::LentLists => {}
    }
    Ok(shown)
}

/// Write the driver's `MiniportReturnNetBufferLists` and the context for `adapter` to `address`,
/// which is zero when the driver has its lists back anyway.
unsafe fn tell_return_routine(
    miniport: Miniport, driver: &Memory, adapter: u64, address: u64,
) -> Result<(), i32> {
    if address == 0 {
        return Ok(());
    }
    let target = hosted_provider_callback_records()
        .into_iter()
        .flatten()
        .find(|record| record.present
            && record.provider_instance == miniport.ndis
            && record.dependent_instance == miniport.driver
            && record.callback_kind == HOSTED_PROVIDER_CALLBACK_KIND_NDIS6_MINIPORT
            && record.callback_offset == DriverHandler::ReturnNetBufferLists.offset())
        .map(|record| record.target);
    let (Some(target), Some((_, context))) = (target, contexts().adapter(miniport, adapter)) else {
        return Ok(());
    };
    let mut routine = [0; 16];
    routine[..8].copy_from_slice(&target.to_le_bytes());
    routine[8..].copy_from_slice(&context.to_le_bytes());
    driver.write(address, &routine).then_some(()).ok_or(STATUS_INVALID_PARAMETER)
}

/// `NdisMSetMiniportAttributes` has succeeded.
pub(super) unsafe fn attributes_set(state: &ProviderMarshalState) -> Result<(), i32> {
    match state.ndis6_context {
        Some(context) => context.name().map(|_| ()),
        None => Ok(()),
    }
}

/// `NdisMDeregisterInterruptEx` has returned: `ndis.sys` has waited for the last interrupt.
pub(super) unsafe fn interrupt_deregistered(
    ndis_instance: usize, driver_instance: usize, handle: u64,
) -> Result<(), i32> {
    if let Some(binding) = current_hosted_device_dispatch_binding(driver_instance) {
        contexts().forget_device(
            Miniport { ndis: ndis_instance, driver: driver_instance },
            ContextKind::Interrupt,
            binding.device_id,
        );
    }
    retire_hosted_provider_callback_parent_by_handle(ndis_instance, driver_instance,
        HOSTED_PROVIDER_CALLBACK_PARENT_KIND_NDIS6_INTERRUPT, handle)
        .then_some(())
        .ok_or(STATUS_DEVICE_NOT_READY)
}

/// The driver or the `ndis.sys` in `instance` is gone, and its memory with it.
pub(super) unsafe fn forget_instance(instance: usize) {
    hosted_ndis6_lists::forget_instance(instance);
    contexts().forget_instance(instance);
    lent_requests()
        .retain(|lent| lent.miniport.ndis != instance && lent.miniport.driver != instance);
}

/// The device a call into the driver is about.
pub(super) unsafe fn callback_device(
    record: HostedProviderCallbackRecord,
    context: u64,
    inherited: Option<HostedDeviceBinding>,
) -> Result<HostedDeviceBinding, i32> {
    let kind = if record.callback_kind == HOSTED_PROVIDER_CALLBACK_KIND_NDIS6_INTERRUPT {
        ContextKind::Interrupt
    } else if DriverHandler::from_offset(record.callback_offset)
        .is_some_and(DriverHandler::names_adapter)
    {
        ContextKind::Adapter
    } else {
        return inherited.ok_or(STATUS_INVALID_DEVICE_REQUEST);
    };
    let miniport = Miniport { ndis: record.provider_instance, driver: record.dependent_instance };
    contexts()
        .device(miniport, kind, context)
        .and_then(|device| hosted_provider_device_binding(miniport.ndis, miniport.driver, device))
        .ok_or(STATUS_INVALID_DEVICE_REQUEST)
}

/// A request `ndis.sys` waits for while the driver works on its copy.
struct LentRequest {
    miniport: Miniport,
    ndis: Memory,
    request: u64,
    driver_inst: DriverInstance,
    block: u64,
}

static mut LENT_REQUESTS: Vec<LentRequest> = Vec::new();

unsafe fn lent_requests() -> &'static mut Vec<LentRequest> {
    &mut *core::ptr::addr_of_mut!(LENT_REQUESTS)
}

impl LentRequest {
    /// The driver is done with the copy.
    unsafe fn take(miniport: Miniport, block: u64) -> Option<Self> {
        let index = lent_requests()
            .iter()
            .position(|lent| lent.miniport == miniport && lent.block == block)?;
        Some(lent_requests().swap_remove(index))
    }

    unsafe fn finish(self) -> Result<(), i32> {
        let driver = Memory::of(self.miniport.driver, self.driver_inst);
        let finished = finish_oid_request(&driver, self.block, &self.ndis, self.request);
        hosted_instance_pool_free(self.driver_inst, self.block);
        finished.map_err(status)
    }
}

/// The driver calls `NdisMOidRequestComplete`. `ndis.sys` lets the request go inside that call, so
/// the answer has to be there before.
pub(super) unsafe fn oid_request_completes(
    ndis_instance: usize, driver_instance: usize, block: u64,
) {
    let miniport = Miniport { ndis: ndis_instance, driver: driver_instance };
    if let Some(lent) = LentRequest::take(miniport, block) {
        let _ = lent.finish();
    }
}

/// Whether the driver has left the call it was in. One that stopped inside may still use what it
/// was given, and its teardown takes all its memory.
pub(super) unsafe fn has_returned(driver_instance: usize) -> bool {
    instance(driver_instance).is_some_and(|inst| inst.ready)
}

/// Run a routine of the driver for `ndis.sys`.
pub(super) unsafe fn service_callback(
    dispatch: &mut HostedProviderCallbackDispatcher<'_>,
    window: HostedProviderMarshalWindow,
    window_source: HostedProviderMarshalWindowSource,
    ndis_instance: usize,
    ndis_inst: DriverInstance,
    record: HostedProviderCallbackRecord,
    driver_inst: DriverInstance,
    exec_code_va: u64,
    args: [u64; 4],
    stack: [u64; PROVIDER_CALLBACK_STACK_QWORDS],
) -> Result<u64, i32> {
    let miniport = Miniport { ndis: ndis_instance, driver: record.dependent_instance };
    let ndis =
        Memory { windows: window_source.source_windows(), ..Memory::of(ndis_instance, ndis_inst) };
    let handler = (record.callback_kind == HOSTED_PROVIDER_CALLBACK_KIND_NDIS6_MINIPORT)
        .then(|| DriverHandler::from_offset(record.callback_offset))
        .flatten();
    if handler == Some(DriverHandler::OidRequest) {
        return service_oid_request(
            dispatch, miniport, ndis, record, driver_inst, exec_code_va, args[0], args[1]);
    }
    if handler == Some(DriverHandler::SendNetBufferLists) {
        return hosted_ndis6_lists::service_send(
            dispatch, miniport, ndis, record, driver_inst, exec_code_va, args);
    }
    let arguments = match handler {
        Some(handler) => handler.arguments(),
        None => InterruptHandler::from_offset(record.callback_offset)
            .map(InterruptHandler::arguments),
    }
    .ok_or(STATUS_NOT_SUPPORTED)?;

    let driver =
        Memory { windows: [Some(window), None], ..Memory::of(miniport.driver, driver_inst) };
    let [a0, a1, a2, a3] = args;
    let mut call = [a0, a1, a2, a3, stack[0]];
    // What `ndis.sys` passed, for each argument that is a cell of this many bytes.
    let mut cells = [(0u64, 0u8); CALL_ARGUMENTS];
    let mut shown = 0;
    provider_callback_marshal_window(window, 0, CALL_ARGUMENTS as u64)?;
    for (index, argument) in arguments.iter().enumerate() {
        let passed = call[index];
        match *argument {
            Argument::Plain => {}
            _ if passed == 0 => {}
            Argument::Cell(bytes) => {
                let mut value = [0u8; 8];
                let cell = window.component_base + index as u64 * 8;
                if !ndis.read(passed, &mut value[..usize::from(bytes)])
                    || !driver.write(cell, &value)
                {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                cells[index] = (passed, bytes);
                call[index] = cell;
            }
            // No routine takes two.
            Argument::Object(shape) => {
                shown = hosted_instance_pool_alloc(driver_inst, SHOWN_OBJECT_BYTES)
                    .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
                if let Err(refusal) =
                    carry(shape, &ndis, passed, &driver, shown, SHOWN_OBJECT_BYTES)
                {
                    hosted_instance_pool_free(driver_inst, shown);
                    return Err(status(refusal));
                }
                call[index] = shown;
            }
        }
    }
    let device = current_hosted_device_dispatch_binding(miniport.driver)
        .map(|binding| binding.device_id);
    let [a0, a1, a2, a3, a4] = call;
    let mut call_stack = [0; PROVIDER_CALLBACK_STACK_QWORDS];
    if arguments.len() == CALL_ARGUMENTS {
        call_stack[0] = a4;
    }
    with_tail(dispatch, |dispatch| dispatch_dependent_provider_callback(
        dispatch, record, driver_inst, exec_code_va, [a0, a1, a2, a3], call_stack,
    ), move |_dispatch, result| {
        if shown != 0 && has_returned(miniport.driver) {
            hosted_instance_pool_free(driver_inst, shown);
        }
        let result = result?;
        for (index, &(passed, bytes)) in cells.iter().enumerate() {
            let mut value = [0u8; 8];
            let value = &mut value[..usize::from(bytes)];
            if bytes != 0
                && (!driver.read(window.component_base + index as u64 * 8, value)
                    || !ndis.write(passed, value))
            {
                return Err(STATUS_INVALID_PARAMETER);
            }
        }
        let ended = match handler {
            Some(DriverHandler::Initialize) => result as u32 as i32 != STATUS_SUCCESS,
            Some(DriverHandler::Halt) => true,
            _ => false,
        };
        if let Some(device) = device.filter(|_| ended) {
            hosted_ndis6_lists::halted(miniport, device);
            contexts().forget_device(miniport, ContextKind::Adapter, device);
        }
        Ok(result)
    })
}

/// `ndis.sys` called a routine of the driver, and the driver could not take the call.
pub(super) unsafe fn undelivered(
    record: HostedProviderCallbackRecord,
    window_source: HostedProviderMarshalWindowSource,
    ndis_inst: DriverInstance,
    context: u64,
    argument: u64,
    error: i32,
) {
    if record.callback_kind == HOSTED_PROVIDER_CALLBACK_KIND_NDIS6_MINIPORT
        && record.callback_offset == DriverHandler::SendNetBufferLists.offset()
    {
        let miniport =
            Miniport { ndis: record.provider_instance, driver: record.dependent_instance };
        let ndis = Memory {
            windows: window_source.source_windows(), ..Memory::of(miniport.ndis, ndis_inst)
        };
        hosted_ndis6_lists::send_undelivered(miniport, ndis, context, argument, error);
    }
}

/// `MiniportOidRequest`. The driver may keep the request and complete it later, from anywhere.
unsafe fn service_oid_request(
    dispatch: &mut HostedProviderCallbackDispatcher<'_>,
    miniport: Miniport,
    ndis: Memory,
    record: HostedProviderCallbackRecord,
    driver_inst: DriverInstance,
    exec_code_va: u64,
    context: u64,
    request: u64,
) -> Result<u64, i32> {
    let driver = Memory::of(miniport.driver, driver_inst);
    let bytes = oid_request_bytes(&ndis, request).map_err(status)?;
    {
        let _durable = crate::allocator::enter_durable();
        lent_requests().try_reserve(1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    }
    let block = hosted_instance_pool_alloc(driver_inst, bytes)
        .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    if let Err(refusal) = carry_oid_request(&ndis, request, &driver, block, bytes) {
        hosted_instance_pool_free(driver_inst, block);
        return Err(status(refusal));
    }
    lent_requests().push(LentRequest { miniport, ndis, request, driver_inst, block });
    with_tail(dispatch, |dispatch| dispatch_dependent_provider_callback(
        dispatch, record, driver_inst, exec_code_va, [context, block, 0, 0],
        [0; PROVIDER_CALLBACK_STACK_QWORDS],
    ), move |_dispatch, result| {
        let kept = matches!(result, Ok(value) if value as u32 == NDIS_STATUS_PENDING);
        if kept || !has_returned(miniport.driver) {
            return result;
        }
        match LentRequest::take(miniport, block) {
            Some(lent) => lent.finish().and(result),
            None => result,
        }
    })
}
