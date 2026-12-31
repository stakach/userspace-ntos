//! Hosted ZwFsControlFile, ZwDeviceIoControlFile and typed File/Thread waits over canonical retained objects.

use nt_hosted_runtime::CompletionStep;
use super::*;
use crate::provider_file_handles::with_file_completion;
use crate::service_sec_image::with_provider_process_manager;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use nt_io_manager::retained_file_query_progress::RetainedFileQueryProgress as Progress;
use nt_process::native_handle::{NativeHandleCaller, NativeObjectReference, NativeThreadProcessReference, PsHandleType};

const HEADER_BYTES: usize = 32;
const STATUS_CANCELLED_LOCAL: u32 = 0xc000_0120;
const STATUS_TIMEOUT_LOCAL: u32 = 0x0000_0102;
const STATUS_NOT_SUPPORTED_LOCAL: u32 = 0xc000_00bb;
const SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;

/// What the fourth word of a request says it is.
const FILE_SYSTEM_REQUEST: u64 = 0;
const DEVICE_REQUEST: u64 = 1;

const CODE_OFF: u64 = 0;
const INPUT_LEN_OFF: u64 = 4;
const OUTPUT_LEN_OFF: u64 = 8;
const COMPLETED_OFF: u64 = 12;
const STATUS_OFF: u64 = 16;
const COPIED_OFF: u64 = 20;
const INFORMATION_OFF: u64 = 24;

struct FileWork {
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
    caller: NativeHandleCaller,
    actor: NativeThreadProcessReference,
    file: super::hosted_file_capture::Capture,
    instance: DriverInstance,
    domain: nt_io_manager::HostedTransportIdentity,
    channel: crate::spawn_hosts::PumpChannel,
    component_packet: u64,
    packet_length: u64,
    major: u8,
    control_code: u32,
    input: Vec<u8>,
    output: Vec<u8>,
    entered: bool,
    pending_irp: Option<IrpId>,
    terminal: Option<(u32, u64)>,
    copied: usize,
    cancelled_after_entry: bool,
    reply_entered: bool,
    #[cfg(feature = "mup-provider-kernel-only")]
    fixture_registration_handle: Option<u64>,
}

static mut WORK: Vec<Option<FileWork>> = Vec::new();
static mut EXECUTING: Vec<usize> = Vec::new();
static CURSOR: AtomicU64 = AtomicU64::new(0);

fn control_access(granted: u32, code: u32) -> bool {
    let required = nt_io_abi::ioctl::access(code);
    (required & nt_io_abi::ioctl::FILE_READ_ACCESS == 0
        || granted & (0x0000_0001 | 0x8000_0000 | 0x1000_0000) != 0)
        && (required & nt_io_abi::ioctl::FILE_WRITE_ACCESS == 0
            || granted & (0x0000_0002 | 0x0000_0004 | 0x4000_0000 | 0x1000_0000) != 0)
}

fn lookup_file(
    caller: NativeHandleCaller,
    handle: u64,
    code: Option<u32>,
) -> Result<(u64, u64, u32, NativeThreadProcessReference), u32> {
    unsafe { with_provider_process_manager(|pm| {
        pm.validate_native_handle_caller(caller)?;
        let (file, device) = pm.lookup_native_routed_file_handle(caller, handle, 0)?;
        let target = pm.inspect_native_close_target(caller, handle)?;
        if target.object() != (nt_process::HandleObject::RoutedFile {
            file_id: file, device_id: device,
        }) {
            return Err(STATUS_INVALID_HANDLE as u32);
        }
        let granted = target.information().granted_access.ok_or(STATUS_INVALID_HANDLE as u32)?;
        if code.is_some_and(|code| !control_access(granted, code)) {
            return Err(STATUS_ACCESS_DENIED as u32);
        }
        if code.is_none() && granted & (SYNCHRONIZE_ACCESS | 0x1000_0000) == 0 {
            return Err(STATUS_ACCESS_DENIED as u32);
        }
        let actor = pm.reference_native_requestor(caller)?;
        Ok((file, device, granted, actor))
    }) }
}

fn capture_packet(
    instance: DriverInstance,
    component_packet: u64,
    packet_length: u64,
) -> Result<(u32, Vec<u8>, Vec<u8>), u32> {
    let total = usize::try_from(packet_length).map_err(|_| STATUS_INVALID_BUFFER_SIZE as u32)?;
    if total < HEADER_BYTES || packet_length >= FSD_POOL_FRAMES * 0x1000 {
        return Err(STATUS_INVALID_BUFFER_SIZE as u32);
    }
    let exec = unsafe {
        hosted_instance_pool_allocation_exec_if_live(instance, component_packet, packet_length)
    }.ok_or(STATUS_INVALID_PARAMETER as u32)?;
    let code = unsafe { read_unaligned((exec + CODE_OFF) as *const u32) };
    let input_len = unsafe { read_unaligned((exec + INPUT_LEN_OFF) as *const u32) } as usize;
    let output_len = unsafe { read_unaligned((exec + OUTPUT_LEN_OFF) as *const u32) } as usize;
    if HEADER_BYTES.checked_add(input_len).and_then(|n| n.checked_add(output_len)) != Some(total) {
        return Err(STATUS_INVALID_BUFFER_SIZE as u32);
    }
    let mut input = Vec::new();
    input.try_reserve_exact(input_len).map_err(|_| STATUS_INSUFFICIENT_RESOURCES as u32)?;
    unsafe {
        input.extend_from_slice(core::slice::from_raw_parts((exec + HEADER_BYTES as u64) as *const u8, input_len));
    }
    let mut output = Vec::new();
    output.try_reserve_exact(output_len).map_err(|_| STATUS_INSUFFICIENT_RESOURCES as u32)?;
    output.resize(output_len, 0);
    Ok((code, input, output))
}

/// A provider's pointers are copied only from its exact live pool allocation. The root resolves
/// the handle in the authenticated actor's table and retains that File before dispatch.
pub(crate) unsafe fn submit(
    channel: &crate::spawn_hosts::PumpChannel,
    component_packet: u64,
    packet_length: u64,
    handle: u64,
    request: u64,
    active_reply_cap: u64,
) -> Option<i32> {
    let _durable = crate::allocator::enter_durable();
    let major = match request {
        FILE_SYSTEM_REQUEST => major::IRP_MJ_FILE_SYSTEM_CONTROL,
        DEVICE_REQUEST => major::IRP_MJ_DEVICE_CONTROL,
        _ => return Some(STATUS_INVALID_PARAMETER),
    };
    let (_instance_index, instance) = match instance_for_pump_channel(channel, active_reply_cap) {
        Some(instance) => instance,
        None => return Some(STATUS_ACCESS_DENIED),
    };
    let caller = match crate::provider_registry_caller::resolve(channel) {
        Ok(caller) => caller,
        Err(status) => return Some(status as i32),
    };
    let (code, input, output) = match capture_packet(instance, component_packet, packet_length) {
        Ok(packet) => packet,
        Err(status) => return Some(status as i32),
    };
    let route = match runtime::channel_route(channel) {
        Ok(Some(route)) => route,
        _ => return Some(STATUS_INVALID_HANDLE),
    };
    let dispatch = match runtime::dispatch(route) {
        Ok(dispatch) => dispatch,
        _ => return Some(STATUS_INVALID_HANDLE),
    };
    let reply = match runtime::current_reply(route) {
        Ok(reply) => reply,
        _ => return Some(STATUS_INVALID_HANDLE),
    };
    let (file_id, device_id, grant, mut actor) = match lookup_file(caller, handle, Some(code)) {
        Ok(file) => file,
        Err(status) => return Some(status as i32),
    };
    let file = match super::hosted_file_capture::capture(file_id, device_id, grant) {
        Ok(file) => file,
        Err(status) => {
            with_provider_process_manager(|pm| actor.release(pm))
                .expect("unadmitted hosted FSCTL actor");
            return Some(status as i32);
        }
    };
    let slot = (&*core::ptr::addr_of!(WORK)).iter().enumerate().find_map(|(i, row)| {
        (row.is_none() && !(&*core::ptr::addr_of!(EXECUTING)).contains(&i)).then_some(i)
    });
    if slot.is_none() && (&mut *core::ptr::addr_of_mut!(WORK)).try_reserve(1).is_err() {
        with_provider_process_manager(|pm| actor.release(pm))
            .expect("unadmitted hosted FSCTL actor");
        return Some(STATUS_INSUFFICIENT_RESOURCES);
    }
    let token = match runtime::next_service_wait_token() {
        Ok(token) => token,
        Err(_) => {
            with_provider_process_manager(|pm| actor.release(pm))
                .expect("unadmitted hosted FSCTL actor");
            return Some(STATUS_INSUFFICIENT_RESOURCES);
        }
    };
    #[cfg(feature = "mup-provider-kernel-only")]
    let fixture_registration_handle = {
        static RECEIPTS: AtomicU64 = AtomicU64::new(0);
        // FSCTL_MUP_REGISTER_PROVIDER: CTL_CODE(0x10, 1, METHOD_BUFFERED, FILE_ANY_ACCESS).
        (code == 0x0010_0004 && RECEIPTS.fetch_add(1, Ordering::Relaxed) < 8)
            .then_some(handle)
    };
    let work = FileWork {
        route, dispatch, reply, token, caller, actor, file, instance,
        domain: nt_io_manager::HostedTransportIdentity {
            domain: channel.physical_domain.expect("authenticated hosted FSCTL domain"),
            endpoint: channel.fault_ep, vspace: channel.pml4, shared: channel.shared_va,
        },
        channel: *channel,
        component_packet, packet_length, major, control_code: code, input, output,
        entered: false, pending_irp: None, terminal: None, copied: 0,
        cancelled_after_entry: false, reply_entered: false,
        #[cfg(feature = "mup-provider-kernel-only")]
        fixture_registration_handle,
    };
    let index = if let Some(index) = slot {
        (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
        index
    } else {
        let rows = &mut *core::ptr::addr_of_mut!(WORK);
        rows.push(Some(work));
        rows.len() - 1
    };
    if runtime::park_retained_service(route, token).is_err() {
        let mut work = (&mut *core::ptr::addr_of_mut!(WORK))[index].take().expect("unparked FSCTL work");
        with_provider_process_manager(|pm| work.actor.release(pm))
            .expect("unparked FSCTL actor");
        return Some(STATUS_INSUFFICIENT_RESOURCES);
    }
    #[cfg(feature = "mup-provider-kernel-only")]
    if let Some(handle) = fixture_registration_handle {
        crate::serial_records::print_exact_line(format_args!(
            "[native-mup-registration-park] handle=0x{handle:016x} code=0x{code:08x} file={file_id} token={token} route={} epoch={} reply={reply}",
            route.badge(), dispatch.epoch(),
        ));
    }
    None
}

impl FileWork {
    fn cancelled(&self) -> bool {
        unsafe { runtime::retained_service_cancelled(self.route, self.dispatch, self.reply, self.token) }
    }

    unsafe fn ready_for_nested_step(&self) -> bool {
        let completion_ready = |irp: IrpId| unsafe { nested_file_irp_completion_ready_exact(irp.raw()) };
        let progress = if self.cancelled() {
            Progress::Cancellation {
                request_pending: self.pending_irp.is_some() && !self.cancelled_after_entry,
                completion_ready: self.pending_irp.is_none_or(completion_ready),
            }
        } else if self.reply_entered {
            Progress::AwaitingReply {
                acknowledged: runtime::retained_service_reply_acknowledged(
                    self.route, self.dispatch, self.reply, self.token,
                ).unwrap_or(false),
                delivery_pending: false,
            }
        } else if !self.entered {
            Progress::AwaitingDispatch {
                provider_ready: hosted_kernel_file_transport::provider_dispatch_ready(self.file.device_id()),
            }
        } else if self.terminal.is_some() {
            Progress::Terminal { publication_ready: true }
        } else {
            Progress::AwaitingCompletion {
                completion_ready: self.pending_irp.is_some_and(completion_ready),
            }
        };
        progress.ready_for_nested_step()
    }

    /// What one step can change. A step that leaves it as it was made no progress.
    fn stage(&self) -> (bool, Option<IrpId>, Option<(u32, u64)>, bool, bool) {
        (self.entered, self.pending_irp, self.terminal, self.cancelled_after_entry, self.reply_entered)
    }

    unsafe fn release(&mut self) {
        with_provider_process_manager(|pm| self.actor.release(pm))
            .expect("hosted FSCTL actor identity");
    }

    /// ACK the terminal IRP once. `false` is a still-running ACK: retry it on a later turn,
    /// before any other effect of this step.
    unsafe fn acknowledge_irp(&mut self, context: &str) -> bool {
        let Some(irp) = self.pending_irp else { return true; };
        match crate::completion_retry::step(acknowledge_completed_irp(irp.raw())) {
            CompletionStep::Done(()) => {
                self.pending_irp = None;
                true
            }
            CompletionStep::Retry => false,
            CompletionStep::Failed(status) => panic!("{context}: status {status:#x}"),
        }
    }

    unsafe fn finish_cancelled(&mut self) -> bool {
        if !self.acknowledge_irp("cancelled terminal FSCTL ACK") { return false; }
        runtime::acknowledge_retained_service_cancellation(
            self.route, self.dispatch, self.reply, self.token,
        ).expect("sealed hosted FSCTL cancellation");
        self.release();
        true
    }

    unsafe fn advance(&mut self) -> bool {
        if self.reply_entered {
            let acked = runtime::reconcile_retained_service_reply(
                self.route, self.dispatch, self.reply, self.token,
            ).expect("hosted FSCTL Reply identity");
            if !acked {
                if self.cancelled() { return self.finish_cancelled(); }
                return false;
            }
            if !self.acknowledge_irp("hosted FSCTL backend ACK") { return false; }
            runtime::retire_stopped_acknowledged_retained_service(
                self.route, self.dispatch, self.reply, self.token,
            ).expect("hosted FSCTL Reply retirement");
            self.release();
            #[cfg(feature = "mup-provider-kernel-only")]
            if let (Some(handle), Some((status, information))) =
                (self.fixture_registration_handle, self.terminal)
            {
                // The exact returned Reply and any pending backend IRP have
                // both acknowledged; the semantic owner has been retired.
                crate::serial_records::print_exact_line(format_args!(
                    "[native-mup-registration-ack] handle=0x{handle:016x} code=0x{:08x} file={} token={} route={} epoch={} reply={} status=0x{status:08x} info={information}",
                    self.control_code, self.file.file_id(), self.token,
                    self.route.badge(), self.dispatch.epoch(), self.reply,
                ));
            }
            return true;
        }
        if !self.entered {
            if self.cancelled() { return self.finish_cancelled(); }
            if let Err(status) = with_provider_process_manager(|pm| self.actor.validate(pm)) {
                self.entered = true;
                self.terminal = Some((status, 0));
            } else {
                with_file_completion(|completion| completion.set_signaled(self.file.file_id(), false))
                    .expect("live hosted FSCTL File signal");
                self.entered = true;
                match dispatch_hosted_file_irp_result_exact(
                    self.file.file_id(), self.major as u64,
                    self.control_code as u64, self.caller, &self.input, &mut self.output, 0,
                ) {
                    Ok((_, _, Some(irp), _)) => self.pending_irp = Some(irp),
                    Ok((status, info, None, _)) => {
                        self.copied = if nt_io_completion::file_io_status_copies_output(status as u32) {
                            nt_io_manager::completion_output_transfer_len(info, self.output.len() as u64) as usize
                        } else { 0 };
                        self.terminal = Some((status as u32, info));
                    }
                    Err(status) => self.terminal = Some((status, 0)),
                }
            }
            return false;
        }
        if self.terminal.is_none() {
            if self.cancelled() && !self.cancelled_after_entry {
                self.cancelled_after_entry = true;
                if let Some(irp) = self.pending_irp { let _ = cancel_irp_if_pending(irp.raw()); }
            }
            let Some(irp) = self.pending_irp else { return false; };
            let Some(completion) = completed_irp_exact(irp.raw()) else { return false; };
            if completion.file_id != self.file.file_id()
                || completion.requestor_tid != u64::from(self.caller.original_thread().thread_id())
                || completion.major != self.major
            {
                panic!("hosted FSCTL terminal identity mismatch");
            }
            let transfer = if nt_io_completion::file_io_status_copies_output(completion.status)
                && !self.cancelled()
            {
                nt_io_manager::completion_output_transfer_len(
                    completion.information, self.output.len() as u64,
                ) as usize
            } else { 0 };
            if transfer != 0 {
                match crate::completion_retry::step(
                    copy_completed_irp_output_exact(irp.raw(), 0, &mut self.output[..transfer]),
                ) {
                    CompletionStep::Done(bytes) if bytes == transfer => self.copied = bytes,
                    // A refused copy, or one still running, is retried; a copy left behind by
                    // cancellation is dropped once it returns, before the IRP's ACK.
                    _ => return false,
                }
            }
            self.terminal = Some((completion.status, completion.information));
        }
        if self.cancelled() { return self.finish_cancelled(); }
        let (status, information) = self.terminal.expect("hosted FSCTL terminal");
        let Some(live) = hosted_kernel_file_transport::live_instance(
            &self.channel, self.domain, self.instance, self.route, self.dispatch, self.reply,
        ) else { return false; };
        let Some(exec) = hosted_instance_pool_allocation_exec_if_live(
            live, self.component_packet, self.packet_length,
        ) else { return false; };
        let out_offset = HEADER_BYTES + self.input.len();
        core::ptr::copy_nonoverlapping(
            self.output.as_ptr(), (exec + out_offset as u64) as *mut u8, self.output.len(),
        );
        write_unaligned((exec + STATUS_OFF) as *mut u32, status);
        write_unaligned((exec + COPIED_OFF) as *mut u32, self.copied as u32);
        write_unaligned((exec + INFORMATION_OFF) as *mut u64, information);
        write_unaligned((exec + COMPLETED_OFF) as *mut u32, 1);
        with_file_completion(|completion| completion.set_signaled(self.file.file_id(), true))
            .expect("terminal hosted FSCTL File signal");
        self.reply_entered = true;
        let _ = runtime::wake_service(
            self.route, self.dispatch, self.reply, self.token, status as i32,
        );
        false
    }
}

/// Drive one retained row. A nested pass takes only a row that can advance without a new event.
unsafe fn redrive_one(nested_ready_only: bool) -> bool {
    let _durable = crate::allocator::enter_durable();
    let count = (&*core::ptr::addr_of!(WORK)).len();
    if count == 0 { return false; }
    let start = CURSOR.load(Ordering::Relaxed) as usize % count;
    let Some((index, mut work)) = (0..count).find_map(|step| {
        let index = (start + step) % count;
        if (&*core::ptr::addr_of!(EXECUTING)).contains(&index) { return None; }
        if nested_ready_only && !(&*core::ptr::addr_of!(WORK))[index]
            .as_ref().is_some_and(|work| work.ready_for_nested_step()) { return None; }
        (&mut *core::ptr::addr_of_mut!(WORK))[index].take().map(|work| (index, work))
    }) else { return false; };
    if (&mut *core::ptr::addr_of_mut!(EXECUTING)).try_reserve(1).is_err() {
        (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work);
        return false;
    }
    (&mut *core::ptr::addr_of_mut!(EXECUTING)).push(index);
    CURSOR.store(index as u64 + 1, Ordering::Relaxed);
    let before = work.stage();
    let done = work.advance();
    let progressed = done || before != work.stage();
    if !done { (&mut *core::ptr::addr_of_mut!(WORK))[index] = Some(work); }
    assert_eq!((&mut *core::ptr::addr_of_mut!(EXECUTING)).pop(), Some(index));
    progressed
}

pub(crate) unsafe fn redrive() {
    let _ = redrive_one(false);
}

pub(super) unsafe fn nested_work_ready() -> bool {
    (&*core::ptr::addr_of!(WORK)).iter().enumerate().any(|(index, row)| {
        !(&*core::ptr::addr_of!(EXECUTING)).contains(&index)
            && row.as_ref().is_some_and(|work| work.ready_for_nested_step())
    })
}

pub(super) unsafe fn redrive_nested_ready() -> bool {
    redrive_one(true)
}

pub(super) extern "win64" fn s_zw_fs_control_file(
    file_handle: u64,
    event: u64,
    apc_routine: u64,
    apc_context: u64,
    io_status_block: u64,
    control_code: u32,
    input_buffer: u64,
    input_length: u32,
    output_buffer: u64,
    output_length: u32,
) -> i32 {
    control_file(FILE_SYSTEM_REQUEST, file_handle, event, apc_routine, apc_context,
        io_status_block, control_code, input_buffer, input_length, output_buffer, output_length)
}

pub(super) extern "win64" fn s_zw_device_io_control_file(
    file_handle: u64,
    event: u64,
    apc_routine: u64,
    apc_context: u64,
    io_status_block: u64,
    control_code: u32,
    input_buffer: u64,
    input_length: u32,
    output_buffer: u64,
    output_length: u32,
) -> i32 {
    if output_length != 0
        && nt_io_abi::ioctl::method(control_code) == nt_io_abi::ioctl::METHOD_IN_DIRECT
    {
        // The device would read the output buffer, and only the input is sent.
        return STATUS_NOT_SUPPORTED_LOCAL as i32;
    }
    control_file(DEVICE_REQUEST, file_handle, event, apc_routine, apc_context,
        io_status_block, control_code, input_buffer, input_length, output_buffer, output_length)
}

fn control_file(
    request: u64,
    file_handle: u64,
    event: u64,
    apc_routine: u64,
    apc_context: u64,
    io_status_block: u64,
    control_code: u32,
    input_buffer: u64,
    input_length: u32,
    output_buffer: u64,
    output_length: u32,
) -> i32 {
    if io_status_block == 0 || event != 0 || apc_routine != 0 || apc_context != 0 {
        return STATUS_NOT_SUPPORTED_LOCAL as i32;
    }
    if (input_length != 0 && input_buffer == 0) || (output_length != 0 && output_buffer == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    let total = match HEADER_BYTES.checked_add(input_length as usize)
        .and_then(|n| n.checked_add(output_length as usize)) {
        Some(total) if (total as u64) < FSD_POOL_FRAMES * 0x1000 => total,
        _ => return STATUS_INVALID_BUFFER_SIZE as i32,
    };
    let packet = unsafe { pool_alloc(total as u64) };
    if packet == 0 { return STATUS_INSUFFICIENT_RESOURCES; }
    unsafe {
        write_unaligned((packet + CODE_OFF) as *mut u32, control_code);
        write_unaligned((packet + INPUT_LEN_OFF) as *mut u32, input_length);
        write_unaligned((packet + OUTPUT_LEN_OFF) as *mut u32, output_length);
        write_unaligned((packet + COMPLETED_OFF) as *mut u32, 0);
        write_unaligned((packet + COPIED_OFF) as *mut u32, 0);
        if input_length != 0 {
            core::ptr::copy_nonoverlapping(
                input_buffer as *const u8, (packet + HEADER_BYTES as u64) as *mut u8,
                input_length as usize,
            );
        }
    }
    let (label, status, _, _, _) = unsafe { call_on4(
        (FSD_SERVICE_ZW_FS_CONTROL_FILE_LABEL << 12) | 4,
        packet, total as u64, file_handle, request,
    ) };
    let final_status = if label == 0 {
        let complete = unsafe { read_unaligned((packet + COMPLETED_OFF) as *const u32) };
        if complete == 1 {
            let status = unsafe { read_unaligned((packet + STATUS_OFF) as *const u32) };
            let copied = unsafe { read_unaligned((packet + COPIED_OFF) as *const u32) };
            let info = unsafe { read_unaligned((packet + INFORMATION_OFF) as *const u64) };
            if copied > output_length {
                STATUS_INVALID_BUFFER_SIZE as i32
            } else {
                unsafe {
                    if copied != 0 {
                        core::ptr::copy_nonoverlapping(
                            (packet + HEADER_BYTES as u64 + input_length as u64) as *const u8,
                            output_buffer as *mut u8, copied as usize,
                        );
                    }
                    write_unaligned(io_status_block as *mut u32, status);
                    write_unaligned((io_status_block + 8) as *mut u64, info);
                }
                status as i32
            }
        } else { status as u32 as i32 }
    } else { STATUS_INVALID_PARAMETER };
    unsafe { pool_free(packet) };
    final_status
}

enum WaitTarget {
    File(super::hosted_file_capture::Capture),
    Thread(NativeObjectReference),
}

fn release_wait_owners(
    pm: &mut nt_process::ProcessManager,
    actor: &mut NativeThreadProcessReference,
    target: &mut WaitTarget,
) -> Result<(), u32> {
    if let WaitTarget::Thread(reference) = target {
        // Preflight the actor before changing the second pointer count. Both
        // references prevent reclaim/reactivation of their exact generations.
        actor.validate(pm)?;
        reference.release(pm)?;
    }
    actor.release(pm)
}

unsafe fn lookup_wait_target(
    caller: NativeHandleCaller,
    handle: u64,
) -> Result<(WaitTarget, NativeThreadProcessReference), u32> {
    match lookup_file(caller, handle, None) {
        Ok((file_id, device_id, grant, mut actor)) => {
            match super::hosted_file_capture::capture(file_id, device_id, grant) {
                Ok(file) => Ok((WaitTarget::File(file), actor)),
                Err(status) => {
                    with_provider_process_manager(|pm| actor.release(pm))
                        .expect("unadmitted hosted File wait actor");
                    Err(status)
                }
            }
        }
        Err(status) if status == nt_process::native_handle::STATUS_OBJECT_TYPE_MISMATCH => {
            // Preserve the File lookup's refusal for other object types and pseudo
            // handles. Admit only a visible canonical native Thread table entry.
            with_provider_process_manager(|pm| {
                if !matches!(pm.inspect_native_close_target(caller, handle),
                    Ok(target) if matches!(target.object(), nt_process::HandleObject::Thread(_)))
                {
                    return Err(status);
                }
                let mut actor = pm.reference_native_requestor(caller)?;
                match pm.reference_native_ps_handle(
                    caller, handle, Some(PsHandleType::Thread), SYNCHRONIZE_ACCESS,
                ) {
                    Ok(reference) => Ok((WaitTarget::Thread(reference), actor)),
                    Err(status) => {
                        actor.release(pm).expect("unadmitted hosted Thread wait actor");
                        Err(status)
                    }
                }
            })
        }
        Err(status) => Err(status),
    }
}

struct WaitWork {
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
    actor: NativeThreadProcessReference,
    target: WaitTarget,
    deadline: nt_kernel_exec::Deadline,
    selected_status: Option<i32>,
    retry_at_100ns: Option<u64>,
    reply_entered: bool,
    #[cfg(feature = "mup-provider-kernel-only")]
    fixture_receipt: bool,
}

// A certified refusal can retry at an ordinary root maintenance opportunity.
const WAIT_REPLY_RETRY_100NS: u64 = 1_000_000;
static mut WAITS: Vec<Option<WaitWork>> = Vec::new();
static mut WAIT_EXECUTING: Vec<usize> = Vec::new();
static WAIT_CURSOR: AtomicU64 = AtomicU64::new(0);

pub(crate) unsafe fn submit_wait(
    channel: &crate::spawn_hosts::PumpChannel,
    handle: u64,
    timeout_code: u64,
    timeout_arg: u64,
    active_reply_cap: u64,
) -> Option<i32> {
    let _durable = crate::allocator::enter_durable();
    if instance_for_pump_channel(channel, active_reply_cap).is_none() {
        return Some(STATUS_ACCESS_DENIED);
    }
    let caller = match crate::provider_registry_caller::resolve(channel) {
        Ok(caller) => caller,
        Err(status) => return Some(status as i32),
    };
    let route = match runtime::channel_route(channel) {
        Ok(Some(route)) => route,
        _ => return Some(STATUS_INVALID_HANDLE),
    };
    let dispatch = match runtime::dispatch(route) {
        Ok(dispatch) => dispatch,
        _ => return Some(STATUS_INVALID_HANDLE),
    };
    let reply = match runtime::current_reply(route) {
        Ok(reply) => reply,
        _ => return Some(STATUS_INVALID_HANDLE),
    };
    let (mut target, mut actor) = match lookup_wait_target(caller, handle) {
        Ok(owned) => owned,
        Err(status) => return Some(status as i32),
    };
    let deadline = match timeout_code {
        0 => nt_kernel_exec::Deadline::Infinite,
        1 => nt_kernel_exec::Deadline::from_nt_timeout(Some(0), crate::nt_time_snapshot()),
        2 => nt_kernel_exec::Deadline::from_nt_timeout(Some(timeout_arg as i64), crate::nt_time_snapshot()),
        _ => {
            with_provider_process_manager(|pm| release_wait_owners(pm, &mut actor, &mut target))
                .expect("invalid hosted wait owners");
            return Some(STATUS_INVALID_PARAMETER);
        }
    };
    if let WaitTarget::Thread(reference) = &target {
        let signaled = with_provider_process_manager(|pm| {
            reference.thread_wait_signaled(pm)
        });
        let status = match signaled {
            Ok(true) => Some(STATUS_SUCCESS),
            Ok(false) if deadline.is_due(crate::nt_time_snapshot()) => Some(STATUS_TIMEOUT_LOCAL as i32),
            Ok(false) => None,
            Err(status) => Some(status as i32),
        };
        if let Some(status) = status {
            with_provider_process_manager(|pm| release_wait_owners(pm, &mut actor, &mut target))
                .expect("immediate hosted Thread wait owners");
            return Some(status);
        }
    }
    let slot = (&*core::ptr::addr_of!(WAITS)).iter().enumerate().find_map(|(i, row)| {
        (row.is_none() && !(&*core::ptr::addr_of!(WAIT_EXECUTING)).contains(&i)).then_some(i)
    });
    if slot.is_none() && (&mut *core::ptr::addr_of_mut!(WAITS)).try_reserve(1).is_err() {
        with_provider_process_manager(|pm| release_wait_owners(pm, &mut actor, &mut target))
            .expect("unadmitted hosted wait owners");
        return Some(STATUS_INSUFFICIENT_RESOURCES);
    }
    let token = match runtime::next_service_wait_token() {
        Ok(token) => token,
        Err(_) => {
            with_provider_process_manager(|pm| release_wait_owners(pm, &mut actor, &mut target))
                .expect("unadmitted hosted wait owners");
            return Some(STATUS_INSUFFICIENT_RESOURCES);
        }
    };
    // Kernel-only fixture proof. Capture the exact typed wait and admit at
    // most sixteen rows, including their later semantic ACK retirement.
    #[cfg(feature = "mup-provider-kernel-only")]
    let fixture_identity = {
        static RECEIPTS: AtomicU64 = AtomicU64::new(0);
        if let WaitTarget::Thread(reference) = &target {
            if timeout_code == 2 && RECEIPTS.fetch_add(1, Ordering::Relaxed) < 16 {
                with_provider_process_manager(|pm| {
                    let entry = pm.inspect_native_close_target(caller, handle)?;
                    let nt_process::HandleObject::Thread(tid) = reference.object() else {
                        return Err(nt_process::STATUS_INVALID_HANDLE);
                    };
                    if entry.object() != reference.object() {
                        return Err(nt_process::STATUS_INVALID_HANDLE);
                    }
                    let lifetime = pm.thread_lifetime(tid).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
                    Ok((entry.table_owner(), lifetime))
                }).ok()
            } else { None }
        } else { None }
    };
    #[cfg(feature = "mup-provider-kernel-only")]
    let fixture_receipt = fixture_identity.is_some();
    let work = WaitWork {
        route, dispatch, reply, token, actor, target, deadline,
        selected_status: None, retry_at_100ns: None, reply_entered: false,
        #[cfg(feature = "mup-provider-kernel-only")]
        fixture_receipt,
    };
    let index = if let Some(index) = slot {
        (&mut *core::ptr::addr_of_mut!(WAITS))[index] = Some(work);
        index
    } else {
        let rows = &mut *core::ptr::addr_of_mut!(WAITS);
        rows.push(Some(work));
        rows.len() - 1
    };
    if runtime::park_retained_service(route, token).is_err() {
        let mut work = (&mut *core::ptr::addr_of_mut!(WAITS))[index].take().expect("unparked hosted wait");
        with_provider_process_manager(|pm| release_wait_owners(pm, &mut work.actor, &mut work.target))
            .expect("unparked hosted wait owners");
        return Some(STATUS_INSUFFICIENT_RESOURCES);
    }
    #[cfg(feature = "mup-provider-kernel-only")]
    if let Some((table, lifetime)) = fixture_identity {
        let original = caller.original_thread();
        crate::serial_records::print_exact_line(format_args!(
            "[native-thread-wait-park] handle=0x{handle:016x} token={token} route={} epoch={} reply={reply} timeout={} table={table} caller-pid={} caller-tid={} caller-gen={} target-pid={} target-tid={} target-gen={}",
            route.badge(), dispatch.epoch(), timeout_arg as i64,
            original.process_id(), original.thread_id(), original.generation(),
            lifetime.process_id(), lifetime.thread_id(), lifetime.generation(),
        ));
    }
    None
}

enum WaitAdvance {
    Pending,
    Acknowledged,
    Finished,
}

impl WaitWork {
    fn next_deadline(&self, now: nt_time::TimeSnapshot) -> Option<u64> {
        if self.reply_entered { return None; }
        if self.selected_status.is_some() { return self.retry_at_100ns; }
        let target = self.deadline.monotonic_target(now)?;
        // An overdue absolute comparator projects to now, which would republish
        // the same due owner at each receive. Preserve its actual ordered target.
        Some(if self.deadline.is_due(now) {
            self.deadline.ordering_key(now).clamp(0, u64::MAX as i128) as u64
        } else { target })
    }

    /// Whether the object satisfies the wait, its time has passed, or it can no longer be observed.
    unsafe fn observed_status(&self) -> Option<i32> {
        let signaled = match &self.target {
            WaitTarget::File(file) =>
                with_file_completion(|completion| completion.is_signaled(file.file_id())),
            WaitTarget::Thread(reference) =>
                with_provider_process_manager(|pm| reference.thread_wait_signaled(pm)),
        };
        match signaled {
            Ok(true) => Some(STATUS_SUCCESS),
            Ok(false) if self.deadline.is_due(crate::nt_time_snapshot()) => Some(STATUS_TIMEOUT_LOCAL as i32),
            Ok(false) => None,
            Err(status) => Some(status as i32),
        }
    }

    unsafe fn retry_due(&self) -> bool {
        self.retry_at_100ns.is_some_and(|deadline| crate::monotonic_time_100ns() >= deadline)
            && matches!(runtime::parked_service_wait_identity(self.route, self.dispatch),
                Ok(Some((reply, token))) if (reply, token) == (self.reply, self.token))
    }

    unsafe fn advance(&mut self) -> WaitAdvance {
        let cancelled = runtime::retained_service_cancelled(
            self.route, self.dispatch, self.reply, self.token,
        );
        if self.reply_entered {
            let acked = runtime::reconcile_retained_service_reply(
                self.route, self.dispatch, self.reply, self.token,
            ).expect("hosted wait Reply identity");
            if !acked {
                if !cancelled { return WaitAdvance::Pending; }
                runtime::acknowledge_retained_service_cancellation(
                    self.route, self.dispatch, self.reply, self.token,
                ).expect("sealed hosted wait cancellation");
            } else {
                runtime::retire_stopped_acknowledged_retained_service(
                    self.route, self.dispatch, self.reply, self.token,
                ).expect("hosted wait Reply retirement");
                #[cfg(feature = "mup-provider-kernel-only")]
                if self.fixture_receipt {
                    // Reconciliation and exact semantic retirement proved the
                    // actual ACK; a refused or uncertain send cannot emit it.
                    if let Some(status) = self.selected_status {
                        crate::serial_records::print_exact_line(format_args!(
                            "[native-thread-wait-ack] token={} route={} epoch={} reply={} status=0x{:08x}",
                            self.token, self.route.badge(), self.dispatch.epoch(), self.reply, status as u32,
                        ));
                    }
                }
            }
            with_provider_process_manager(|pm| release_wait_owners(pm, &mut self.actor, &mut self.target))
                .expect("hosted wait owner identity");
            return WaitAdvance::Finished;
        }
        if cancelled {
            runtime::acknowledge_retained_service_cancellation(
                self.route, self.dispatch, self.reply, self.token,
            ).expect("sealed hosted wait cancellation");
            with_provider_process_manager(|pm| release_wait_owners(pm, &mut self.actor, &mut self.target))
                .expect("hosted wait owner identity");
            return WaitAdvance::Finished;
        }
        let status = if let Some(status) = self.selected_status {
            // Preserve the selected terminal result. A Parked observation alone
            // certifies no entry, not that this source is currently admissible.
            if !self.retry_due() { return WaitAdvance::Pending; }
            status
        } else {
            let Some(status) = self.observed_status() else { return WaitAdvance::Pending; };
            self.selected_status = Some(status);
            status
        };
        self.retry_at_100ns = None;
        self.reply_entered = true;
        if runtime::wake_service(self.route, self.dispatch, self.reply, self.token, status).is_ok() {
            return WaitAdvance::Acknowledged;
        }
        if matches!(runtime::retained_service_reply_not_entered(
                self.route, self.dispatch, self.reply, self.token,
            ), Ok(true))
        {
            self.reply_entered = false;
            // An overflowing clock cannot supply a later retry opportunity.
            self.retry_at_100ns = crate::monotonic_time_100ns().checked_add(WAIT_REPLY_RETRY_100NS);
        }
        WaitAdvance::Pending
    }
}

impl WaitWork {
    unsafe fn ready_for_nested_step(&self) -> bool {
        if runtime::retained_service_cancelled(self.route, self.dispatch, self.reply, self.token) {
            return true;
        }
        if self.reply_entered {
            return runtime::retained_service_reply_acknowledged(
                self.route, self.dispatch, self.reply, self.token,
            ).unwrap_or(false);
        }
        if self.selected_status.is_some() { self.retry_due() } else { self.observed_status().is_some() }
    }
}

/// Drive a single row after selection, without lending its committed or retained
/// state to a different caller while its native Reply may enter.
unsafe fn drive_wait_at(index: usize, ordinary: bool) -> WaitAdvance {
    if (&*core::ptr::addr_of!(WAIT_EXECUTING)).contains(&index) {
        return WaitAdvance::Pending;
    }
    let Some(mut work) = (&mut *core::ptr::addr_of_mut!(WAITS))[index].take() else {
        return WaitAdvance::Pending;
    };
    if (&mut *core::ptr::addr_of_mut!(WAIT_EXECUTING)).try_reserve(1).is_err() {
        (&mut *core::ptr::addr_of_mut!(WAITS))[index] = Some(work);
        return WaitAdvance::Pending;
    }
    (&mut *core::ptr::addr_of_mut!(WAIT_EXECUTING)).push(index);
    if ordinary {
        WAIT_CURSOR.store(index as u64 + 1, Ordering::Relaxed);
    }
    let advance = work.advance();
    if !matches!(advance, WaitAdvance::Finished) {
        (&mut *core::ptr::addr_of_mut!(WAITS))[index] = Some(work);
    }
    assert_eq!((&mut *core::ptr::addr_of_mut!(WAIT_EXECUTING)).pop(), Some(index));
    advance
}

pub(crate) unsafe fn redrive_waits() {
    let _durable = crate::allocator::enter_durable();
    let count = (&*core::ptr::addr_of!(WAITS)).len();
    if count == 0 { return; }
    let start = WAIT_CURSOR.load(Ordering::Relaxed) as usize % count;
    let Some(index) = (0..count).find_map(|step| {
        let index = (start + step) % count;
        if (&*core::ptr::addr_of!(WAIT_EXECUTING)).contains(&index) { return None; }
        (&*core::ptr::addr_of!(WAITS))[index].is_some().then_some(index)
    }) else { return; };
    let _ = drive_wait_at(index, true);
}

unsafe fn next_nested_wait() -> Option<usize> {
    (&*core::ptr::addr_of!(WAITS)).iter().enumerate().find_map(|(index, row)| {
        (!(&*core::ptr::addr_of!(WAIT_EXECUTING)).contains(&index)
            && row.as_ref().is_some_and(|wait| wait.ready_for_nested_step())).then_some(index)
    })
}

pub(super) unsafe fn nested_wait_ready() -> bool { next_nested_wait().is_some() }

/// A selected wait always leaves its ready state: it enters its Reply, arms a retry or retires.
pub(super) unsafe fn redrive_nested_waits() -> bool {
    let _durable = crate::allocator::enter_durable();
    let Some(index) = next_nested_wait() else { return false; };
    let _ = drive_wait_at(index, false);
    next_nested_wait() != Some(index)
}

/// Presence of a saved local Zw row distinguishes a candidate from another
/// service kind. It grants no wake or retained-receive authority.
pub(crate) unsafe fn has_wait_owner(wait: crate::win32k_glue::ServiceWaitYield) -> bool {
    (&*core::ptr::addr_of!(WAITS)).iter().filter_map(Option::as_ref).any(|row|
        (row.route, row.dispatch, row.reply, row.token)
            == (wait.route, wait.dispatch, wait.reply, wait.token))
}

/// The unique local semantic owner, independent of whether its Reply entered.
unsafe fn wait_index_for_exact_key(wait: crate::win32k_glue::ServiceWaitYield) -> Option<usize> {
    let rows = &*core::ptr::addr_of!(WAITS);
    let mut matches = rows.iter().enumerate().filter_map(|(index, row)| {
        let row = row.as_ref()?;
        ((row.route, row.dispatch, row.reply, row.token)
            == (wait.route, wait.dispatch, wait.reply, wait.token)).then_some(index)
    });
    let index = matches.next()?;
    if matches.next().is_some()
        || (&*core::ptr::addr_of!(WAIT_EXECUTING)).contains(&index)
    {
        return None;
    }
    Some(index)
}

/// The exact local owner can retain its File's root receive after ACK or
/// uncertain entry. It cannot deliver a second Reply through this proof.
pub(crate) unsafe fn retains_wait_for_owner(wait: crate::win32k_glue::ServiceWaitYield) -> bool {
    runtime::retained_service_wait_current_exact(
        wait.route, wait.dispatch, wait.reply, wait.token).ok() == Some(true)
        && wait_index_for_exact_key(wait).is_some()
}

/// A held receive may return to its exact owner for a retained successor or
/// the first observable late ACK. Neither observation permits another send.
pub(super) unsafe fn wait_receive_ready_for_owner(
    wait: crate::win32k_glue::ServiceWaitYield,
) -> Result<bool, ()> {
    if !runtime::retained_service_wait_current_exact(
        wait.route, wait.dispatch, wait.reply, wait.token).map_err(|_| ())?
    {
        return Err(());
    }
    let index = wait_index_for_exact_key(wait).ok_or(())?;
    if runtime::running_lane().is_some() { return Ok(false); }
    if runtime::service_wait_resume_ready_exact(
        wait.route, wait.dispatch, wait.reply, wait.token).map_err(|_| ())?
    {
        return Ok(true);
    }
    if !(&*core::ptr::addr_of!(WAITS))[index].as_ref().is_some_and(|row| row.reply_entered)
        || runtime::acknowledged_service_wait_identity(wait.route, wait.dispatch)
            .map_err(|_| ())?.is_some()
    {
        return Ok(false);
    }
    use nt_component_suspension::NestedRetainedReplyPhase as Phase;
    Ok(runtime::retained_service_reply_owned_phase(
        wait.route, wait.dispatch, wait.reply, wait.token).map_err(|_| ())?
        == Phase::Acknowledged)
}

/// Reconcile an entered Reply only when its actual stored ACK has become
/// observable. Keep the local semantic row and its actor/File ownership until
/// the normal retirement pass; no scoped receive may send this Reply again.
pub(crate) unsafe fn reconcile_wait_for_owner(wait: crate::win32k_glue::ServiceWaitYield) -> u64 {
    let Some(index) = wait_index_for_exact_key(wait) else { return 0; };
    if !(&*core::ptr::addr_of!(WAITS))[index].as_ref().is_some_and(|row| row.reply_entered)
        || runtime::retained_service_wait_current_exact(
            wait.route, wait.dispatch, wait.reply, wait.token).ok() != Some(true)
        || runtime::retained_service_reply_not_entered(
            wait.route, wait.dispatch, wait.reply, wait.token).ok() != Some(false)
        || !matches!(runtime::acknowledged_service_wait_identity(wait.route, wait.dispatch), Ok(None))
    {
        return 0;
    }
    if runtime::reconcile_retained_service_reply(
        wait.route, wait.dispatch, wait.reply, wait.token).ok() != Some(true)
    {
        return 0;
    }
    u64::from(runtime::acknowledged_service_wait_identity(wait.route, wait.dispatch).ok().flatten()
        == Some((wait.reply, wait.token)))
}

/// A unique unentered WaitWork whose canonical parked token is still live.
unsafe fn wait_index_for_owner(wait: crate::win32k_glue::ServiceWaitYield) -> Option<usize> {
    if runtime::parked_service_wait_identity(wait.route, wait.dispatch).ok().flatten()
        != Some((wait.reply, wait.token))
    {
        return None;
    }
    let index = wait_index_for_exact_key(wait)?;
    (!(&*core::ptr::addr_of!(WAITS))[index].as_ref()?.reply_entered).then_some(index)
}

/// An independently authenticated held receive can wake only its own WaitWork.
/// The canonical parked token must still be exact; a foreign or entered row
/// remains with its existing semantic retirement owner.
pub(crate) unsafe fn redrive_wait_for_owner(
    wait: crate::win32k_glue::ServiceWaitYield,
) -> u64 {
    let _durable = crate::allocator::enter_durable();
    let Some(index) = wait_index_for_owner(wait) else { return 0; };
    u64::from(matches!(drive_wait_at(index, false),
        WaitAdvance::Acknowledged | WaitAdvance::Finished))
}

/// The earliest finite target among exactly parked waits, with that wait's token. Every pass a
/// timer can wake, nested or ordinary and before or after the handler exists, redrives them.
pub(crate) unsafe fn next_wait_timer(now: nt_time::TimeSnapshot) -> Option<(u64, u64)> {
    (&*core::ptr::addr_of!(WAITS)).iter().flatten()
        .filter(|wait| matches!(runtime::parked_service_wait_identity(wait.route, wait.dispatch),
            Ok(Some((reply, token))) if (reply, token) == (wait.reply, wait.token)))
        .filter_map(|wait| wait.next_deadline(now).map(|deadline| (deadline, wait.token)))
        .min()
}

/// The selected held wait's finite target. No Reply, projection or retirement
/// is authorized by reading a deadline.
pub(crate) unsafe fn wait_deadline_for_owner(
    wait: crate::win32k_glue::ServiceWaitYield,
    now: nt_time::TimeSnapshot,
) -> Option<u64> {
    let index = wait_index_for_owner(wait)?;
    (&*core::ptr::addr_of!(WAITS))[index].as_ref()?.next_deadline(now)
}

pub(super) extern "win64" fn s_zw_wait_for_single_object(
    handle: u64,
    alertable: u8,
    timeout: u64,
) -> i32 {
    if alertable != 0 { return STATUS_NOT_SUPPORTED_LOCAL as i32; }
    let (timeout_code, timeout_arg) = unsafe { hosted_wait_timeout_payload(timeout) };
    let (label, status, _, _, _) = unsafe { call_on4(
        (FSD_SERVICE_ZW_WAIT_FILE_LABEL << 12) | 4,
        handle, timeout_code, timeout_arg, 0,
    ) };
    if label == 0 { status as u32 as i32 } else { STATUS_INVALID_PARAMETER }
}
