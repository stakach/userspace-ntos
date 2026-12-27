//! A TDI request that one hosted driver passes to a transport's device.
//!
//! Everything its parameters point to, and the data its MDL describes, goes to the transport as
//! one block. The transport uses the block in place, and the answer is taken from it.

use super::hosted_file_forward_source::{
    CaptureError, FileIrpSource, SourceFile, SourceFileIrp,
};
use super::hosted_file_forward_work::Forwards;
use super::hosted_forward_projection::{ForwardProjection, ForwardRequest, ForwardSource};
use super::hosted_source_pool_memory::{SourceDriverMemory, SourcePoolMemory};
use super::*;
use nt_io_manager::{
    detached_file_irp::{ExternalFileIrpDispatchPolicy, ExternalFileIrpRequest},
    irp_request_flags::IrpRequestFlags,
    tdi_image,
    tdi_request::{self, Data, SenderMemory, TdiError, TdiRequest},
    IoParameters, StackFlags, TdiParameters,
};

pub(super) struct CapturedSourceTdi {
    irp: SourceFileIrp,
    instance_index: usize,
    contents: Contents,
}

struct Contents {
    request: TdiRequest,
    /// The address and length that the source's MDL describes.
    data: (u64, u32),
    image: Vec<u8>,
}

static mut FORWARDS: Forwards<CapturedSourceTdi> = Forwards::new();

/// The first requests of a boot, and then fewer: `minor/status/information/data length`.
fn trace(stage: &[u8], irp: u64, minor: u8, status: u32, information: u64, length: u32) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count > 128 && !count.is_power_of_two() {
        return;
    }
    print_str(b"[tdi-forward] ");
    print_str(stage);
    print_str(b" n/irp/minor/status/information/length=");
    print_u64(count);
    print_str(b"/");
    print_hex_u64(irp);
    print_str(b"/");
    print_u64(u64::from(minor));
    print_str(b"/");
    print_hex(status);
    print_str(b"/");
    print_u64(information);
    print_str(b"/");
    print_u64(u64::from(length));
    print_str(b"\n");
}

impl From<TdiError> for CaptureError {
    fn from(error: TdiError) -> Self {
        match error {
            TdiError::Unsupported => Self::InvalidTarget,
            TdiError::Unreadable | TdiError::Length => Self::InvalidSourceBuffer,
            TdiError::InsufficientResources => Self::InsufficientResources,
        }
    }
}

/// The buffer of a request. A request without an MDL has an empty one.
fn described_data(memory: &SourceDriverMemory, mdl: u64) -> Result<(u64, u32), CaptureError> {
    if mdl == 0 {
        return Ok((0, 0));
    }
    let mut bytes = [0; nt_mdl::MDL_SIZE];
    if !memory.read(mdl, &mut bytes) {
        return Err(CaptureError::InvalidSourceBuffer);
    }
    nt_mdl::described_buffer(&bytes).ok_or(CaptureError::UnsupportedBuffer)
}

fn contents(
    memory: &SourceDriverMemory,
    minor: u8,
    parameters: [u64; 4],
    mdl: u64,
) -> Result<Contents, CaptureError> {
    let mut words = [0; tdi_request::PARAMETERS_BYTES];
    for (bytes, word) in words.chunks_exact_mut(8).zip(parameters) {
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    let request = tdi_request::capture(minor, &words, memory)?;
    let data = match request.data() {
        Data::None => (0, 0),
        _ => described_data(memory, mdl)?,
    };
    let mut sent = Vec::new();
    if request.data() == Data::ToProvider && data.1 != 0 {
        sent.try_reserve_exact(data.1 as usize)
            .map_err(|_| CaptureError::InsufficientResources)?;
        sent.resize(data.1 as usize, 0);
        if !memory.read(data.0, &mut sent) {
            return Err(CaptureError::InvalidSourceBuffer);
        }
    }
    let image = tdi_image::build(&request, data.1 as usize, &sent)?;
    Ok(Contents { request, data, image })
}

impl FileIrpSource for CapturedSourceTdi {
    fn forwards() -> *mut Forwards<Self> {
        core::ptr::addr_of_mut!(FORWARDS)
    }
    fn irp(&self) -> &SourceFileIrp {
        &self.irp
    }
    fn irp_mut(&mut self) -> &mut SourceFileIrp {
        &mut self.irp
    }
    fn output_length(&self) -> u32 {
        self.contents.image.len() as u32
    }
    /// The answer can be anywhere in the block.
    fn returned_bytes(&self, _: u64) -> Option<usize> {
        Some(self.contents.image.len())
    }
    fn always_pends(&self) -> bool {
        tdi_request::always_pends(self.contents.request.minor())
    }
}

impl ForwardProjection for CapturedSourceTdi {
    const MAJOR: u8 = major::IRP_MJ_INTERNAL_DEVICE_CONTROL;
    type Error = CaptureError;
    type TargetInput = ();

    unsafe fn capture(
        source: ForwardSource,
        source_irp: u64,
        target_device: u64,
    ) -> Result<Self, CaptureError> {
        let instance_index = source.index();
        let mut minor = 0;
        let captured = SourceFileIrp::capture(
            source,
            source_irp,
            target_device,
            Self::MAJOR,
            SourceFile::InStackLocation,
            |pool: &SourcePoolMemory, irp, stack| {
                let memory = SourceDriverMemory::new(pool, instance_index);
                minor = stack.minor_function;
                contents(&memory, minor, stack.parameters, irp.mdl_address.0)
            },
        );
        match &captured {
            Ok((_, contents)) => trace(b"sent", source_irp, minor, 0, 0, contents.data.1),
            Err(error) => trace(b"refused", source_irp, minor, error.status() as u32, 0, 0),
        }
        captured.map(|(irp, contents)| Self { irp, instance_index, contents })
    }

    fn refusal_status(error: CaptureError) -> i32 {
        error.status()
    }

    fn target_request<'a>(&'a self, _: &'a (), requestor_tid: u64) -> ForwardRequest<'a> {
        let image_len = self.contents.image.len() as u32;
        ForwardRequest {
            request: ExternalFileIrpRequest {
                client: nt_types::ClientId(IO_MANAGER_COMPONENT_ID),
                device_id: self.irp.device_id(),
                file_id: Some(self.irp.file_id()),
                user_data: 0,
                requestor_tid,
                major: Self::MAJOR,
                parameters: IoParameters::Tdi(TdiParameters {
                    minor: self.contents.request.minor(),
                    image_len,
                }),
                stack_flags: StackFlags::from_bits_retain(self.irp.stack().flags),
                request_flags: IrpRequestFlags::NONE,
                initial_information: 0,
            },
            input: &self.contents.image,
            output_length: image_len as usize,
            policy: ExternalFileIrpDispatchPolicy::TdiAtDevice,
        }
    }

    unsafe fn publish(
        &self,
        status: u32,
        information: u64,
        output: &[u8],
    ) -> Result<(), CaptureError> {
        let Contents { request, data: (address, length), .. } = &self.contents;
        let source_irp = self.irp.source_irp_address();
        trace(b"done", source_irp, request.minor(), status, information, *length);
        self.irp.publish(status, information, |pool, _| {
            // A request that failed returns only its status.
            status >> 30 == 3
                || tdi_image::answer(request, *length as usize, information, output).is_ok_and(
                    |answer| {
                        let memory = SourceDriverMemory::new(pool, self.instance_index);
                        answer.deliver(request, *address, &memory)
                    },
                )
        })
    }
}
