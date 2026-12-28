//! How one hosted IRP dispatch (`run_irp_with_bank`) exchanges its canonical request with the
//! root: input and initial output in, the component packet's ledger binding, and the visible
//! output back out.
//!
//! The dispatch itself (FILE_OBJECT, buffers, MDLs, the driver call and its completion) does not
//! depend on how those exchanges travel. Today they travel over the component's primary pump
//! ([`PrimaryPumpIrpTransport`]), whose labels are each a wall for an IRQ lane.

use super::*;

/// The source-IRP ledger's binding of a component packet to its canonical dispatch.
#[derive(Clone, Copy)]
pub(super) struct PacketBinding {
    pub ticket: u64,
    pub generation: u64,
}

/// The exchanges a hosted IRP dispatch makes with the root for one canonical request.
pub(super) trait IrpTransport {
    /// Copies the request's `len` input bytes into `dst`. False means the input was not
    /// delivered, and the dispatch fails before driver entry.
    unsafe fn pull_input(&self, irp_id: u64, dst: u64, len: u64) -> bool;
    /// Copies the request's `len` initial output bytes into `dst`, with the same contract.
    unsafe fn pull_output(&self, irp_id: u64, dst: u64, len: u64) -> bool;
    /// Binds the component packet `irp` to the active canonical dispatch and the exact
    /// pending-node generation, before any driver code can forward it. A refusal returns the
    /// root's status. A malformed answer is a provider bugcheck, never a refusal.
    unsafe fn bind_packet(&self, owner_node: u64, irp_id: u64, irp: u64) -> Result<PacketBinding, i32>;
    /// A refused binding whose pre-entry state could not be unwound.
    unsafe fn packet_binding_violation(&self, irp: u64, detail: u64) -> !;
    /// Publishes `len` bytes of the request's visible output from `src`. False means the output
    /// was not published.
    unsafe fn push_output(&self, irp_id: u64, src: u64, len: u64) -> bool;
}

/// The component's primary pump: each exchange is a Call on the primary channel, unless its bytes
/// travel with the request or the answer ([`hosted_small_payloads`]).
pub(super) struct PrimaryPumpIrpTransport;

impl IrpTransport for PrimaryPumpIrpTransport {
    unsafe fn pull_input(&self, irp_id: u64, dst: u64, len: u64) -> bool {
        hosted_small_payloads::take_input(hosted_lane_window::component_window(), dst, len)
            || pull_request_bytes(FSD_SERVICE_PULL_IRP_INPUT_LABEL, irp_id, dst, len)
    }

    unsafe fn pull_output(&self, irp_id: u64, dst: u64, len: u64) -> bool {
        hosted_small_payloads::take_seed(hosted_lane_window::component_window(), dst, len)
            || pull_request_bytes(FSD_SERVICE_PULL_IRP_OUTPUT_LABEL, irp_id, dst, len)
    }

    unsafe fn bind_packet(&self, owner_node: u64, irp_id: u64, irp: u64) -> Result<PacketBinding, i32> {
        let (words, status, ticket, generation, _) = call_on4_raw(
            (FSD_SERVICE_SOURCE_IRP_LABEL << 12) | 4,
            6,
            owner_node,
            irp_id,
            irp,
        );
        if words != 3 {
            self.packet_binding_violation(irp, status);
        }
        if status as u32 as i32 != STATUS_SUCCESS {
            return Err(status as u32 as i32);
        }
        if ticket == 0 || generation == 0 {
            self.packet_binding_violation(irp, ticket);
        }
        Ok(PacketBinding { ticket, generation })
    }

    unsafe fn packet_binding_violation(&self, irp: u64, detail: u64) -> ! {
        crate::provider_bugcheck::report(0xc4, [FSD_SERVICE_SOURCE_IRP_LABEL, 6, irp, detail])
    }

    unsafe fn push_output(&self, irp_id: u64, src: u64, len: u64) -> bool {
        pool_push_request_bytes(irp_id, src, len)
    }
}

/// One target IRQ lane's root-staged pool ranges. The root owns both exact physical pins across
/// this dispatch; the worker only copies between those ranges and its newly built IRP packet.
pub(super) struct LaneIrpTransport {
    pub(super) transfer: nt_hosted_runtime::HostedIrqIrpBankTransfer,
}

impl IrpTransport for LaneIrpTransport {
    unsafe fn pull_input(&self, irp_id: u64, dst: u64, len: u64) -> bool {
        if irp_id != self.transfer.irp_id || dst == 0 || len != self.transfer.input_len {
            return false;
        }
        let Ok(len) = usize::try_from(len) else { return false };
        core::ptr::copy(self.transfer.input_address as *const u8, dst as *mut u8, len);
        true
    }

    unsafe fn pull_output(&self, irp_id: u64, dst: u64, len: u64) -> bool {
        if irp_id != self.transfer.irp_id || dst == 0 || len != self.transfer.output_len {
            return false;
        }
        let Ok(len) = usize::try_from(len) else { return false };
        core::ptr::copy(self.transfer.output_address as *const u8, dst as *mut u8, len);
        true
    }

    unsafe fn bind_packet(&self, owner_node: u64, irp_id: u64, irp: u64) -> Result<PacketBinding, i32> {
        if owner_node == 0 || irp_id != self.transfer.irp_id || irp == 0 {
            self.packet_binding_violation(irp, irp_id);
        }
        let Some(result) = hosted_irq_lane_request(
            nt_hosted_runtime::HostedIrqServiceKind::BindProjectedIrp,
            FSD_SERVICE_SOURCE_IRP_LABEL,
            &[owner_node, irp_id, irp],
        ) else {
            self.packet_binding_violation(irp, owner_node);
        };
        match nt_hosted_runtime::HostedIrqProjectedBindReply::decode(result) {
            nt_hosted_runtime::HostedIrqProjectedBindReply::Refused(status) => Err(status),
            nt_hosted_runtime::HostedIrqProjectedBindReply::Bound { ticket, generation } => {
                Ok(PacketBinding { ticket, generation })
            }
            nt_hosted_runtime::HostedIrqProjectedBindReply::Malformed => {
                self.packet_binding_violation(irp, result.value_count as u64)
            }
        }
    }

    unsafe fn packet_binding_violation(&self, irp: u64, detail: u64) -> ! {
        crate::provider_bugcheck::report(0xc4, [FSD_SERVICE_SOURCE_IRP_LABEL, 31, irp, detail])
    }

    unsafe fn push_output(&self, irp_id: u64, src: u64, len: u64) -> bool {
        if irp_id != self.transfer.irp_id || src == 0 || len > self.transfer.output_len {
            return false;
        }
        let Ok(len) = usize::try_from(len) else { return false };
        core::ptr::copy(src as *const u8, self.transfer.output_address as *mut u8, len);
        true
    }
}

/// Pulls `len` bytes in ARG-window chunks through `service_label` op 3.
unsafe fn pull_request_bytes(service_label: u64, transfer_id: u64, dst: u64, len: u64) -> bool {
    let arg = hosted_lane_window::component_arg();
    let mut offset = 0u64;
    while offset < len {
        let chunk = (len - offset).min(FSD_ARG_BYTES);
        let (_, status, _, _, _) =
            call_on4((service_label << 12) | 3, transfer_id, offset, chunk, 0);
        if status as u32 as i32 != STATUS_SUCCESS {
            return false;
        }
        let mut index = 0u64;
        while index < chunk {
            let byte = read_volatile((arg + index) as *const u8);
            write_volatile((dst + offset + index) as *mut u8, byte);
            index += 1;
        }
        offset += chunk;
    }
    true
}
