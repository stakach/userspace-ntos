//! More spare Replies for the shared ingress when all are in use (#1222).
//!
//! Each lane and each waiting caller keeps one Reply. The root needs a spare for every Call it
//! receives, so it makes sure of one before the receive: afterwards the Call is already here.

use super::NativeSharedIngress;
use nt_component_suspension::{ComponentIngress, ComponentSuspensionLanes, IngressResourceError};

/// Replies created at a time.
const GROWTH: usize = 16;

impl NativeSharedIngress {
    /// Whether the pool has a spare Reply, after it grew if it had none.
    pub(super) unsafe fn ensure_spare_reply<C, R, T>(
        &mut self,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        probe_tcb: u64,
    ) -> bool {
        if !self.replacements.as_ref().is_some_and(|pool| pool.is_empty()) {
            return self.replacements.is_some();
        }
        let _durable = crate::allocator::enter_durable();
        let _saved = crate::ipc_message::SavedMessageBuffer::capture();
        let mut added = 0;
        while added < GROWTH && self.add_spare_reply(lanes, probe_tcb) {
            added += 1;
        }
        let capacity = self.replacements.as_ref().map_or(0, |pool| pool.capacity());
        crate::print_str(b"[ingress-reply-pool] grew by=");
        crate::print_u64(added as u64);
        crate::print_str(b" capacity=");
        crate::print_u64(capacity as u64);
        crate::print_str(b"\n");
        added != 0
    }

    unsafe fn add_spare_reply<C, R, T>(
        &mut self,
        lanes: &ComponentSuspensionLanes<C, R, T>,
        probe_tcb: u64,
    ) -> bool {
        let (Some(pool), Some(resources), Some(receiver)) =
            (self.replacements.as_mut(), self.resources.as_mut(), self.receiver.as_ref())
        else {
            return false;
        };
        if self.pending_reply.is_some() || pool.reserve_growth().is_err() {
            return false;
        }
        let Some(slot) = crate::try_alloc_slot() else {
            return false;
        };
        match resources.add_reply(slot, |slot| {
            match crate::untyped_retype_r(crate::CAP_INIT_UNTYPED, crate::OBJ_REPLY, 0, 1, slot) {
                0 => Ok(()),
                status => Err(status),
            }
        }) {
            Ok(()) => {}
            Err(IngressResourceError::Invoke(status)) => {
                self.creation_error = Some(status);
                return false;
            }
            Err(_) => {
                crate::recycle_deleted_root_slot(slot);
                return false;
            }
        }
        let Ok(reply) = ComponentIngress::new(receiver.endpoint(), slot) else {
            return false;
        };
        self.pending_reply = Some(reply);
        pool.grow(&mut self.pending_reply, receiver, lanes, |reply| {
            crate::spawn_hosts::query_component_reply_binding(probe_tcb, reply)
        })
        .is_ok()
    }
}
