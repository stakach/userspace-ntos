//! The SEH probe's record of one win32k fault, from its admission to the restore that ends it.

use core::ops::Range;

use super::{physical_key, stack, LaneDispatchIdentity, PeerRoute, PumpChannel};

/// An observation of one admitted physical win32k fault, retained with its SEH token. Select
/// only the fixture's invalid-address fault inside the admitted ProbeForWrite frame.
#[derive(Clone, Copy)]
pub(super) struct Win32kFaultReceipt {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    tcb: u64,
    reply: u64,
    badge: u64,
    rip: u64,
    address: u64,
    code: u32,
}

impl Win32kFaultReceipt {
    pub(super) fn select(
        source: stack::FaultSourceIdentity,
        probe_for_write: Range<u64>,
        reply: u64,
        badge: u64,
        rip: u64,
        address: u64,
        code: u32,
    ) -> Option<Self> {
        let stack::FaultSourceIdentity::Win32k { route, dispatch, tcb } = source else {
            return None;
        };
        if address != 0x8 || code != 0xc000_0005 || !probe_for_write.contains(&rip) {
            return None;
        }
        Some(Self { route, dispatch, tcb, reply, badge, rip, address, code })
    }

    /// Whether `reply` is what the faulted dispatch waits on now. Every receive binds another
    /// Reply, so it is never the fault's own once the handler has made a call.
    pub(super) fn exact(&self, channel: &PumpChannel, reply: u64, badge: u64) -> bool {
        channel.tcb == self.tcb
            && badge == self.badge
            && physical_key(channel, reply) == Some((self.route, self.dispatch))
    }

    pub(super) fn trace(&self, phase: &[u8], token: u64, context_va: Option<u64>) {
        let peer = self.route.identity();
        crate::print_str(b"[win32k-seh-probe] phase=");
        crate::print_str(phase);
        crate::print_str(b" token=");
        crate::print_u64(token);
        crate::print_str(b" domain/gen=");
        crate::print_u64(peer.domain);
        crate::print_str(b"/");
        crate::print_u64(peer.domain_generation);
        crate::print_str(b" lane/gen=");
        crate::print_u64(peer.lane.index as u64);
        crate::print_str(b"/");
        crate::print_u64(peer.lane.generation);
        crate::print_str(b" dispatch=");
        crate::print_u64(self.dispatch.epoch());
        crate::print_str(b" tcb=");
        crate::print_u64(self.tcb);
        crate::print_str(b" reply=");
        crate::print_u64(self.reply);
        crate::print_str(b" badge=");
        crate::print_u64(self.badge);
        crate::print_str(b" rip=");
        crate::print_hex_u64(self.rip);
        crate::print_str(b" address=");
        crate::print_hex_u64(self.address);
        crate::print_str(b" code=");
        crate::print_hex(self.code);
        if let Some(context_va) = context_va {
            crate::print_str(b" context=");
            crate::print_hex_u64(context_va);
        }
        crate::print_str(b"\n");
    }
}
