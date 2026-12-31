//! The packets that ndis lends to a driver: to a miniport to send (#1268) or to fill (#1269), and
//! to a protocol to read what was received (#1444).
//!
//! The loan lasts from `MiniportSend` or `MiniportTransferData` until the miniport completes it,
//! either by returning something other than `PENDING` or through `NdisMSendComplete` or
//! `NdisMTransferDataComplete`. The shadow and the buffers made for it live exactly that long:
//! the packet's address is handed out again once the loan is over, and a shadow that outlived it
//! would describe the wrong packet.
//!
//! A protocol may hold a received packet past its `ReceivePacket` handler, which then says how
//! many times it is going to call `NdisReturnPackets`. It only reads the packet, so nothing of its
//! copy ever goes back: ndis counts the references in its own.

use super::*;

const NDIS_STATUS_PENDING: u32 = 0x103;

/// Lend `packet` to the miniport.
pub(super) unsafe fn lend(
    provider_instance: usize,
    provider_inst: DriverInstance,
    dependent_instance: usize,
    dependent_inst: DriverInstance,
    packet: u64,
) -> Result<HostedProviderNdisPacketShadow, i32> {
    // ndis cannot lend a packet that the miniport still owns, so this one is left over.
    if let Some((index, _)) = find_hosted_provider_ndis_packet_shadow_by_provider_for_dependent(
        provider_instance, dependent_instance, packet,
    ) {
        take_back(index);
    }
    construct_hosted_provider_ndis_packet_shadow_from_provider(
        provider_instance, provider_inst, dependent_instance, dependent_inst, packet,
        PacketBufferOwner::Packet,
    )
}

/// The miniport's handler has ended with `result`. The packet stays lent only while it is pending.
pub(super) unsafe fn call_returned(
    provider_instance: usize,
    provider_inst: DriverInstance,
    dependent_instance: usize,
    dependent_inst: DriverInstance,
    lent: HostedProviderNdisPacketShadow,
    result: Result<u64, i32>,
) -> Result<u64, i32> {
    if matches!(result, Ok(status) if status as u32 == NDIS_STATUS_PENDING) {
        return result;
    }
    // The miniport may have completed the packet before its call returned.
    let Some((index, shadow)) = find_hosted_provider_ndis_packet_shadow_by_dependent(
        provider_instance, dependent_instance, lent.dependent_component_va,
    ).filter(|(_, shadow)| shadow.provider_component_va == lent.provider_component_va)
    else { return result; };
    let synced = if result.is_ok() {
        sync_ndis_packet_shadow_to_provider(
            provider_instance, provider_inst, dependent_instance, dependent_inst, shadow, true)
    } else {
        Ok(())
    };
    // A miniport that stopped inside the call may still use the packet. Its teardown clears it.
    if instance(dependent_instance).is_some_and(|inst| inst.ready) {
        take_back(index);
    }
    synced.and(result)
}

/// The miniport gives `dependent_packet` back. ndis returns it to its protocol inside this call,
/// so the shadow ends before ndis is entered.
pub(super) unsafe fn complete(
    provider_instance: usize, dependent_instance: usize, dependent_packet: u64,
) {
    if let Some((index, _)) = find_hosted_provider_ndis_packet_shadow_by_dependent(
        provider_instance, dependent_instance, dependent_packet,
    ).filter(|(_, shadow)| !shadow.provider_component_owned_by_bridge) {
        take_back(index);
    }
}

/// None of the first `count` packets of the array was taken by the miniport.
pub(super) unsafe fn take_back_unsent(
    provider_instance: usize, dependent_instance: usize, provider_array_exec: u64, count: u64,
) {
    if !instance(dependent_instance).is_some_and(|inst| inst.ready) { return; }
    for index in 0..count {
        let packet = read_unaligned((provider_array_exec + index * 8) as *const u64);
        if let Some((record, _)) = find_hosted_provider_ndis_packet_shadow_by_provider_for_dependent(
            provider_instance, dependent_instance, packet,
        ) {
            take_back(record);
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Received {
    in_handler: bool,
    /// Returns still to come. Another thread of the protocol may return the packet before the
    /// handler has said that it keeps it.
    kept: i64,
}

/// ndis shows `packet` to a protocol.
pub(super) unsafe fn indicate(
    provider_instance: usize,
    provider_inst: DriverInstance,
    dependent_instance: usize,
    dependent_inst: DriverInstance,
    packet: u64,
) -> Result<HostedProviderNdisPacketShadow, i32> {
    let lent = lend(provider_instance, provider_inst, dependent_instance, dependent_inst, packet)?;
    let received = Some(Received { in_handler: true, kept: 0 });
    let (index, _) = find_hosted_provider_ndis_packet_shadow_by_dependent(
        provider_instance, dependent_instance, lent.dependent_component_va,
    ).ok_or(STATUS_DEVICE_NOT_READY)?;
    hosted_provider_ndis_packet_shadows_mut()[index].received = received;
    Ok(HostedProviderNdisPacketShadow { received, ..lent })
}

/// The protocol's handler has ended with the number of returns that will follow.
pub(super) unsafe fn indicated(
    provider_instance: usize,
    dependent_instance: usize,
    lent: HostedProviderNdisPacketShadow,
    result: Result<u64, i32>,
) {
    let Some((index, _)) = find_hosted_provider_ndis_packet_shadow_by_dependent(
        provider_instance, dependent_instance, lent.dependent_component_va,
    ).filter(|(_, shadow)| shadow.provider_component_va == lent.provider_component_va)
    else { return; };
    // A protocol that stopped inside the handler may still read it. Its teardown clears it.
    if result.is_err() && !instance(dependent_instance).is_some_and(|inst| inst.ready) { return; }
    count_returns(index, |received| {
        received.in_handler = false;
        received.kept += result.map_or(0, |kept| i64::from((kept as i32).max(0)));
    });
}

/// ndis's address of a packet that the protocol received.
pub(super) unsafe fn received_packet(
    provider_instance: usize, dependent_instance: usize, dependent_packet: u64,
) -> Option<u64> {
    find_hosted_provider_ndis_packet_shadow_by_dependent(
        provider_instance, dependent_instance, dependent_packet,
    ).filter(|(_, shadow)| shadow.received.is_some())
        .map(|(_, shadow)| shadow.provider_component_va)
}

/// The protocol gives back the packets of an array of ndis's addresses. ndis may hand them to
/// their miniport inside this call, so a loan that is over ends before ndis is entered.
pub(super) unsafe fn given_back(
    provider_instance: usize, dependent_instance: usize, provider_array_exec: u64, count: u64,
) {
    for index in 0..count {
        let packet = read_unaligned((provider_array_exec + index * 8) as *const u64);
        if let Some((record, _)) = find_hosted_provider_ndis_packet_shadow_by_provider_for_dependent(
            provider_instance, dependent_instance, packet,
        ) {
            count_returns(record, |received| received.kept -= 1);
        }
    }
}

unsafe fn count_returns(index: usize, change: impl FnOnce(&mut Received)) {
    let records = hosted_provider_ndis_packet_shadows_mut();
    let Some(received) = records.get_mut(index).and_then(|record| record.received.as_mut())
    else { return; };
    change(received);
    if !received.in_handler && received.kept <= 0 {
        take_back(index);
    }
}

/// The data of ndis's buffer `provider_mdl` when it lies in memory that a miniport shares with its
/// card. Neither ndis nor a protocol has that memory, only the miniport that made the buffer.
pub(super) unsafe fn card_data_exec_va(
    provider_instance: usize, provider_mdl: u64, data_component_va: u64, bytes: u64,
) -> Option<u64> {
    let miniport = hosted_provider_ndis_buffer_shadows()?.iter().find(|record| {
        record.present
            && record.construction_state == HostedProviderConstructionState::Published
            && record.provider_instance == provider_instance
            && record.provider_component_va == provider_mdl
            && record.provider_data_component_va == record.dependent_data_component_va
            && component_subrange_offset(
                record.provider_data_component_va, record.bytes, data_component_va, bytes).is_some()
    })?.dependent_instance;
    let inst = instance(miniport).filter(|inst| inst.ready)?;
    dma_common_subrange_exec_va(inst, data_component_va, bytes)
}

/// No lookup finds the record or its buffers from here on. If the driver's pool is busy, a record
/// keeps what it still owes, and the next MDL free releases the rest.
unsafe fn take_back(index: usize) {
    let records = hosted_provider_ndis_packet_shadows_mut();
    let Some(record) = records.get_mut(index) else { return; };
    for child in core::mem::replace(
        &mut record.construction_buffer_component_vas, [0; NDIS_PACKET_BUFFER_CHAIN_MAX as usize],
    ) {
        take_back_buffer(record, child);
    }
    record.construction_buffer_count = 0;
    record.construction_state = HostedProviderConstructionState::RollingBack;
    if release_hosted_provider_ndis_packet_shadow_record(record) {
        *record = HostedProviderNdisPacketShadow::empty();
    }
}

unsafe fn take_back_buffer(packet: &HostedProviderNdisPacketShadow, dependent_component_va: u64) {
    if dependent_component_va == 0 { return; }
    for record in hosted_provider_ndis_buffer_shadows_mut() {
        if !record.present || record.owner != packet.owner
            || record.provider_instance != packet.provider_instance
            || record.dependent_instance != packet.dependent_instance
            || record.dependent_component_va != dependent_component_va
            || record.construction_state != HostedProviderConstructionState::Published
        {
            continue;
        }
        record.construction_state = HostedProviderConstructionState::RollingBack;
        if release_hosted_provider_ndis_buffer_shadow_record(record) {
            *record = HostedProviderNdisBufferShadow::empty();
        }
        return;
    }
}
