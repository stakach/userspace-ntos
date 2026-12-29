//! #1389: a disk controller writes the sense data of a failed command itself, by DMA. Runs the
//! production provider module: the sense buffer it gives the driver lies in the controller's
//! grant, and what the controller wrote there comes back with the completed command.

#![allow(dead_code)]

use core::ptr::{read_unaligned, write_unaligned};
use nt_io_abi::IrpDispatchRequest;
use nt_io_manager::{HostedDomainId, HostedDomainIdentity, IrpId};
mod major {
    pub const IRP_MJ_INTERNAL_DEVICE_CONTROL: u8 = 0x0f;
}
use nt_io_manager::scsi_srb_transport::{ScsiSrbRoute, WDM_X64_LEGACY_SRB_SIZE};
use nt_io_manager::scsi_srb_wire::{decode_scsi_completion, encode_scsi_request};
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};

#[path = "../../../components/ntos-executive/src/hosted_scsi_srb_provider.rs"]
mod hosted_scsi_srb_provider;
use hosted_scsi_srb_provider::{capture_completion, prepare};

const STATUS_SUCCESS: i32 = 0;
const STATUS_INVALID_PARAMETER: i32 = nt_status::NtStatus::INVALID_PARAMETER.raw();
const STATUS_INVALID_DEVICE_REQUEST: i32 = nt_status::NtStatus::INVALID_DEVICE_REQUEST.raw();
const IO_DEVICE_ERROR: u32 = 0xc000_0185;
const FSD_SERVICE_DMA_ADAPTER_LABEL: u64 = 0x78b;
const HOSTED_DMA_SERVICE_QUERY_SCSI_RESERVATION: u64 = 13;
const HOSTED_DMA_SERVICE_OPERATION_SHIFT: u64 = 56;
const PDO: u64 = 0x1500;
const IRP: u64 = 0x7000;

thread_local! {
    static GRANT: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}

fn print_str(_: &[u8]) {}
fn print_u64(_: u64) {}
fn memory(bytes: usize) -> u64 {
    Box::leak(vec![0u64; bytes.div_ceil(8)].into_boxed_slice()).as_mut_ptr() as u64
}
unsafe fn pool_alloc_zeroed(bytes: u64) -> u64 { memory(bytes as usize) }
unsafe fn pool_free(_: u64) {}
unsafe fn component_pool_allocation_capacity(_: u64) -> Option<u64> { Some(0x1000) }
unsafe fn allocate_nonpaged_mdl(address: u64, _: u64) -> u64 {
    assert_eq!(address, GRANT.get().0);
    memory(0x40)
}
unsafe fn call_on5(_: u64, _: u64, _: u64, pdo: u64, _: u64, _: u64) -> (u64, u64, u64, u64, u64) {
    assert_eq!(pdo, PDO);
    let (address, length) = GRANT.get();
    (0, 0, address, length, 17)
}

fn route() -> ScsiSrbRoute {
    ScsiSrbRoute {
        pdo: nt_io_manager::DeviceId::new(4, 9),
        provider: HostedDomainIdentity { domain_id: HostedDomainId::new(3, 2), cookie: 77 },
        relation_generation: 5,
        provider_pdo: PDO,
    }
}

/// Send one command whose controller fails it, writing `sense` where the SRB says.
fn failing_command(data: &[u8], grant_length: u64, sense: [u8; 18]) -> (Vec<u8>, Vec<u8>) {
    let (route, irp) = (route(), IrpId::new(2, 3));
    let mut srb = [0u8; WDM_X64_LEGACY_SRB_SIZE];
    srb[..2].copy_from_slice(&(WDM_X64_LEGACY_SRB_SIZE as u16).to_le_bytes());
    srb[0x0a] = 6;
    srb[0x0b] = 18;
    srb[0x10..0x14].copy_from_slice(&(data.len() as u32).to_le_bytes());
    if !data.is_empty() { srb[0x18] = 0x40; }
    srb[0x20] = 0x80;
    let mut packet = encode_scsi_request(route, irp, &srb, data, &[0; 18]).unwrap();
    let grant = memory(grant_length as usize);
    GRANT.set((grant, grant_length));
    let length = packet.len() as u32;
    let request = IrpDispatchRequest {
        major: major::IRP_MJ_INTERNAL_DEVICE_CONTROL,
        _reserved0: nt_io_abi::IRP_DISPATCH_SCSI_SRB,
        target_domain_id: route.provider.domain_id.raw(),
        target_domain_cookie: route.provider.cookie,
        scsi_relation_generation: route.relation_generation,
        irp_id: irp.raw(),
        device_id: route.pdo.raw(),
        buffer_len: length, input_len: length, output_len: length,
        ..Default::default()
    };
    unsafe {
        let made = prepare(&request, PDO, packet.as_mut_ptr() as u64, IRP).ok().unwrap();
        let buffer = read_unaligned((made.srb + 0x20) as *const u64);
        assert!(buffer >= grant && buffer + 18 <= grant + grant_length,
            "the controller can only write to its own grant");
        core::ptr::copy_nonoverlapping(sense.as_ptr(), buffer as *mut u8, sense.len());
        write_unaligned((made.srb + 3) as *mut u8, 0x84);
        write_unaligned((made.srb + 4) as *mut u8, 2);
        assert!(capture_completion(route, irp, packet.as_mut_ptr() as u64, u64::from(length),
            made.srb, made.dma_receipt, IO_DEVICE_ERROR));
    }
    let completed = decode_scsi_completion(&packet, route, irp).unwrap();
    assert_eq!((completed.srb[3], completed.srb[4]), (0x84, 2));
    (completed.data.to_vec(), completed.sense.to_vec())
}

fn medium_changed() -> [u8; 18] {
    let mut sense = [0; 18];
    (sense[0], sense[2], sense[12]) = (0xf0, 6, 0x28);
    sense
}

#[test]
fn a_command_without_data_returns_the_sense_its_controller_wrote() {
    assert_eq!(failing_command(&[], 18, medium_changed()), (vec![], medium_changed().to_vec()));
}

#[test]
fn a_command_with_data_returns_both_parts() {
    let data = [0x5a; 20];
    assert_eq!(failing_command(&data, 50, medium_changed()),
        (data.to_vec(), medium_changed().to_vec()));
}

#[test]
fn a_reservation_covers_the_sense_bytes_and_the_driver_can_translate_them() {
    let dispatch = include_str!("../../../components/ntos-executive/src/hosted_file_dispatch.rs");
    let reserve = dispatch.split_once("fn reserve_scsi_data(").unwrap().1;
    let reserve = &reserve[..reserve.find("self.scsi_data = true;").unwrap()];
    assert!(reserve.contains("parameters.sense_length") && reserve.contains("extent.length()"));

    let launch = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let publish = launch.find("if !unsafe { publish_hosted_dma_window(target_index, mapping) }").unwrap();
    let lease = launch.find("match unsafe { retain_hosted_dma_adapter_lease(").unwrap();
    assert!(publish < lease, "a refused window must not leave a lease behind");
}
