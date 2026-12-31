use super::*;
use nt_object_abi::ObReply;
use nt_object_client::{Backend, ObjectClient};
use nt_object_manager::ClientKind;
use nt_object_server::Server;
use nt_types::{AccessMask, AccessMode, ClientId, HandleValue, ObjAttrFlags, UnicodeString};

struct Direct<'a> { server: &'a mut Server, client: ClientId }

impl Backend for Direct<'_> {
    fn call(&mut self, op: u16, request: &[u8], response: &mut [u8]) -> ObReply {
        self.server.dispatch(self.client, op, request, response)
    }
}

impl DirectoryPort for ObjectClient<Direct<'_>> {
    type Handle = HandleValue;
    type Pending = ();

    fn create(&mut self, path: &[u16], access: u32, attributes: u32)
        -> PortCreate<Self::Handle, Self::Pending> {
        let name = UnicodeString::from_units(path);
        PortCreate::Completed(self.create_directory_handle(None, &name,
            AccessMask::from_bits_retain(access), ObjAttrFlags::from_bits_retain(attributes))
            .map(|result| CanonicalHandle { handle: result.handle, created: result.created })
            .map_err(|status| status.raw() as u32))
    }

    fn open(&mut self, path: &[u16], access: u32, attributes: u32)
        -> PortCreate<Self::Handle, Self::Pending> {
        let name = UnicodeString::from_units(path);
        PortCreate::Completed(self.open_directory_handle(None, &name,
            AccessMask::from_bits_retain(access), ObjAttrFlags::from_bits_retain(attributes))
            .map(|handle| CanonicalHandle { handle, created: false })
            .map_err(|status| status.raw() as u32))
    }

    fn poll_create(&mut self, _: &mut Self::Pending)
        -> Option<PortTerminal<CanonicalHandle<Self::Handle>>> {
        None
    }

    fn make_temporary(&mut self, handle: Self::Handle) -> PortEffect<Self::Pending> {
        PortEffect::Completed(ObjectClient::make_temporary(self, handle)
            .map_err(|status| status.raw() as u32))
    }

    fn make_permanent(&mut self, handle: Self::Handle) -> PortEffect<Self::Pending> {
        PortEffect::Completed(ObjectClient::make_permanent(self, handle)
            .map_err(|status| status.raw() as u32))
    }

    fn close(&mut self, handle: Self::Handle) -> PortEffect<Self::Pending> {
        PortEffect::Completed(self.close_handle(handle).map_err(|status| status.raw() as u32))
    }

    fn poll_effect(&mut self, _: &mut Self::Pending) -> Option<PortTerminal<()>> { None }
}

#[test]
fn native_directory_publication_must_make_device_child_visible_across_services() {
    let mut server = Server::new().unwrap();
    let cid = server.connect(ClientKind::ExecutiveService, AccessMode::KernelMode);
    let mut client = ObjectClient::new(Direct { server: &mut server, client: cid });
    let path: Vec<u16> = "\\Device\\Harddisk0".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, HandleValue, ()>::new();
    backing.reserve(7, DirectoryAction::Create, &path, AccessMask::GENERIC_ALL.bits(),
        (ObjAttrFlags::CASE_INSENSITIVE | ObjAttrFlags::PERMANENT).bits()).unwrap();
    assert_eq!(backing.publish(7, &mut client), Ok(Publication::Ready));
    backing.bind_local(7, 55).unwrap();
    client.create_device("\\Device\\Harddisk0\\DR0", 0x494f, 17, true).unwrap();
}

#[test]
fn open_if_shares_exact_backing_and_reaps_temporary_name_after_last_lease() {
    let mut server = Server::new().unwrap();
    let cid = server.connect(ClientKind::ExecutiveService, AccessMode::KernelMode);
    let mut client = ObjectClient::new(Direct { server: &mut server, client: cid });
    let path: Vec<u16> = "\\Device\\SharedDirectory".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, HandleValue, ()>::new();
    backing.reserve(9, DirectoryAction::Create, &path,
        (AccessMask::GENERIC_ALL | AccessMask::DELETE).bits(),
        (ObjAttrFlags::CASE_INSENSITIVE | ObjAttrFlags::PERMANENT).bits()).unwrap();
    assert_eq!(backing.publish(9, &mut client), Ok(Publication::Ready));
    let canonical = backing.bind_local(9, 123).unwrap();
    assert_eq!(backing.acquire_existing(123), Ok(canonical));
    assert_eq!(backing.lease_count(123), Some(2));
    assert_eq!(backing.make_temporary(123, &mut client), Ok(Publication::Ready));
    assert_eq!(backing.release_local(123, &mut client), Ok(Publication::Ready));
    assert_eq!(backing.lease_count(123), Some(1));
    assert!(client.lookup("\\Device\\SharedDirectory", true).is_ok());
    assert_eq!(backing.release_local(123, &mut client), Ok(Publication::Ready));
    assert!(backing.handle_for(123).is_none());
    assert!(client.lookup("\\Device\\SharedDirectory", true).is_err());
}

#[test]
fn temporary_directory_promotion_retains_name_after_last_local_lease() {
    let mut server = Server::new().unwrap();
    let cid = server.connect(ClientKind::ExecutiveService, AccessMode::KernelMode);
    let mut client = ObjectClient::new(Direct { server: &mut server, client: cid });
    let path: Vec<u16> = "\\Device\\PromotedDirectory".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, HandleValue, ()>::new();
    backing.reserve(15, DirectoryAction::Create, &path, AccessMask::GENERIC_READ.bits(),
        ObjAttrFlags::CASE_INSENSITIVE.bits()).unwrap();
    assert_eq!(backing.publish(15, &mut client), Ok(Publication::Ready));
    backing.bind_local(15, 125).unwrap();
    assert_eq!(backing.owner_for_local(125), Some(15));
    assert_eq!(backing.make_permanent(125, &mut client), Ok(Publication::Ready));
    assert_eq!(backing.release_local(125, &mut client), Ok(Publication::Ready));
    assert_eq!(backing.owner_for_local(125), Some(15));
    assert!(client.lookup("\\Device\\PromotedDirectory", true).is_ok());
    assert_eq!(backing.retire_terminal(15), Ok(()));
    assert_eq!(backing.owner_for_local(125), None);
}

#[test]
fn open_if_existing_temporary_directory_requires_real_promotion() {
    let mut server = Server::new().unwrap();
    let cid = server.connect(ClientKind::ExecutiveService, AccessMode::KernelMode);
    let mut client = ObjectClient::new(Direct { server: &mut server, client: cid });
    let name = UnicodeString::from_str("\\Device\\ExistingTemporary");
    let original = client.create_directory_handle(None, &name, AccessMask::DELETE,
        ObjAttrFlags::CASE_INSENSITIVE).unwrap().handle;
    let path: Vec<u16> = "\\Device\\ExistingTemporary".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, HandleValue, ()>::new();
    backing.reserve(19, DirectoryAction::Create, &path, AccessMask::DELETE.bits(),
        (ObjAttrFlags::CASE_INSENSITIVE | ObjAttrFlags::OPEN_IF
            | ObjAttrFlags::PERMANENT).bits()).unwrap();
    assert_eq!(backing.publish(19, &mut client), Ok(Publication::Ready));
    backing.bind_local(19, 128).unwrap();
    assert_eq!(backing.make_permanent(128, &mut client), Ok(Publication::Ready));
    client.close_handle(original).unwrap();
    assert_eq!(backing.release_local(128, &mut client), Ok(Publication::Ready));
    assert!(client.lookup("\\Device\\ExistingTemporary", true).is_ok());
}

#[test]
fn existing_boot_directory_uses_open_and_retains_canonical_name() {
    let mut server = Server::new().unwrap();
    let cid = server.connect(ClientKind::ExecutiveService, AccessMode::KernelMode);
    let mut client = ObjectClient::new(Direct { server: &mut server, client: cid });
    let name = UnicodeString::from_str("\\Device\\BootExisting");
    let first = client.create_directory_handle(None, &name, AccessMask::GENERIC_ALL,
        ObjAttrFlags::CASE_INSENSITIVE | ObjAttrFlags::PERMANENT).unwrap();
    let path: Vec<u16> = "\\Device\\BootExisting".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, HandleValue, ()>::new();
    backing.reserve(10, DirectoryAction::Open, &path, AccessMask::GENERIC_READ.bits(),
        ObjAttrFlags::CASE_INSENSITIVE.bits()).unwrap();
    assert_eq!(backing.publish(10, &mut client), Ok(Publication::Ready));
    backing.bind_local(10, 124).unwrap();
    client.close_handle(first.handle).unwrap();
    assert_eq!(backing.release_local(124, &mut client), Ok(Publication::Ready));
    assert!(client.lookup("\\Device\\BootExisting", true).is_ok());
    assert_eq!(backing.retire_terminal(10), Ok(()));
}

#[test]
fn concurrent_case_variant_name_cannot_cross_an_unsettled_canonical_operation() {
    let first: Vec<u16> = "\\Device\\PendingName".encode_utf16().collect();
    let alias: Vec<u16> = "\\device\\pendingname".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, HandleValue, ()>::new();
    backing.reserve(1, DirectoryAction::Create, &first, 0, 0).unwrap();
    assert_eq!(backing.reserve(2, DirectoryAction::Create, &alias, 0, 0),
        Err(BackingError::PathOccupied));
}

#[test]
fn abort_before_effect_frees_exact_reservation_but_never_submitted_request() {
    let path: Vec<u16> = "\\Device\\AbortReservation".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, u64, u64>::new();
    backing.reserve(21, DirectoryAction::Create, &path, 0, 0).unwrap();
    assert_eq!(backing.reserve(22, DirectoryAction::Create, &path, 0, 0),
        Err(BackingError::PathOccupied));
    assert_eq!(backing.abort_before_effect(21), Ok(()));
    assert_eq!(backing.abort_before_effect(21), Err(BackingError::WrongOwner));
    backing.reserve(22, DirectoryAction::Create, &path, 0, 0).unwrap();

    let mut port = DelayedPort { create_calls: 0, close_calls: 0,
        create_ready: false, close_ready: false, incoherent: false };
    assert_eq!(backing.publish(22, &mut port), Ok(Publication::Pending));
    assert_eq!(backing.abort_before_effect(22), Err(BackingError::InvalidPhase));
    assert_eq!(backing.reserve(23, DirectoryAction::Create, &path, 0, 0),
        Err(BackingError::PathOccupied));
    assert_eq!(port.create_calls, 1);
}

#[test]
fn definite_native_commit_failure_rolls_back_permanent_canonical_name() {
    let mut server = Server::new().unwrap();
    let cid = server.connect(ClientKind::ExecutiveService, AccessMode::KernelMode);
    let mut client = ObjectClient::new(Direct { server: &mut server, client: cid });
    let path: Vec<u16> = "\\Device\\RollbackDirectory".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, HandleValue, ()>::new();
    backing.reserve(11, DirectoryAction::Create, &path,
        AccessMask::GENERIC_READ.bits(),
        (ObjAttrFlags::CASE_INSENSITIVE | ObjAttrFlags::PERMANENT).bits()).unwrap();
    assert_eq!(backing.publish(11, &mut client), Ok(Publication::Ready));
    assert!(client.lookup("\\Device\\RollbackDirectory", true).is_ok());
    assert_eq!(backing.rollback_ready(11, &mut client), Ok(Publication::Ready));
    assert!(client.lookup("\\Device\\RollbackDirectory", true).is_err());
    assert_eq!(backing.retire_terminal(11), Ok(()));
}

#[test]
fn failed_native_handle_publication_reaps_created_permanent_directory() {
    let mut server = Server::new().unwrap();
    let cid = server.connect(ClientKind::ExecutiveService, AccessMode::KernelMode);
    let mut client = ObjectClient::new(Direct { server: &mut server, client: cid });
    let path: Vec<u16> = "\\Device\\BoundRollback".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, HandleValue, ()>::new();
    backing.reserve(30, DirectoryAction::Create, &path, AccessMask::GENERIC_READ.bits(),
        (ObjAttrFlags::CASE_INSENSITIVE | ObjAttrFlags::PERMANENT).bits()).unwrap();
    assert_eq!(backing.publish(30, &mut client), Ok(Publication::Ready));
    backing.bind_local(30, 130).unwrap();
    assert_eq!(backing.rollback_bound(130, &mut client), Ok(Publication::Ready));
    assert_eq!(backing.owner_for_local(130), None);
    assert!(client.lookup("\\Device\\BoundRollback", true).is_err());
    assert_eq!(backing.retire_terminal(30), Ok(()));
}

#[test]
fn failed_open_if_native_publication_preserves_existing_permanent_name() {
    let mut server = Server::new().unwrap();
    let cid = server.connect(ClientKind::ExecutiveService, AccessMode::KernelMode);
    let mut client = ObjectClient::new(Direct { server: &mut server, client: cid });
    let name = UnicodeString::from_str("\\Device\\ExistingBoundRollback");
    let existing = client.create_directory_handle(None, &name, AccessMask::DELETE,
        ObjAttrFlags::CASE_INSENSITIVE | ObjAttrFlags::PERMANENT).unwrap();
    let path: Vec<u16> = "\\Device\\ExistingBoundRollback".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, HandleValue, ()>::new();
    backing.reserve(31, DirectoryAction::Create, &path, AccessMask::GENERIC_READ.bits(),
        (ObjAttrFlags::CASE_INSENSITIVE | ObjAttrFlags::OPEN_IF
            | ObjAttrFlags::PERMANENT).bits()).unwrap();
    assert_eq!(backing.publish(31, &mut client), Ok(Publication::Ready));
    backing.bind_local(31, 131).unwrap();
    assert_eq!(backing.rollback_bound(131, &mut client), Ok(Publication::Ready));
    client.close_handle(existing.handle).unwrap();
    assert!(client.lookup("\\Device\\ExistingBoundRollback", true).is_ok());
    assert_eq!(backing.retire_terminal(31), Ok(()));
}

struct DelayedPort { create_calls: u32, close_calls: u32, create_ready: bool, close_ready: bool,
    incoherent: bool }

struct BusyAdmissionPort {
    channel_busy: bool, refusal_status: u32, create_calls: u32, next_handle: u64,
}

impl DirectoryPort for BusyAdmissionPort {
    type Handle = u64;
    type Pending = ();

    fn create(&mut self, _: &[u16], _: u32, _: u32) -> PortCreate<u64, ()> {
        self.create_calls += 1;
        if self.channel_busy {
            PortCreate::NoEffect(self.refusal_status)
        } else {
            self.next_handle += 1;
            PortCreate::Completed(Ok(CanonicalHandle {
                handle: self.next_handle, created: true,
            }))
        }
    }
    fn open(&mut self, path: &[u16], access: u32, attributes: u32) -> PortCreate<u64, ()> {
        self.create(path, access, attributes)
    }
    fn poll_create(&mut self, _: &mut ()) -> Option<PortTerminal<CanonicalHandle<u64>>> {
        panic!("a no-effect busy admission must not be polled as an in-flight effect")
    }
    fn make_temporary(&mut self, _: u64) -> PortEffect<()> { unreachable!() }
    fn make_permanent(&mut self, _: u64) -> PortEffect<()> { unreachable!() }
    fn close(&mut self, _: u64) -> PortEffect<()> { unreachable!() }
    fn poll_effect(&mut self, _: &mut ()) -> Option<PortTerminal<()>> { unreachable!() }
}

struct BusyThenPendingPort { busy: bool, create_calls: u32, poll_calls: u32 }

impl DirectoryPort for BusyThenPendingPort {
    type Handle = u64;
    type Pending = u64;

    fn create(&mut self, _: &[u16], _: u32, _: u32) -> PortCreate<u64, u64> {
        self.create_calls += 1;
        if self.busy { PortCreate::NoEffect(0x8000_0011) }
        else { PortCreate::Indeterminate(77) }
    }
    fn open(&mut self, path: &[u16], access: u32, attributes: u32) -> PortCreate<u64, u64> {
        self.create(path, access, attributes)
    }
    fn poll_create(&mut self, pending: &mut u64) -> Option<PortTerminal<CanonicalHandle<u64>>> {
        assert_eq!(*pending, 77);
        self.poll_calls += 1;
        (self.poll_calls == 2).then_some(PortTerminal::Success(CanonicalHandle {
            handle: 93, created: true,
        }))
    }
    fn make_temporary(&mut self, _: u64) -> PortEffect<u64> { unreachable!() }
    fn make_permanent(&mut self, _: u64) -> PortEffect<u64> { unreachable!() }
    fn close(&mut self, _: u64) -> PortEffect<u64> { unreachable!() }
    fn poll_effect(&mut self, _: &mut u64) -> Option<PortTerminal<()>> { unreachable!() }
}

#[test]
fn busy_no_effect_directory_admission_waits_for_owned_close_then_retries_exact_owner() {
    let path: Vec<u16> = "\\Windows".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, u64, ()>::new();
    backing.reserve(1, DirectoryAction::Create, &path, 0, 0).unwrap();
    let mut admission = CanonicalPublishAdmission::new();
    let mut port = BusyAdmissionPort { channel_busy: true, refusal_status: 0x8000_0011,
        create_calls: 0, next_handle: 90 };

    assert_eq!(admission.publish(&mut backing, 1, &mut port), Ok(Publication::Pending));
    assert!(admission.retry_without_effect());
    assert!(!admission.pending_effect());
    assert_eq!(backing.reserve(2, DirectoryAction::Create, &path, 0, 0),
        Err(BackingError::PathOccupied));
    assert_eq!(admission.poll(&mut backing, 1, &mut port), Err(BackingError::InvalidPhase));
    assert_eq!(admission.publish(&mut backing, 1, &mut port), Ok(Publication::Pending));
    assert_eq!(port.create_calls, 2); // one admission attempt per pump turn
    port.channel_busy = false; // the older close's exact poll has retired its channel owner
    assert_eq!(admission.publish(&mut backing, 1, &mut port), Ok(Publication::Ready));
    assert_eq!(port.create_calls, 3);
    assert!(!admission.retry_without_effect());
    assert_eq!(backing.bind_local(1, 55), Ok(91));
}

#[test]
fn cancelled_busy_admission_aborts_reserved_owner_without_starting_new_effect() {
    let path: Vec<u16> = "\\RPC Control".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, u64, ()>::new();
    backing.reserve(3, DirectoryAction::Create, &path, 0, 0).unwrap();
    let mut admission = CanonicalPublishAdmission::new();
    let mut port = BusyAdmissionPort { channel_busy: true, refusal_status: 0x8000_0011,
        create_calls: 0, next_handle: 90 };

    assert_eq!(admission.publish(&mut backing, 3, &mut port), Ok(Publication::Pending));
    assert!(admission.retry_without_effect());
    assert_eq!(admission.abort_before_effect(&mut backing, 3), Ok(()));
    port.channel_busy = false;
    assert_eq!(port.create_calls, 1);
    assert_eq!(backing.reserve(4, DirectoryAction::Create, &path, 0, 0), Ok(()));
}

#[test]
fn two_directory_owners_wait_on_one_busy_channel_without_exchanging_reservations() {
    let a: Vec<u16> = "\\Windows".encode_utf16().collect();
    let b: Vec<u16> = "\\RPC Control".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, u64, ()>::new();
    backing.reserve(10, DirectoryAction::Create, &a, 0, 0).unwrap();
    backing.reserve(11, DirectoryAction::Create, &b, 0, 0).unwrap();
    let mut first = CanonicalPublishAdmission::new();
    let mut second = CanonicalPublishAdmission::new();
    let mut port = BusyAdmissionPort { channel_busy: true, refusal_status: 0x8000_0011,
        create_calls: 0, next_handle: 90 };

    assert_eq!(first.publish(&mut backing, 10, &mut port), Ok(Publication::Pending));
    assert_eq!(second.publish(&mut backing, 11, &mut port), Ok(Publication::Pending));
    assert_eq!(port.create_calls, 2);
    assert!(first.retry_without_effect() && second.retry_without_effect());

    port.channel_busy = false;
    assert_eq!(second.publish(&mut backing, 11, &mut port), Ok(Publication::Ready));
    assert_eq!(first.publish(&mut backing, 10, &mut port), Ok(Publication::Ready));
    assert_eq!(backing.bind_local(10, 100), Ok(92));
    assert_eq!(backing.bind_local(11, 101), Ok(91));
    assert_eq!(port.create_calls, 4);
}

#[test]
fn non_busy_no_effect_directory_refusal_stays_terminal() {
    let path: Vec<u16> = "\\Invalid".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, u64, ()>::new();
    backing.reserve(12, DirectoryAction::Create, &path, 0, 0).unwrap();
    let mut admission = CanonicalPublishAdmission::new();
    let mut port = BusyAdmissionPort { channel_busy: true, refusal_status: 0xC000_000D,
        create_calls: 0, next_handle: 90 };

    assert_eq!(admission.publish(&mut backing, 12, &mut port),
        Err(BackingError::NoEffect(0xC000_000D)));
    assert!(!admission.retry_without_effect());
    assert_eq!(port.create_calls, 1);
    assert_eq!(admission.abort_before_effect(&mut backing, 12), Ok(()));
}

#[test]
fn busy_retry_that_starts_an_uncertain_effect_switches_to_exact_poll_without_replay() {
    let path: Vec<u16> = "\\Pending".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, u64, u64>::new();
    backing.reserve(13, DirectoryAction::Create, &path, 0, 0).unwrap();
    let mut admission = CanonicalPublishAdmission::new();
    let mut port = BusyThenPendingPort { busy: true, create_calls: 0, poll_calls: 0 };

    assert!(backing.reserved_for_publish(13));
    assert!(backing.pending_publish(13).is_none());
    assert_eq!(admission.publish(&mut backing, 13, &mut port), Ok(Publication::Pending));
    assert!(admission.retry_without_effect());
    assert!(backing.reserved_for_publish(13));
    assert!(backing.pending_publish(13).is_none());
    port.busy = false;
    assert_eq!(admission.publish(&mut backing, 13, &mut port), Ok(Publication::Pending));
    assert!(admission.pending_effect());
    assert!(!admission.retry_without_effect());
    assert!(!backing.reserved_for_publish(13));
    assert_eq!(backing.pending_publish(13), Some(&77));
    assert!(backing.pending_publish(14).is_none());
    assert_eq!(admission.publish(&mut backing, 13, &mut port), Err(BackingError::InvalidPhase));
    assert_eq!(admission.abort_before_effect(&mut backing, 13), Err(BackingError::InvalidPhase));
    assert_eq!(admission.poll(&mut backing, 13, &mut port), Ok(None));
    assert_eq!(admission.poll(&mut backing, 13, &mut port), Ok(Some(Publication::Ready)));
    assert!(backing.pending_publish(13).is_none());
    assert_eq!(port.create_calls, 2);
    assert_eq!(port.poll_calls, 2);
}

impl DirectoryPort for DelayedPort {
    type Handle = u64;
    type Pending = u64;
    fn create(&mut self, _: &[u16], _: u32, _: u32) -> PortCreate<u64, u64> {
        self.create_calls += 1;
        PortCreate::Indeterminate(41)
    }
    fn open(&mut self, _: &[u16], _: u32, _: u32) -> PortCreate<u64, u64> {
        self.create(&[], 0, 0)
    }
    fn poll_create(&mut self, pending: &mut u64) -> Option<PortTerminal<CanonicalHandle<u64>>> {
        assert_eq!(*pending, 41);
        if !self.create_ready { return None; }
        Some(if self.incoherent { PortTerminal::Incoherent } else {
            PortTerminal::Success(CanonicalHandle { handle: 77, created: true })
        })
    }
    fn make_temporary(&mut self, _: u64) -> PortEffect<u64> {
        PortEffect::Completed(Ok(()))
    }
    fn make_permanent(&mut self, _: u64) -> PortEffect<u64> {
        PortEffect::Completed(Ok(()))
    }
    fn close(&mut self, handle: u64) -> PortEffect<u64> {
        assert_eq!(handle, 77);
        self.close_calls += 1;
        PortEffect::Indeterminate(42)
    }
    fn poll_effect(&mut self, pending: &mut u64) -> Option<PortTerminal<()>> {
        assert_eq!(*pending, 42);
        self.close_ready.then_some(PortTerminal::Success(()))
    }
}

#[test]
fn uncertain_create_and_close_hold_exact_owner_without_replay() {
    let mut port = DelayedPort { create_calls: 0, close_calls: 0,
        create_ready: false, close_ready: false, incoherent: false };
    let path: Vec<u16> = "\\Device\\Delayed".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, u64, u64>::new();
    backing.reserve(1, DirectoryAction::Create, &path, 0, 0).unwrap();
    assert_eq!(backing.publish(1, &mut port), Ok(Publication::Pending));
    assert_eq!(backing.publish(1, &mut port), Err(BackingError::InvalidPhase));
    assert_eq!(backing.reserve(2, DirectoryAction::Create, &path, 0, 0),
        Err(BackingError::PathOccupied));
    assert_eq!(backing.poll_publish(1, &mut port), Ok(None));
    port.create_ready = true;
    assert_eq!(backing.poll_publish(1, &mut port), Ok(Some(Publication::Ready)));
    assert_eq!(port.create_calls, 1);
    backing.bind_local(1, 5).unwrap();
    assert_eq!(backing.release_local(5, &mut port), Ok(Publication::Pending));
    assert_eq!(backing.release_local(5, &mut port), Err(BackingError::InvalidPhase));
    assert_eq!(backing.poll_close(5, &mut port), Ok(None));
    port.close_ready = true;
    assert_eq!(backing.poll_close(5, &mut port), Ok(Some(Publication::Ready)));
    assert_eq!(port.close_calls, 1);
    backing.retire_terminal(1).unwrap();
}

#[test]
fn in_flight_directory_publish_cannot_be_reentered_or_aborted() {
    let path: Vec<u16> = "\\Device\\Pending".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, u64, u64>::new();
    backing.reserve(20, DirectoryAction::Create, &path, 0, 0).unwrap();
    let mut admission = CanonicalPublishAdmission::new();
    let mut port = DelayedPort { create_calls: 0, close_calls: 0,
        create_ready: false, close_ready: false, incoherent: false };

    assert_eq!(admission.publish(&mut backing, 20, &mut port), Ok(Publication::Pending));
    assert!(admission.pending_effect());
    assert!(!admission.retry_without_effect());
    assert_eq!(admission.publish(&mut backing, 20, &mut port), Err(BackingError::InvalidPhase));
    assert_eq!(admission.abort_before_effect(&mut backing, 20), Err(BackingError::InvalidPhase));
    assert_eq!(port.create_calls, 1);
    port.create_ready = true;
    assert_eq!(admission.poll(&mut backing, 20, &mut port), Ok(Some(Publication::Ready)));
    assert_eq!(port.create_calls, 1);
}

#[test]
fn uncertain_bound_rollback_keeps_identity_until_exact_close_terminal() {
    let mut port = DelayedPort { create_calls: 0, close_calls: 0,
        create_ready: true, close_ready: false, incoherent: false };
    let path: Vec<u16> = "\\Device\\PendingBoundRollback".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, u64, u64>::new();
    backing.reserve(32, DirectoryAction::Create, &path, 0,
        ObjAttrFlags::PERMANENT.bits()).unwrap();
    assert_eq!(backing.publish(32, &mut port), Ok(Publication::Pending));
    assert_eq!(backing.poll_publish(32, &mut port), Ok(Some(Publication::Ready)));
    backing.bind_local(32, 132).unwrap();
    assert_eq!(backing.rollback_bound(132, &mut port), Ok(Publication::Pending));
    assert_eq!(backing.lease_count(132), Some(0));
    assert_eq!(backing.owner_for_local(132), Some(32));
    assert_eq!(backing.rollback_bound(132, &mut port), Err(BackingError::InvalidPhase));
    assert_eq!(backing.poll_rollback(32, &mut port), Ok(None));
    assert_eq!(port.close_calls, 1);
    port.close_ready = true;
    assert_eq!(backing.poll_rollback(32, &mut port), Ok(Some(Publication::Ready)));
    assert_eq!(backing.owner_for_local(132), None);
    assert_eq!(port.close_calls, 1);
    backing.retire_terminal(32).unwrap();
}

struct DelayedTemporaryPort { temporary_calls: u32, close_calls: u32, ready: bool }

impl DirectoryPort for DelayedTemporaryPort {
    type Handle = u64;
    type Pending = u64;
    fn create(&mut self, _: &[u16], _: u32, _: u32) -> PortCreate<u64, u64> {
        PortCreate::Completed(Ok(CanonicalHandle { handle: 88, created: true }))
    }
    fn open(&mut self, _: &[u16], _: u32, _: u32) -> PortCreate<u64, u64> {
        unreachable!()
    }
    fn poll_create(&mut self, _: &mut u64) -> Option<PortTerminal<CanonicalHandle<u64>>> {
        None
    }
    fn make_temporary(&mut self, handle: u64) -> PortEffect<u64> {
        assert_eq!(handle, 88);
        self.temporary_calls += 1;
        PortEffect::Indeterminate(44)
    }
    fn make_permanent(&mut self, _: u64) -> PortEffect<u64> { unreachable!() }
    fn close(&mut self, handle: u64) -> PortEffect<u64> {
        assert_eq!(handle, 88);
        self.close_calls += 1;
        PortEffect::Completed(Ok(()))
    }
    fn poll_effect(&mut self, pending: &mut u64) -> Option<PortTerminal<()>> {
        assert_eq!(*pending, 44);
        self.ready.then_some(PortTerminal::Success(()))
    }
}

#[test]
fn uncertain_bound_rollback_make_temporary_settles_before_exact_close() {
    let mut port = DelayedTemporaryPort { temporary_calls: 0, close_calls: 0, ready: false };
    let path: Vec<u16> = "\\Device\\PendingTemporaryRollback".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, u64, u64>::new();
    backing.reserve(33, DirectoryAction::Create, &path, 0,
        ObjAttrFlags::PERMANENT.bits()).unwrap();
    assert_eq!(backing.publish(33, &mut port), Ok(Publication::Ready));
    backing.bind_local(33, 133).unwrap();
    assert_eq!(backing.rollback_bound(133, &mut port), Ok(Publication::Pending));
    assert_eq!(backing.owner_for_local(133), Some(33));
    assert_eq!(backing.poll_rollback(33, &mut port), Ok(None));
    assert_eq!((port.temporary_calls, port.close_calls), (1, 0));
    port.ready = true;
    assert_eq!(backing.poll_rollback(33, &mut port), Ok(Some(Publication::Ready)));
    assert_eq!((port.temporary_calls, port.close_calls), (1, 1));
    assert_eq!(backing.owner_for_local(133), None);
    backing.retire_terminal(33).unwrap();
}

#[test]
fn incoherent_late_create_quarantines_path_and_owner() {
    let mut port = DelayedPort { create_calls: 0, close_calls: 0,
        create_ready: true, close_ready: false, incoherent: true };
    let path: Vec<u16> = "\\Device\\Quarantined".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, u64, u64>::new();
    backing.reserve(1, DirectoryAction::Create, &path, 0, 0).unwrap();
    assert_eq!(backing.publish(1, &mut port), Ok(Publication::Pending));
    assert_eq!(backing.poll_publish(1, &mut port), Err(BackingError::EffectUncertain));
    assert_eq!(backing.retire_terminal(1), Err(BackingError::InvalidPhase));
    assert_eq!(backing.reserve(2, DirectoryAction::Create, &path, 0, 0),
        Err(BackingError::PathOccupied));
    assert_eq!(port.create_calls, 1);
}

struct DelayedPromotionPort {
    promote_calls: u32,
    close_calls: u32,
    ready: bool,
    incoherent: bool,
}

impl DirectoryPort for DelayedPromotionPort {
    type Handle = u64;
    type Pending = u64;

    fn create(&mut self, _: &[u16], _: u32, _: u32) -> PortCreate<u64, u64> {
        PortCreate::Completed(Ok(CanonicalHandle { handle: 77, created: true }))
    }
    fn open(&mut self, _: &[u16], _: u32, _: u32) -> PortCreate<u64, u64> {
        PortCreate::Completed(Ok(CanonicalHandle { handle: 77, created: false }))
    }
    fn poll_create(&mut self, _: &mut u64) -> Option<PortTerminal<CanonicalHandle<u64>>> {
        None
    }
    fn make_temporary(&mut self, _: u64) -> PortEffect<u64> {
        PortEffect::Completed(Ok(()))
    }
    fn make_permanent(&mut self, handle: u64) -> PortEffect<u64> {
        assert_eq!(handle, 77);
        self.promote_calls += 1;
        PortEffect::Indeterminate(45)
    }
    fn close(&mut self, handle: u64) -> PortEffect<u64> {
        assert_eq!(handle, 77);
        self.close_calls += 1;
        PortEffect::Completed(Ok(()))
    }
    fn poll_effect(&mut self, pending: &mut u64) -> Option<PortTerminal<()>> {
        assert_eq!(*pending, 45);
        self.ready.then_some(if self.incoherent { PortTerminal::Incoherent }
            else { PortTerminal::Success(()) })
    }
}

#[test]
fn uncertain_promotion_retains_handle_and_does_not_replay() {
    let path: Vec<u16> = "\\Device\\LatePromotion".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, u64, u64>::new();
    let mut port = DelayedPromotionPort {
        promote_calls: 0, close_calls: 0, ready: false, incoherent: false,
    };
    backing.reserve(16, DirectoryAction::Create, &path, 0, 0).unwrap();
    assert_eq!(backing.publish(16, &mut port), Ok(Publication::Ready));
    backing.bind_local(16, 126).unwrap();
    assert_eq!(backing.make_permanent(126, &mut port), Ok(Publication::Pending));
    assert_eq!(backing.make_permanent(126, &mut port), Err(BackingError::InvalidPhase));
    assert_eq!(backing.release_local(126, &mut port), Err(BackingError::InvalidPhase));
    assert_eq!(backing.poll_make_permanent(126, &mut port), Ok(None));
    assert_eq!(port.promote_calls, 1);
    port.ready = true;
    assert_eq!(backing.poll_make_permanent(126, &mut port), Ok(Some(Publication::Ready)));
    assert_eq!(backing.make_permanent(126, &mut port), Ok(Publication::Ready));
    assert_eq!(port.promote_calls, 1);
    assert_eq!(backing.release_local(126, &mut port), Ok(Publication::Ready));
    assert_eq!(port.close_calls, 1);
}

#[test]
fn incoherent_promotion_quarantines_exact_handle_and_path() {
    let path: Vec<u16> = "\\Device\\BadPromotion".encode_utf16().collect();
    let mut backing = CanonicalDirectoryBackings::<u64, u64, u64, u64>::new();
    let mut port = DelayedPromotionPort {
        promote_calls: 0, close_calls: 0, ready: true, incoherent: true,
    };
    backing.reserve(17, DirectoryAction::Create, &path, 0, 0).unwrap();
    assert_eq!(backing.publish(17, &mut port), Ok(Publication::Ready));
    backing.bind_local(17, 127).unwrap();
    assert_eq!(backing.make_permanent(127, &mut port), Ok(Publication::Pending));
    assert_eq!(backing.poll_make_permanent(127, &mut port), Err(BackingError::EffectUncertain));
    assert_eq!(backing.quarantined_handle(17), Some(77));
    assert_eq!(backing.release_local(127, &mut port), Err(BackingError::InvalidPhase));
    assert_eq!(backing.reserve(18, DirectoryAction::Create, &path, 0, 0),
        Err(BackingError::PathOccupied));
    assert_eq!(port.promote_calls, 1);
    assert_eq!(port.close_calls, 0);
}

#[test]
fn directories_without_a_name_do_not_occupy_each_others_place() {
    let mut server = Server::new().unwrap();
    let cid = server.connect(ClientKind::ExecutiveService, AccessMode::KernelMode);
    let mut client = ObjectClient::new(Direct { server: &mut server, client: cid });
    let mut backing = CanonicalDirectoryBackings::<u64, u64, HandleValue, ()>::new();
    for owner in [31, 32] {
        backing.reserve(owner, DirectoryAction::Create, &[], AccessMask::GENERIC_ALL.bits(),
            ObjAttrFlags::CASE_INSENSITIVE.bits()).unwrap();
        assert_eq!(backing.publish(owner, &mut client), Ok(Publication::Ready));
        backing.bind_local(owner, owner + 100).unwrap();
    }
    assert_eq!(backing.release_local(131, &mut client), Ok(Publication::Ready));
    assert!(backing.handle_for(131).is_none());
    assert!(backing.handle_for(132).is_some());
    assert_eq!(backing.reserve(33, DirectoryAction::Open, &[], AccessMask::GENERIC_ALL.bits(),
        ObjAttrFlags::CASE_INSENSITIVE.bits()), Err(BackingError::InvalidPath));
}
