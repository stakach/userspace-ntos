//! One target lane's fixed IRP request bank and two separately retained pool ranges.

use super::*;
use nt_io_abi::IrpDispatchRequest;

pub const IRP_BANK_REQUEST_OFFSET: usize = 0x500;
/// Target-domain addresses of the separately retained input and output pool ranges.
pub const IRP_BANK_INPUT_ADDRESS_OFFSET: usize = 0x780;
pub const IRP_BANK_OUTPUT_ADDRESS_OFFSET: usize = 0x788;
const IRP_BANK_REQUEST_END: usize = IRP_BANK_REQUEST_OFFSET + core::mem::size_of::<IrpDispatchRequest>();
const _: () = assert!(core::mem::size_of::<IrpDispatchRequest>() == 288);
const _: () = assert!(IRP_BANK_REQUEST_OFFSET % core::mem::align_of::<IrpDispatchRequest>() == 0);
const _: () = assert!(IRP_BANK_REQUEST_END <= 0x6c0);
const _: () = assert!(0x6e8 <= HOSTED_IRQ_ARENA_MARSHAL_BYTES);
const _: () = assert!(IRP_BANK_INPUT_ADDRESS_OFFSET >= 0x778 + 8);
const _: () = assert!(IRP_BANK_OUTPUT_ADDRESS_OFFSET + 8 <= HOSTED_IRQ_ARENA_MARSHAL_BYTES);

/// Metadata of one physically pinned target-domain temporary allocation.
pub trait HostedIrqIrpPoolPin {
    fn lane(&self) -> HostedIrqLaneIdentity;
    /// Root pool allocation identity and generation, independent of the wire `buffer_id`.
    fn allocation_identity(&self) -> (u64, u64);
    fn address(&self) -> u64;
    fn len(&self) -> u64;
}

/// Gives the root the exact idle dispatch-depth marshal window, or refuses stale mapping.
pub trait HostedIrqIrpBankMapper {
    fn bank_mut(
        &mut self,
        lane: HostedIrqLaneIdentity,
        transaction: HostedIrqTransaction,
        depth: u8,
    ) -> Option<&mut [u8; HOSTED_IRQ_ARENA_MARSHAL_BYTES]>;
}

/// Root's exact idle dispatch page. The caller must have checked that `page` is the target
/// arena's `dispatch[depth]`, rather than a primary-channel alias.
pub struct HostedIrqRootBankMapper<'a> {
    control: &'a HostedIrqArenaControl,
    page: &'a HostedIrqDispatchPage,
    depth: u8,
    used: bool,
}

impl<'a> HostedIrqRootBankMapper<'a> {
    /// # Safety
    /// The caller must exclusively own the root side of this lane and pass the exact target page
    /// for `depth`. No other mapper may access that page until the dispatch is acknowledged.
    pub unsafe fn new(
        control: &'a HostedIrqArenaControl,
        page: &'a HostedIrqDispatchPage,
        depth: u8,
    ) -> Self {
        Self { control, page, depth, used: false }
    }
}

impl HostedIrqIrpBankMapper for HostedIrqRootBankMapper<'_> {
    fn bank_mut(
        &mut self,
        lane: HostedIrqLaneIdentity,
        transaction: HostedIrqTransaction,
        depth: u8,
    ) -> Option<&mut [u8; HOSTED_IRQ_ARENA_MARSHAL_BYTES]> {
        if self.used || depth != self.depth {
            return None;
        }
        // SAFETY: the constructor requires exclusive root ownership of the exact target page;
        // root_idle_marshal_ptr checks the lane, active transaction and idle slot state before
        // the worker can observe this bank. `used` prevents a second mutable borrow from this
        // mapper even after the first borrow ends.
        let ptr = unsafe { self.page.root_idle_marshal_ptr(self.control, lane, transaction) }.ok()?;
        self.used = true;
        Some(unsafe { &mut *ptr.cast::<[u8; HOSTED_IRQ_ARENA_MARSHAL_BYTES]>() })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedIrqIrpBankError {
    InvalidRequest,
    InvalidPin,
    Unavailable,
}

/// Worker-visible transfer extents decoded from one root-staged target bank. These addresses
/// are usable only inside the target domain; the root retains and releases the physical pins.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedIrqIrpBankTransfer {
    pub irp_id: u64,
    pub input_address: u64,
    pub input_len: u64,
    pub output_address: u64,
    pub output_len: u64,
}

impl HostedIrqIrpBankTransfer {
    pub fn from_staged_for_lane(
        bank: &[u8; HOSTED_IRQ_ARENA_MARSHAL_BYTES],
        request: &IrpDispatchRequest,
        lane: HostedIrqLaneIdentity,
        transaction: HostedIrqTransaction,
    ) -> Option<Self> {
        if HostedIrqLaneIdentity::new(lane.domain_id, lane.domain_cookie, lane.lane_generation)
            != Some(lane)
            || transaction.lane_generation != lane.lane_generation
            || transaction.transaction == 0
            || transaction.transaction == TRANSACTION_PUBLISHING
            || transaction.class != HostedIrqTransactionClass::Callback
            || request.target_domain_id != lane.domain_id
            || request.target_domain_cookie != lane.domain_cookie
        {
            return None;
        }
        Self::from_staged(bank, request)
    }

    pub fn from_staged(
        bank: &[u8; HOSTED_IRQ_ARENA_MARSHAL_BYTES],
        request: &IrpDispatchRequest,
    ) -> Option<Self> {
        let read = |offset: usize| -> u64 {
            u64::from_le_bytes(bank[offset..offset + 8].try_into().unwrap())
        };
        let irp_id = read(0x390);
        let input_len = read(0x58);
        let output_len = read(0x60);
        let input_address = read(IRP_BANK_INPUT_ADDRESS_OFFSET);
        let output_address = read(IRP_BANK_OUTPUT_ADDRESS_OFFSET);
        let input_end = input_address.checked_add(input_len)?;
        let output_end = output_address.checked_add(output_len)?;
        if request.abi_version != nt_io_abi::IO_ABI_VERSION as u16
            || request.abi_size as usize != core::mem::size_of::<IrpDispatchRequest>()
            || !request.has_well_formed_domain_route()
            || request.irp_id == 0
            || irp_id != request.irp_id
            || input_len != u64::from(request.input_len)
            || output_len != u64::from(request.output_len)
            || read(0x20) == 0
            || read(0x40) != u64::from(request.major)
            || read(0x48) != u64::from(request.minor)
            || read(0x50) != u64::from(request.ioctl_code)
            || read(0x68) != request.file_id
            || read(0x490) == 0
            || input_address == 0
            || output_address == 0
            || input_address < output_end && output_address < input_end
            || &bank[IRP_BANK_REQUEST_OFFSET..IRP_BANK_REQUEST_END]
                != bytemuck::bytes_of(request)
        {
            return None;
        }
        Some(Self { irp_id, input_address, input_len, output_address, output_len })
    }
}

#[must_use = "pins remain owned through target completion and source acknowledgement"]
pub struct HostedIrqIrpBank<P: HostedIrqIrpPoolPin> {
    lane: HostedIrqLaneIdentity,
    transaction: HostedIrqTransaction,
    depth: u8,
    input: P,
    output: P,
    dispatch: Option<HostedIrqArenaToken>,
}

impl<P: HostedIrqIrpPoolPin> HostedIrqIrpBank<P> {
    #[allow(clippy::too_many_arguments)]
    pub fn stage(
        mapper: &mut impl HostedIrqIrpBankMapper,
        lane: HostedIrqLaneIdentity,
        transaction: HostedIrqTransaction,
        depth: u8,
        request: IrpDispatchRequest,
        device_object: u64,
        file_id: u64,
        requestor_tid: u32,
        boundary: u64,
        input: P,
        output: P,
    ) -> Result<Self, (HostedIrqIrpBankError, P, P)> {
        if HostedIrqLaneIdentity::new(lane.domain_id, lane.domain_cookie, lane.lane_generation)
            != Some(lane)
            || transaction.lane_generation != lane.lane_generation
            || transaction.transaction == 0
            || transaction.transaction == TRANSACTION_PUBLISHING
            || transaction.class != HostedIrqTransactionClass::Callback
            || usize::from(depth) >= HOSTED_IRQ_ARENA_DEPTH
            || request.abi_version != nt_io_abi::IO_ABI_VERSION as u16
            || request.abi_size as usize != core::mem::size_of::<IrpDispatchRequest>()
            || !request.has_well_formed_domain_route()
            || request.target_domain_id != lane.domain_id
            || request.target_domain_cookie != lane.domain_cookie
            || request.irp_id == 0
            || request.device_id == 0
            || request.file_id != file_id
            || device_object == 0
            || boundary == 0
        {
            return Err((HostedIrqIrpBankError::InvalidRequest, input, output));
        }

        let (input_id, input_generation) = input.allocation_identity();
        let (output_id, output_generation) = output.allocation_identity();
        let input_end = input.address().checked_add(input.len());
        let output_end = output.address().checked_add(output.len());
        if input.lane() != lane
            || output.lane() != lane
            || input_id == 0
            || input_generation == 0
            || output_id == 0
            || output_generation == 0
            || (input_id, input_generation) == (output_id, output_generation)
            || input.address() == 0
            || output.address() == 0
            || input.len() == 0
            || output.len() == 0
            || u64::from(request.input_len) > input.len()
            || u64::from(request.output_len) > output.len()
            || input_end.is_none()
            || output_end.is_none()
            || input.address() < output_end.unwrap() && output.address() < input_end.unwrap()
        {
            return Err((HostedIrqIrpBankError::InvalidPin, input, output));
        }

        let Some(bank) = mapper.bank_mut(lane, transaction, depth) else {
            return Err((HostedIrqIrpBankError::Unavailable, input, output));
        };
        // The bank is an idle, depth-private window. Zeroing it first removes stale callback
        // outputs and prior transaction fields before publishing the exact wire request.
        bank.fill(0);
        bank[0x20..0x28].copy_from_slice(&device_object.to_le_bytes());
        bank[0x40..0x48].copy_from_slice(&u64::from(request.major).to_le_bytes());
        bank[0x48..0x50].copy_from_slice(&u64::from(request.minor).to_le_bytes());
        bank[0x50..0x58].copy_from_slice(&u64::from(request.ioctl_code).to_le_bytes());
        bank[0x58..0x60].copy_from_slice(&u64::from(request.input_len).to_le_bytes());
        bank[0x60..0x68].copy_from_slice(&u64::from(request.output_len).to_le_bytes());
        bank[0x68..0x70].copy_from_slice(&file_id.to_le_bytes());
        bank[0x74..0x78].copy_from_slice(&requestor_tid.to_le_bytes());
        bank[0x390..0x398].copy_from_slice(&request.irp_id.to_le_bytes());
        bank[0x490..0x498].copy_from_slice(&boundary.to_le_bytes());
        bank[IRP_BANK_REQUEST_OFFSET..IRP_BANK_REQUEST_END]
            .copy_from_slice(bytemuck::bytes_of(&request));
        bank[IRP_BANK_INPUT_ADDRESS_OFFSET..IRP_BANK_INPUT_ADDRESS_OFFSET + 8]
            .copy_from_slice(&input.address().to_le_bytes());
        bank[IRP_BANK_OUTPUT_ADDRESS_OFFSET..IRP_BANK_OUTPUT_ADDRESS_OFFSET + 8]
            .copy_from_slice(&output.address().to_le_bytes());
        Ok(Self {
            lane, transaction, depth, input, output, dispatch: None,
        })
    }

    pub fn input(&self) -> &P { &self.input }
    pub fn output(&self) -> &P { &self.output }
    pub fn is_unpublished(&self) -> bool { self.dispatch.is_none() }

    pub fn matches_acknowledged_dispatch(&self, token: HostedIrqArenaToken) -> bool {
        self.dispatch == Some(token)
    }

    /// Native root may retire each exact pin only after its retained dispatch owner has accepted
    /// the source's terminal acknowledgement. No worker has mutable access to these owners.
    pub fn input_mut(&mut self) -> &mut P { &mut self.input }
    pub fn output_mut(&mut self) -> &mut P { &mut self.output }

    /// Only a bank that never received a dispatch token may surrender its exact pins for
    /// no-effect rollback. Once published, the durable root owner must retain both pins through
    /// target completion and source acknowledgement.
    pub fn into_unpublished_pins(self) -> Result<(P, P), Self> {
        if self.dispatch.is_some() { return Err(self); }
        Ok((self.input, self.output))
    }

    pub fn bind_dispatch(&mut self, token: HostedIrqArenaToken) -> bool {
        if self.dispatch.is_some()
            || !token.valid()
            || token.direction != HostedIrqLaneDirection::Dispatch
            || token.lane_generation != self.lane.lane_generation
            || token.transaction != self.transaction.transaction
            || token.depth != self.depth
        {
            return false;
        }
        self.dispatch = Some(token);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Eq, PartialEq)]
    struct Pin {
        lane: HostedIrqLaneIdentity, address: u64, len: u64, id: u64, generation: u64,
    }

    impl HostedIrqIrpPoolPin for Pin {
        fn lane(&self) -> HostedIrqLaneIdentity { self.lane }
        fn allocation_identity(&self) -> (u64, u64) { (self.id, self.generation) }
        fn address(&self) -> u64 { self.address }
        fn len(&self) -> u64 { self.len }
    }

    struct FakeMapper {
        lane: HostedIrqLaneIdentity,
        transaction: HostedIrqTransaction,
        depth: u8,
        bytes: [u8; HOSTED_IRQ_ARENA_MARSHAL_BYTES],
    }

    impl HostedIrqIrpBankMapper for FakeMapper {
        fn bank_mut(&mut self, lane: HostedIrqLaneIdentity,
            transaction: HostedIrqTransaction, depth: u8)
            -> Option<&mut [u8; HOSTED_IRQ_ARENA_MARSHAL_BYTES]>
        {
            (lane == self.lane && transaction == self.transaction && depth == self.depth)
                .then_some(&mut self.bytes)
        }
    }

    fn fixture() -> (FakeMapper, IrpDispatchRequest, Pin, Pin) {
        let lane = HostedIrqLaneIdentity::new(7, 9, 11).unwrap();
        let transaction = HostedIrqTransaction {
            lane_generation: lane.lane_generation, transaction: 37,
            class: HostedIrqTransactionClass::Callback,
        };
        let mapper = FakeMapper {
            lane, transaction, depth: 2, bytes: [0; HOSTED_IRQ_ARENA_MARSHAL_BYTES],
        };
        let mut request = IrpDispatchRequest::default();
        request.abi_version = nt_io_abi::IO_ABI_VERSION as u16;
        request.abi_size = core::mem::size_of::<IrpDispatchRequest>() as u16;
        request.major = 3;
        request.minor = 5;
        request.ioctl_code = 0x1234;
        request.target_domain_id = lane.domain_id;
        request.target_domain_cookie = lane.domain_cookie;
        request.irp_id = 0x44;
        request.device_id = 0x55;
        request.file_id = 0x66;
        request.input_len = 4;
        request.output_len = 8;
        let input = Pin { lane, address: 0x10000, len: 4, id: 1, generation: 3 };
        let output = Pin { lane, address: 0x20000, len: 8, id: 2, generation: 4 };
        (mapper, request, input, output)
    }

    #[test]
    fn stages_exact_irp_abi_and_retains_distinct_target_pool_pins() {
        let (mut mapper, request, input, output) = fixture();
        let lane = mapper.lane;
        let transaction = mapper.transaction;
        let bank = HostedIrqIrpBank::stage(&mut mapper, lane, transaction, 2,
            request, 0x5000, 0x66, 0x77, 0x9000, input, output).unwrap();
        assert_ne!(bank.input().id, bank.output().id);
        assert_eq!(bank.input().address, 0x10000);
        assert_eq!(bank.output().address, 0x20000);
        assert_eq!(&mapper.bytes[IRP_BANK_REQUEST_OFFSET..IRP_BANK_REQUEST_END],
            bytemuck::bytes_of(&request));
        assert_eq!(u64::from_le_bytes(mapper.bytes[0x20..0x28].try_into().unwrap()), 0x5000);
        assert_eq!(u64::from_le_bytes(mapper.bytes[0x40..0x48].try_into().unwrap()), 3);
        assert_eq!(u64::from_le_bytes(mapper.bytes[0x48..0x50].try_into().unwrap()), 5);
        assert_eq!(u64::from_le_bytes(mapper.bytes[0x50..0x58].try_into().unwrap()), 0x1234);
        assert_eq!(u64::from_le_bytes(mapper.bytes[0x58..0x60].try_into().unwrap()), 4);
        assert_eq!(u64::from_le_bytes(mapper.bytes[0x60..0x68].try_into().unwrap()), 8);
        assert_eq!(u64::from_le_bytes(mapper.bytes[0x68..0x70].try_into().unwrap()), 0x66);
        assert_eq!(u32::from_le_bytes(mapper.bytes[0x74..0x78].try_into().unwrap()), 0x77);
        assert_eq!(u64::from_le_bytes(mapper.bytes[0x490..0x498].try_into().unwrap()), 0x9000);
        assert_eq!(u64::from_le_bytes(mapper.bytes[0x390..0x398].try_into().unwrap()), 0x44);
        assert_eq!(u64::from_le_bytes(mapper.bytes[IRP_BANK_INPUT_ADDRESS_OFFSET
            ..IRP_BANK_INPUT_ADDRESS_OFFSET + 8].try_into().unwrap()), 0x10000);
        assert_eq!(u64::from_le_bytes(mapper.bytes[IRP_BANK_OUTPUT_ADDRESS_OFFSET
            ..IRP_BANK_OUTPUT_ADDRESS_OFFSET + 8].try_into().unwrap()), 0x20000);
    }

    #[test]
    fn unpublished_bank_returns_both_exact_pins_for_no_effect_rollback() {
        let (mut mapper, request, input, output) = fixture();
        let lane = mapper.lane;
        let transaction = mapper.transaction;
        let bank = HostedIrqIrpBank::stage(&mut mapper, lane,
            transaction, 2, request, 0x5000, 0x66, 0x77, 0x9000,
            input, output).unwrap();
        let (input, output) = bank.into_unpublished_pins().ok()
            .expect("idle bank must return both pins");
        assert_eq!((input.id, input.generation), (1, 3));
        assert_eq!((output.id, output.generation), (2, 4));

        let (mut mapper, request, input, output) = fixture();
        let lane = mapper.lane;
        let transaction = mapper.transaction;
        let mut published = HostedIrqIrpBank::stage(&mut mapper, lane,
            transaction, 2, request, 0x5000, 0x66, 0x77, 0x9000,
            input, output).unwrap();
        let dispatch = HostedIrqArenaToken {
            lane_generation: lane.lane_generation,
            transaction: transaction.transaction,
            sequence: 43,
            depth: 2,
            direction: HostedIrqLaneDirection::Dispatch,
        };
        assert!(published.bind_dispatch(dispatch));
        assert!(published.into_unpublished_pins().is_err(),
            "a published dispatch cannot roll back its target pool pins as no-effect");
    }

    #[test]
    fn published_bank_accepts_no_entry_retirement_only_for_exact_target_token() {
        let (mut mapper, request, input, output) = fixture();
        let lane = mapper.lane;
        let transaction = mapper.transaction;
        let mut bank = HostedIrqIrpBank::stage(&mut mapper, lane,
            transaction, 2, request, 0x5000, 0x66, 0x77, 0x9000,
            input, output).unwrap();
        let dispatch = HostedIrqArenaToken {
            lane_generation: lane.lane_generation,
            transaction: transaction.transaction,
            sequence: 43,
            depth: 2,
            direction: HostedIrqLaneDirection::Dispatch,
        };
        assert!(!bank.matches_acknowledged_dispatch(dispatch),
            "an idle staged bank has no dispatch to acknowledge");
        assert!(bank.bind_dispatch(dispatch));
        for stale in [
            HostedIrqArenaToken { sequence: dispatch.sequence + 1, ..dispatch },
            HostedIrqArenaToken { transaction: dispatch.transaction + 1, ..dispatch },
            HostedIrqArenaToken { lane_generation: dispatch.lane_generation + 1, ..dispatch },
        ] {
            assert!(!bank.matches_acknowledged_dispatch(stale));
        }
        assert!(bank.matches_acknowledged_dispatch(dispatch));
        assert!(bank.into_unpublished_pins().is_err(),
            "published pool owners remain separate from idle rollback");
    }

    #[test]
    fn rejects_stale_lane_wrong_length_and_reused_dispatch_token() {
        let (mut mapper, request, input, output) = fixture();
        let lane = mapper.lane;
        let transaction = mapper.transaction;
        let stale_lane = HostedIrqLaneIdentity { lane_generation: 12, ..lane };
        let stale_input = Pin { lane: stale_lane, ..input };
        assert!(matches!(HostedIrqIrpBank::stage(&mut mapper, lane,
            transaction, 2, request, 0x5000, 0x66, 0x77, 0x9000,
            stale_input, output), Err((HostedIrqIrpBankError::InvalidPin, _, _))));
        assert_eq!(mapper.bytes, [0; HOSTED_IRQ_ARENA_MARSHAL_BYTES]);

        let (_, _, input, output) = fixture();
        let short_output = Pin { len: 7, ..output };
        assert!(matches!(HostedIrqIrpBank::stage(&mut mapper, lane,
            transaction, 2, request, 0x5000, 0x66, 0x77, 0x9000,
            input, short_output), Err((HostedIrqIrpBankError::InvalidPin, _, _))));
        let (_, _, input, output) = fixture();
        let mut bank = HostedIrqIrpBank::stage(&mut mapper, lane, transaction,
            2, request, 0x5000, 0x66, 0x77, 0x9000, input, output).unwrap();
        let token = HostedIrqArenaToken {
            lane_generation: mapper.lane.lane_generation,
            transaction: mapper.transaction.transaction,
            sequence: 41, depth: 2, direction: HostedIrqLaneDirection::Dispatch,
        };
        assert!(!bank.bind_dispatch(HostedIrqArenaToken { lane_generation: 12, ..token }));
        assert!(!bank.bind_dispatch(HostedIrqArenaToken { transaction: 38, ..token }));
        assert!(!bank.bind_dispatch(HostedIrqArenaToken { sequence: 0, ..token }));
        assert!(bank.bind_dispatch(token));
        assert!(!bank.bind_dispatch(token), "one bank cannot be rebound to a recycled dispatch");
    }

    #[test]
    fn rejects_reused_physical_pool_allocation_even_at_a_different_address() {
        let (mut mapper, request, input, output) = fixture();
        let lane = mapper.lane;
        let transaction = mapper.transaction;
        let duplicate = Pin { id: input.id, generation: input.generation, ..output };
        assert!(matches!(HostedIrqIrpBank::stage(&mut mapper, lane, transaction,
            2, request, 0x5000, 0x66, 0x77, 0x9000, input, duplicate),
            Err((HostedIrqIrpBankError::InvalidPin, _, _))));
        assert_eq!(mapper.bytes, [0; HOSTED_IRQ_ARENA_MARSHAL_BYTES]);
    }

    #[test]
    fn root_mapper_stages_only_the_exact_idle_target_dispatch_page() {
        let (_, request, input, output) = fixture();
        let lane = input.lane;
        let config = HostedIrqArenaConfig {
            identity: lane, component_kpcr_va: 0x4000, stack_low: 0x8000,
            stack_high: 0x28_000, high_irql: 15,
        };
        let control = HostedIrqArenaControl::new(config).unwrap();
        control.worker_mark_ready(lane).unwrap();
        control.root_activate(lane).unwrap();
        let transaction = control.root_begin_transaction(lane,
            HostedIrqTransactionClass::Callback).unwrap();
        let primary = HostedIrqDispatchPage::new(lane);
        let target = HostedIrqDispatchPage::new(lane);
        // SAFETY: this test exclusively owns both idle pages and the active root transaction.
        unsafe {
            *primary.root_idle_marshal_ptr(&control, lane, transaction).unwrap() = 0xa5;
            let mut mapper = HostedIrqRootBankMapper::new(&control, &target, 2);
            let _bank = HostedIrqIrpBank::stage(&mut mapper, lane, transaction, 2,
                request, 0x5000, 0x66, 0x77, 0x9000, input, output).unwrap();
            let target_ptr = target.root_idle_marshal_ptr(&control, lane, transaction).unwrap();
            assert_eq!(core::slice::from_raw_parts(target_ptr.add(IRP_BANK_REQUEST_OFFSET),
                core::mem::size_of::<IrpDispatchRequest>()), bytemuck::bytes_of(&request));
            assert_eq!(*primary.root_idle_marshal_ptr(&control, lane, transaction).unwrap(), 0xa5);
        }
        control.root_finish_transaction(lane, transaction).unwrap();
    }

    #[test]
    fn lane_transfer_decodes_only_exact_staged_irp_and_disjoint_bounded_ranges() {
        let (mut mapper, request, input, output) = fixture();
        let lane = mapper.lane;
        let transaction = mapper.transaction;
        let _owner = HostedIrqIrpBank::stage(&mut mapper, lane, transaction, 2,
            request, 0x5000, 0x66, 0x77, 0x9000, input, output).unwrap();
        let expected = HostedIrqIrpBankTransfer {
            irp_id: 0x44, input_address: 0x10000, input_len: 4,
            output_address: 0x20000, output_len: 8,
        };
        assert_eq!(HostedIrqIrpBankTransfer::from_staged(&mapper.bytes, &request),
            Some(expected));
        mapper.bytes[0x390..0x398].copy_from_slice(&0x45u64.to_le_bytes());
        assert_eq!(HostedIrqIrpBankTransfer::from_staged(&mapper.bytes, &request), None);
        mapper.bytes[0x390..0x398].copy_from_slice(&0x44u64.to_le_bytes());
        mapper.bytes[0x58..0x60].copy_from_slice(&5u64.to_le_bytes());
        assert_eq!(HostedIrqIrpBankTransfer::from_staged(&mapper.bytes, &request), None);
        mapper.bytes[0x58..0x60].copy_from_slice(&4u64.to_le_bytes());
        mapper.bytes[IRP_BANK_OUTPUT_ADDRESS_OFFSET..IRP_BANK_OUTPUT_ADDRESS_OFFSET + 8]
            .copy_from_slice(&0x10002u64.to_le_bytes());
        assert_eq!(HostedIrqIrpBankTransfer::from_staged(&mapper.bytes, &request), None);
        mapper.bytes[IRP_BANK_OUTPUT_ADDRESS_OFFSET..IRP_BANK_OUTPUT_ADDRESS_OFFSET + 8]
            .copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(HostedIrqIrpBankTransfer::from_staged(&mapper.bytes, &request), None);
    }

    #[test]
    fn lane_transfer_requires_exact_authenticated_target_route_and_callback_transaction() {
        let (mut mapper, request, input, output) = fixture();
        let lane = mapper.lane;
        let transaction = mapper.transaction;
        let _owner = HostedIrqIrpBank::stage(&mut mapper, lane, transaction, 2,
            request, 0x5000, 0x66, 0x77, 0x9000, input, output).unwrap();
        assert!(HostedIrqIrpBankTransfer::from_staged_for_lane(
            &mapper.bytes, &request, lane, transaction).is_some());
        assert!(HostedIrqIrpBankTransfer::from_staged_for_lane(&mapper.bytes, &request,
            HostedIrqLaneIdentity { domain_id: lane.domain_id + 1, ..lane }, transaction).is_none());
        assert!(HostedIrqIrpBankTransfer::from_staged_for_lane(&mapper.bytes, &request,
            HostedIrqLaneIdentity { lane_generation: lane.lane_generation + 1, ..lane },
            transaction).is_none());
        assert!(HostedIrqIrpBankTransfer::from_staged_for_lane(&mapper.bytes, &request,
            lane, HostedIrqTransaction { class: HostedIrqTransactionClass::Dpc, ..transaction })
            .is_none());
    }
}
