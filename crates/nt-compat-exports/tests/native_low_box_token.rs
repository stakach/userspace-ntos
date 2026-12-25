//! `NtCreateLowBoxToken` in the executive: its capture order, and what the kept handles keep
//! (#1105). The service source runs over a real token store and handle tables.

use nt_process::{Handle, HandleObject, ProcessId, ProcessManager};
use nt_security::{create_token::ClientMemory, AccessToken, Sid, TokenId, TokenStore};
use nt_syscall::ProcessorMode;

#[path = "../../../components/ntos-executive/src/exec_low_box_token.rs"]
mod low_box_token;
use low_box_token::LowBoxHandles;

const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_DATATYPE_MISALIGNMENT: u32 = 0x8000_0002;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
const STATUS_DEVICE_BUSY: u32 = 0x8000_0011;

fn nt_ulong_arg(value: u64) -> u32 {
    value as u32
}

const OUT: u64 = 0x10;
const PACKAGE: u64 = 0x100;
const CAPABILITIES: u64 = 0x200;
const HANDLES: u64 = 0x300;
const EVENT: HandleObject = HandleObject::Event(nt_types::ObjectId(5));

struct System(ProcessId);
impl System {
    fn process_id(&self) -> ProcessId {
        self.0
    }
}

struct Processes {
    tables: ProcessManager,
    system: ProcessId,
}
impl Processes {
    fn lookup_handle(&self, pid: ProcessId, handle: Handle) -> Option<HandleObject> {
        self.tables.lookup_handle(pid, handle)
    }
    fn initial_system_identity(&self) -> Option<System> {
        Some(System(self.system))
    }
}

struct Memory<'a>(&'a [u8]);
impl ClientMemory for Memory<'_> {
    fn read(&self, va: u64, dst: &mut [u8]) -> bool {
        // Nothing is mapped at NULL.
        let mapped = (va >= OUT).then_some(self.0);
        let bytes = mapped.and_then(|memory| memory.get(va as usize..va as usize + dst.len()));
        bytes.map(|bytes| dst.copy_from_slice(bytes)).is_some()
    }
}

struct ExecNtHandler {
    pm: Processes,
    pi: usize,
    caller: ProcessId,
    token_store: TokenStore,
    low_box_handles: LowBoxHandles,
    source: Handle,
    memory: Vec<u8>,
    references: u32,
    busy_closes: u32,
}

impl ExecNtHandler {
    fn new() -> Self {
        let mut tables = ProcessManager::new();
        let system = tables.create_process("System", None, None);
        let caller = tables.create_process("caller.exe", None, None);
        let mut token_store = TokenStore::new();
        let token = token_store.insert(AccessToken::user(7));
        let source = tables
            .insert_handle(caller, HandleObject::TokenObject(token), 2)
            .unwrap();
        let mut this = Self {
            pm: Processes { tables, system },
            pi: 3,
            caller,
            token_store,
            low_box_handles: LowBoxHandles::default(),
            source,
            memory: vec![0; 0x400],
            references: 0,
            busy_closes: 0,
        };
        this.put_sid(PACKAGE, &Sid::new(15, &[2, 1, 2, 3, 4, 5, 6, 7]));
        this
    }

    fn put_sid(&mut self, at: u64, sid: &Sid) {
        sid.write_native(&mut self.memory[at as usize..]).unwrap();
    }

    fn put_u64(&mut self, at: u64, value: u64) {
        self.memory[at as usize..at as usize + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn open_event(&mut self) -> Handle {
        self.references += 1;
        self.pm.tables.insert_handle(self.caller, EVENT, 3).unwrap()
    }

    fn close(&mut self, handle: Handle) {
        self.close_process_handle_checked(self.caller, u64::from(handle))
            .unwrap();
    }

    fn call(&mut self, capabilities: u64, handles: &[u64]) -> Result<Handle, u32> {
        for (index, handle) in handles.iter().enumerate() {
            self.put_u64(HANDLES + 8 * index as u64, *handle);
        }
        let args = [
            OUT,
            u64::from(self.source),
            8,
            0,
            PACKAGE,
            capabilities,
            CAPABILITIES,
            handles.len() as u64,
            HANDLES,
        ];
        self.call_args(&args)
    }

    fn call_args(&mut self, args: &[u64]) -> Result<Handle, u32> {
        let status = unsafe { self.nt_create_low_box_token(args, ProcessorMode::UserMode) };
        self.release_retired_low_box_handles();
        match status {
            0 => Ok(u64::from_le_bytes(self.memory[0x10..0x18].try_into().unwrap()) as Handle),
            status => Err(status),
        }
    }

    fn token(&self, handle: Handle) -> TokenId {
        match self.pm.lookup_handle(self.caller, handle) {
            Some(HandleObject::TokenObject(token)) => token,
            other => panic!("not a token: {other:?}"),
        }
    }

    // What the service takes from the rest of the executive.

    fn probe_user_output(&self, address: u64, length: usize) -> bool {
        address as usize + length <= self.memory.len()
    }
    fn capture_client<T>(
        &mut self,
        capture: impl FnOnce(&Memory<'_>) -> Result<T, u32>,
    ) -> Result<T, u32> {
        capture(&Memory(&self.memory))
    }
    unsafe fn capture_user<const N: usize>(&mut self, address: u64) -> Result<[u8; N], u32> {
        let mut bytes = [0; N];
        match Memory(&self.memory).read(address, &mut bytes) {
            true => Ok(bytes),
            false => Err(STATUS_ACCESS_VIOLATION),
        }
    }
    unsafe fn capture_user_u64(&mut self, address: u64) -> Result<u64, u32> {
        self.capture_user(address).map(u64::from_le_bytes)
    }
    fn capture_token_creator_security(&mut self, _: &[u8; 48]) -> Result<Option<Vec<u8>>, u32> {
        Ok(None)
    }
    fn token_id_for_handle(&self, handle: u64, access: u32) -> Result<TokenId, u32> {
        assert_eq!(access, 2, "the source is opened for TOKEN_DUPLICATE");
        match self.pm.lookup_handle(self.caller, handle as Handle) {
            Some(HandleObject::TokenObject(token)) => Ok(token),
            _ => Err(nt_process::STATUS_INVALID_HANDLE),
        }
    }
    fn pm_pid_for_pi(&self, pi: usize) -> Option<ProcessId> {
        (pi == self.pi).then_some(self.caller)
    }
    fn insert_service_token_security(
        &mut self,
        _: TokenId,
        _: ProcessorMode,
        _: bool,
        _: Option<&[u8]>,
    ) -> Result<(), u32> {
        Ok(())
    }
    unsafe fn insert_owned_token_handle(
        &mut self,
        pid: ProcessId,
        token: TokenId,
        access: u32,
        out: u64,
    ) -> u32 {
        let handle = self
            .insert_process_handle(pid, HandleObject::TokenObject(token), access)
            .unwrap();
        self.put_u64(out, u64::from(handle));
        0
    }
    fn insert_process_handle(
        &mut self,
        pid: ProcessId,
        object: HandleObject,
        access: u32,
    ) -> Result<Handle, u32> {
        self.pm.tables.insert_handle(pid, object, access)
    }
    fn retain_external_handle_reference(&mut self, object: HandleObject) -> Result<(), u32> {
        assert_eq!(object, EVENT);
        self.references += 1;
        Ok(())
    }
    fn release_external_handle_reference(&mut self, object: HandleObject) {
        assert_eq!(object, EVENT);
        self.references -= 1;
    }
    fn close_process_handle_checked(&mut self, pid: ProcessId, handle: u64) -> Result<bool, u32> {
        if pid == self.pm.system && self.busy_closes != 0 {
            self.busy_closes -= 1;
            return Err(STATUS_DEVICE_BUSY);
        }
        match self.pm.tables.take_handle(pid, handle as Handle)? {
            HandleObject::TokenObject(token) => {
                self.token_store.release(token)?;
            }
            object => self.release_external_handle_reference(object),
        }
        Ok(true)
    }
}

#[test]
fn a_kept_object_lives_until_the_last_token_of_the_package() {
    let mut h = ExecNtHandler::new();
    let event = h.open_event();
    let low_box = h.call(0, &[u64::from(event)]).unwrap();
    h.close(event);
    h.release_retired_low_box_handles();
    assert_eq!(h.references, 1);

    let token = h.token(low_box);
    let copy = h
        .token_store
        .duplicate(
            token,
            nt_security::TokenType::Primary,
            nt_security::SecurityImpersonationLevel::Anonymous,
            false,
        )
        .unwrap();
    h.close(low_box);
    h.release_retired_low_box_handles();
    assert_eq!(h.references, 1);

    h.token_store.release(copy).unwrap();
    h.busy_closes = 1;
    h.release_retired_low_box_handles();
    assert_eq!(
        h.references, 1,
        "a close that cannot run yet is tried again"
    );
    h.release_retired_low_box_handles();
    assert_eq!(h.references, 0);
}

#[test]
fn a_bad_handle_makes_no_token_and_keeps_nothing() {
    let mut h = ExecNtHandler::new();
    let event = h.open_event();
    let refused = h.call(0, &[u64::from(event), 0x7ffc]);
    assert_eq!(refused, Err(nt_process::STATUS_INVALID_HANDLE));
    assert_eq!(h.references, 1);
    assert_eq!(h.memory[OUT as usize..OUT as usize + 8], [0; 8]);
}

#[test]
fn the_token_gets_the_package_and_capabilities_it_was_asked_for() {
    let mut h = ExecNtHandler::new();
    let capability = Sid::new(15, &[3, 1]);
    h.put_sid(0x280, &capability);
    h.put_u64(CAPABILITIES, 0x280);
    h.put_u64(CAPABILITIES + 8, 4);
    let low_box = h.call(1, &[]).unwrap();
    let token = h.token_store.get(h.token(low_box)).unwrap();
    let low_box = token.low_box.as_ref().unwrap();
    assert_eq!(low_box.package, Sid::new(15, &[2, 1, 2, 3, 4, 5, 6, 7]));
    assert_eq!(low_box.capabilities.len(), 1);
    assert_eq!(low_box.capabilities[0].sid, capability);
    assert_eq!(low_box.capabilities[0].native_attributes(), 4);
}

#[test]
fn arguments_are_refused_before_anything_is_made() {
    let mut h = ExecNtHandler::new();
    let source = u64::from(h.source);
    let good = [OUT, source, 8, 0, PACKAGE, 0, 0, 0, 0];
    let with = |index: usize, value: u64| {
        let mut args = good;
        args[index] = value;
        args
    };
    for (args, status) in [
        (with(4, 0), STATUS_INVALID_PARAMETER),
        (with(0, OUT + 1), STATUS_DATATYPE_MISALIGNMENT),
        (with(0, 0x1000), STATUS_ACCESS_VIOLATION),
        (with(4, 0x1000), STATUS_ACCESS_VIOLATION),
        (with(5, 1), STATUS_ACCESS_VIOLATION),
        (with(7, 0x2000_0000), STATUS_INVALID_PARAMETER),
        (with(1, 0x7ffc), nt_process::STATUS_INVALID_HANDLE),
        (with(3, 0x200), STATUS_INVALID_PARAMETER),
    ] {
        assert_eq!(h.call_args(&args), Err(status), "{args:x?}");
    }
    h.put_sid(PACKAGE, &Sid::everyone());
    assert_eq!(h.call_args(&good), Err(STATUS_INVALID_PARAMETER));
    h.put_sid(PACKAGE, &Sid::new(15, &[2, 1]));
    assert_eq!(
        h.call_args(&good),
        Err(nt_security::STATUS_INVALID_PACKAGE_SID_LENGTH)
    );
}
