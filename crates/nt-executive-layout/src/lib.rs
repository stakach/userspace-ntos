//! # `nt-executive-layout` — the executive's virtual address plan
//!
//! The executive image runs in the root VSpace and in the VSpace of every component it
//! spawns. Each of those address spaces is divided into bands, and a band that grows or moves
//! must not reach its neighbours. This crate is where the bands are defined: the executive
//! takes its constants from here, [`root::REGIONS`] and [`component::REGIONS`] list them, and
//! both tables are checked for overlap when this crate compiles and again by its host tests.
//!
//! What the tables cover is every band from the file pool upward in the root VSpace, and, in
//! a component VSpace, the heap and the two bands placed against it. The root's fixed
//! mappings below the file pool (image, staging buffers, work cluster, per-process mirrors)
//! are one entry here and are laid out by the constants in the executive's `main.rs`. A
//! component's own image, pool and argument windows are declared by its spawner, which
//! refuses a heap region that overlaps another declared region.
#![no_std]

mod region;
pub use region::{first_overlap, is_ascending, Region};

pub const PAGE: u64 = 0x1000;
/// The span of one leaf page table.
pub const TABLE_SPAN: u64 = 0x20_0000;
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// Heap base of every VSpace that runs the executive image: the root and each spawned
/// component. One address serves both because the allocator's metadata words are addressed
/// absolutely from it by code the VSpaces share, and nothing outside the heap tells that code
/// which VSpace it is running in. How much is reserved above it is a separate concern per kind
/// of VSpace: [`ROOT_HEAP_RESERVATION_FRAMES`] and [`COMPONENT_HEAP_MAX_FRAMES`].
pub const HEAP_BASE: u64 = 0x0000_0100_1e00_0000;
/// The root executive's heap reservation in 4 KiB frames, including its transient lane.
/// Physical pages beyond the initial commitment are mapped only when allocations need them;
/// the leaf page tables for the whole reservation are built at boot, one 4 KiB table per
/// 2 MiB. 256 MiB is three times the 84 MiB of durable heap the first logon filled.
pub const ROOT_HEAP_RESERVATION_FRAMES: u64 = 65536;
/// The largest heap a spawned component may declare. A component's VSpace keeps this band
/// above [`HEAP_BASE`] clear of its other regions.
pub const COMPONENT_HEAP_MAX_FRAMES: u64 = 22528;

/// Where the executive image runs, in every VSpace that holds it.
pub const IMAGE_BASE: u64 = 0x0000_0100_0040_0000;
/// The most the executive image may occupy. The root's own low mappings lie above it.
pub const IMAGE_RESERVATION: u64 = 64 * MIB;

/// Hosted processes whose executive-side runtime windows have fixed addresses. They are the
/// process indices below the first dynamically admitted one.
pub const STATIC_PROCESS_COUNT: usize = 7;
/// Hosted process slots, static and dynamic. Each dynamic slot owns
/// [`DYNAMIC_RUNTIME_STRIDE`] of [`root::DYNAMIC_RUNTIME`], and every slot owns
/// [`WORKER_LANES_PER_PROCESS`] lanes of [`root::WORKER_MIRRORS`].
pub const HOSTED_PROCESS_LIMIT: usize = 32;
/// Thread lanes per hosted process.
pub const WORKER_LANES_PER_PROCESS: usize = 32;
/// Executive-side mirror window of one worker lane.
pub const WORKER_MIRROR_STRIDE: u64 = 0x4_0000;

/// One hosted process's demand-fill scratch window in the root VSpace.
pub const DEMAND_SCRATCH_WINDOW: u64 = 64 * MIB;
/// A dynamic process's scratch window followed by its stack, environment and heap mirrors.
pub const DYNAMIC_RUNTIME_STRIDE: u64 = 128 * MIB;

/// Upper bound of the address range the root shares with hosted-process private memory
/// numbering. Root-only bands that need no fixed relation to the heap sit above it.
pub const PRIVATE_VM_LIMIT: u64 = 0x0000_0100_4000_0000;

/// The end of user addresses, which is also the start of the system's (`MmUserProbeAddress` and
/// `MmSystemRangeStart`). win32k compares a pointer with it to learn whose the data is, so what
/// win32k allocates for itself has to lie above it.
pub const USER_ADDRESS_LIMIT: u64 = 0x0000_07ff_ffff_0000;

/// Bands of the root executive's VSpace.
pub mod root {
    use super::*;

    /// Image, staging buffers, work cluster and the per-process mirrors of the static
    /// processes. Laid out by the executive's own constants.
    pub const FIXED_LOW: Region =
        Region::spanning("fixed low mappings", 0x0000_0100_0000_0000, FILE_POOL.base);
    /// Bump pool the file-system loader maps file contents into.
    pub const FILE_POOL: Region = Region::new("file pool", 0x0000_0100_1500_0000, 48 * MIB);
    /// The root heap: durable pages committed on demand, then the transient lane at its top.
    pub const HEAP: Region =
        Region::new("root heap", HEAP_BASE, ROOT_HEAP_RESERVATION_FRAMES * PAGE);
    /// Demand-mapped provider argument leases.
    pub const PROVIDER_BULK_ARENA: Region =
        Region::new("provider bulk arena", 0x0000_0100_4400_0000, 64 * MIB);
    /// Window of the PE loader selftest.
    pub const PE_SCRATCH: Region =
        Region::new("PE loader scratch", PROVIDER_BULK_ARENA.end(), TABLE_SPAN);
    /// Root aliases of win32k lane stacks.
    pub const WIN32K_STACK_ALIASES: Region =
        Region::new("win32k stack aliases", PE_SCRATCH.end(), 8 * MIB);
    /// Reserve-only session views of win32k's `SEC_RESERVE` Sections: the global USER heap and
    /// every desktop heap. The win32k provider maps the same pages at the same addresses, and
    /// a page is backed only once it is committed.
    pub const WIN32K_SESSION_VIEWS: Region =
        Region::new("win32k session views", 0x0000_0100_4a00_0000, 96 * MIB);
    /// Root views of hosted driver images and their private windows.
    pub const DRIVER_HOST_VIEWS: Region = Region::spanning(
        "driver host views",
        0x0000_0100_5000_0000,
        0x0000_0101_5000_0000,
    );
    /// Root aliases of the hosted KUSER page, the debug filter page and exception-image
    /// snapshots.
    pub const DIAGNOSTIC_ALIASES: Region =
        Region::new("diagnostic aliases", DRIVER_HOST_VIEWS.end(), 32 * MIB);
    /// Root aliases of hosted driver worker lanes.
    pub const DRIVER_WORKER_ALIASES: Region =
        Region::new("driver worker aliases", 0x0000_0102_0000_0000, 4 * GIB);
    /// Root views of contiguous RAM leased to hosted drivers.
    pub const CONTIGUOUS_RAM_APERTURE: Region = Region::new(
        "contiguous RAM aperture",
        DRIVER_WORKER_ALIASES.end(),
        512 * MIB,
    );
    /// Mirrors of hosted worker lanes outside the legacy slots.
    pub const WORKER_MIRRORS: Region =
        Region::new("worker lane mirrors", 0x0000_0104_0000_0000, 4 * GIB);
    /// One [`DEMAND_SCRATCH_WINDOW`] per static process, indexed by process index. The windows
    /// have no fixed relation to the heap; they followed it until it needed their addresses.
    pub const STATIC_SCRATCH: Region = Region::new(
        "static process scratch windows",
        WORKER_MIRRORS.end(),
        STATIC_PROCESS_COUNT as u64 * DEMAND_SCRATCH_WINDOW,
    );
    /// Stack, environment and heap mirrors of the last static process.
    pub const SHELL_MIRRORS: Region =
        Region::new("shell process mirrors", STATIC_SCRATCH.end(), 4 * MIB);
    /// Virtual slots of owned scatter-gather graphs. They are mapped in driver-host VSpaces;
    /// the root keeps the same band clear.
    pub const DMA_GRAPH_SLOTS: Region =
        Region::new("DMA graph slots", 0x0000_0106_0000_0000, 256 * MIB);
    /// Private stacks and IPC buffers of native executive executor TCBs. The first page of
    /// each stack is deliberately left unmapped as a guard.
    pub const EXECUTOR_WORKERS: Region = Region::new(
        "executive executor workers",
        DMA_GRAPH_SLOTS.end(),
        TABLE_SPAN,
    );

    /// One guarded stack and private IPC page per physical executive worker.
    // Odd 128 KiB cells are reserved for independently scheduled fault supervisors.
    const EXECUTOR_WORKER_STRIDE: u64 = 0x4_0000;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct ExecutorWorkerSlot {
        pub guard: Region,
        pub stack: Region,
        pub ipc: Region,
    }

    /// The supervisor retains its own mapped stack and IPC page even after a diagnostic fault.
    pub const EXECUTOR_FAULT_SUPERVISOR: ExecutorWorkerSlot =
        match executor_fault_supervisor_slot(0) {
            Some(slot) => slot,
            None => panic!("diagnostic supervisor slot must fit the root address plan"),
        };

    /// A supervisor occupies the unused half of its worker's 256 KiB address cell.
    pub const fn executor_fault_supervisor_slot(index: usize) -> Option<ExecutorWorkerSlot> {
        if index >= (EXECUTOR_WORKERS.len / EXECUTOR_WORKER_STRIDE) as usize {
            return None;
        }
        let base = EXECUTOR_WORKERS.base + index as u64 * EXECUTOR_WORKER_STRIDE + 0x2_0000;
        Some(ExecutorWorkerSlot {
            guard: Region::new("executor fault supervisor guard", base, PAGE),
            stack: Region::new("executor fault supervisor stack", base + PAGE, 8 * PAGE),
            ipc: Region::new("executor fault supervisor IPC", base + 0x1_0000, PAGE),
        })
    }

    /// The first slot preserves the existing diagnostic worker mapping. A second worker can
    /// remain mapped alongside it, even if the diagnostic TCB is faulted and retained.
    pub const fn executor_worker_slot(index: usize) -> Option<ExecutorWorkerSlot> {
        if index >= (EXECUTOR_WORKERS.len / EXECUTOR_WORKER_STRIDE) as usize {
            return None;
        }
        // The bound above makes this cast and multiplication safe on every supported host.
        let base = EXECUTOR_WORKERS.base + index as u64 * EXECUTOR_WORKER_STRIDE;
        Some(ExecutorWorkerSlot {
            guard: Region::new("executor worker guard", base, PAGE),
            stack: Region::new("executor worker stack", base + PAGE, 8 * PAGE),
            ipc: Region::new("executor worker IPC", base + 0x1_0000, PAGE),
        })
    }

    /// Cells of the driver-turn executor pool (#382), one stride each. A driver turn runs a
    /// provider pump, which needs a far deeper stack than the typed workers' 32 KiB.
    pub const DRIVER_TURN_EXECUTORS: Region = Region::new(
        "driver-turn executors",
        EXECUTOR_WORKERS.end(),
        DRIVER_TURN_EXECUTOR_SLOTS as u64 * DRIVER_TURN_EXECUTOR_STRIDE,
    );
    /// Cells reserved for the driver-turn pool. Boot registers fewer; the rest let the pool
    /// grow by registration without moving a band.
    pub const DRIVER_TURN_EXECUTOR_SLOTS: usize = 8;
    const DRIVER_TURN_EXECUTOR_STRIDE: u64 = 0x10_0000;
    const DRIVER_TURN_STACK: u64 = 0x8_0000;

    /// One driver-turn executor's private pages. Every gap between them is an unmapped page,
    /// so each part faults instead of reaching its neighbour.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct DriverTurnExecutorSlot {
        /// Unmapped; a stack overflow faults here.
        pub guard: Region,
        pub stack: Region,
        pub ipc: Region,
        /// The member's fault supervisor (#382 step 2a): its own guarded stack and IPC page.
        pub supervisor: ExecutorWorkerSlot,
        /// The executor's rewindable transient allocation lane, carved downward from its end.
        pub transient: Region,
    }

    /// Cell layout: guard page, 512 KiB stack, unmapped page, IPC page, then the supervisor's
    /// unmapped guard page, its stack, an unmapped page, its IPC page, an unmapped page, and
    /// the transient lane to the end of the cell.
    pub const fn driver_turn_executor_slot(index: usize) -> Option<DriverTurnExecutorSlot> {
        if index >= DRIVER_TURN_EXECUTOR_SLOTS {
            return None;
        }
        let base = DRIVER_TURN_EXECUTORS.base + index as u64 * DRIVER_TURN_EXECUTOR_STRIDE;
        let stack = Region::new("driver-turn executor stack", base + PAGE, DRIVER_TURN_STACK);
        let ipc = Region::new("driver-turn executor IPC", stack.end() + PAGE, PAGE);
        let supervisor_guard = Region::new("driver-turn supervisor guard", ipc.end(), PAGE);
        let supervisor_stack = Region::new(
            "driver-turn supervisor stack",
            supervisor_guard.end(),
            EXECUTOR_FAULT_SUPERVISOR.stack.len,
        );
        let supervisor_ipc = Region::new(
            "driver-turn supervisor IPC",
            supervisor_stack.end() + PAGE,
            PAGE,
        );
        Some(DriverTurnExecutorSlot {
            guard: Region::new("driver-turn executor guard", base, PAGE),
            stack,
            ipc,
            supervisor: ExecutorWorkerSlot {
                guard: supervisor_guard,
                stack: supervisor_stack,
                ipc: supervisor_ipc,
            },
            transient: Region::spanning(
                "driver-turn executor transient lane",
                supervisor_ipc.end() + PAGE,
                base + DRIVER_TURN_EXECUTOR_STRIDE,
            ),
        })
    }

    /// Whether `address` lies in some driver-turn executor's transient lane.
    pub const fn in_driver_turn_transient_lane(address: u64) -> bool {
        if address < DRIVER_TURN_EXECUTORS.base || address >= DRIVER_TURN_EXECUTORS.end() {
            return false;
        }
        let index = ((address - DRIVER_TURN_EXECUTORS.base) / DRIVER_TURN_EXECUTOR_STRIDE) as usize;
        match driver_turn_executor_slot(index) {
            Some(slot) => address >= slot.transient.base,
            None => false,
        }
    }

    /// The root boot thread's own fault supervisor (#703): a guard page, its stack, an unmapped
    /// page, then its IPC page. It reports a root fault from a stack the root cannot exhaust.
    pub const ROOT_FAULT_SUPERVISOR_CELL: Region = Region::new(
        "root fault supervisor",
        DRIVER_TURN_EXECUTORS.end(),
        0x2_0000,
    );
    pub const ROOT_FAULT_SUPERVISOR: ExecutorWorkerSlot = ExecutorWorkerSlot {
        guard: Region::new(
            "root fault supervisor guard",
            ROOT_FAULT_SUPERVISOR_CELL.base,
            PAGE,
        ),
        stack: Region::new(
            "root fault supervisor stack",
            ROOT_FAULT_SUPERVISOR_CELL.base + PAGE,
            EXECUTOR_FAULT_SUPERVISOR.stack.len,
        ),
        ipc: Region::new(
            "root fault supervisor IPC",
            ROOT_FAULT_SUPERVISOR_CELL.base + 0x1_0000,
            PAGE,
        ),
    };
    const _: () =
        assert!(ROOT_FAULT_SUPERVISOR.ipc.base >= ROOT_FAULT_SUPERVISOR.stack.end() + PAGE);
    const _: () = assert!(ROOT_FAULT_SUPERVISOR.ipc.end() <= ROOT_FAULT_SUPERVISOR_CELL.end());

    /// One [`DYNAMIC_RUNTIME_STRIDE`] per dynamically admitted process. Nothing follows it
    /// below [`DISPLAY_WINDOW`], so the process limit can rise to the badge limit in place.
    pub const DYNAMIC_RUNTIME: Region = Region::new(
        "dynamic process runtime windows",
        0x0000_0107_0000_0000,
        (HOSTED_PROCESS_LIMIT - STATIC_PROCESS_COUNT) as u64 * DYNAMIC_RUNTIME_STRIDE,
    );

    /// The root's window onto the display adapter's memory BAR, in a PML4 branch of its own.
    pub const DISPLAY_WINDOW: Region =
        Region::new("display BAR window", 0x0000_0200_0000_0000, 512 * GIB);
    /// The pool of the win32k provider, at the same address in the root and in win32k.
    pub const PROVIDER_POOL: Region = Region::new("provider pool", 0x0000_0800_0000_0000, 8 * MIB);
    /// Demand-mapped large allocations of the win32k provider.
    pub const PROVIDER_LARGE_POOL: Region =
        Region::new("provider large pool", PROVIDER_POOL.end(), 64 * MIB);
    /// The stacks of win32k's lanes. They are mapped in win32k, which hands addresses on them to
    /// other providers; the root keeps the same band clear.
    pub const WIN32K_STACKS: Region =
        Region::new("win32k stacks", PROVIDER_LARGE_POOL.end(), 16 * MIB);
    /// Leased spans for retained device and firmware memory.
    pub const DEVICE_MAPPINGS: Region =
        Region::new("device mappings", 0x0000_4000_0000_0000, 4 * GIB);
    /// Process and thread object bodies, in a PML4 branch of their own.
    pub const PS_OBJECTS: Region = Region::new(
        "process and thread objects",
        0x0000_4080_0000_0000,
        512 * GIB,
    );

    /// Every band of the root VSpace, in ascending order.
    pub const REGIONS: &[Region] = &[
        FIXED_LOW,
        FILE_POOL,
        HEAP,
        PROVIDER_BULK_ARENA,
        PE_SCRATCH,
        WIN32K_STACK_ALIASES,
        WIN32K_SESSION_VIEWS,
        DRIVER_HOST_VIEWS,
        DIAGNOSTIC_ALIASES,
        DRIVER_WORKER_ALIASES,
        CONTIGUOUS_RAM_APERTURE,
        WORKER_MIRRORS,
        STATIC_SCRATCH,
        SHELL_MIRRORS,
        DMA_GRAPH_SLOTS,
        EXECUTOR_WORKERS,
        DRIVER_TURN_EXECUTORS,
        ROOT_FAULT_SUPERVISOR_CELL,
        DYNAMIC_RUNTIME,
        DISPLAY_WINDOW,
        PROVIDER_POOL,
        PROVIDER_LARGE_POOL,
        WIN32K_STACKS,
        DEVICE_MAPPINGS,
        PS_OBJECTS,
    ];

    const _: () = assert!(is_ascending(REGIONS));
    const _: () = assert!(USER_ADDRESS_LIMIT <= PROVIDER_POOL.base);
    const _: () =
        assert!(HEAP.base.is_multiple_of(TABLE_SPAN) && HEAP.len.is_multiple_of(TABLE_SPAN));
    // The heap's page tables are built at boot into the page directory the image already has;
    // the root does not build another directory before its heap exists.
    const _: () = assert!(HEAP.base / GIB == FIXED_LOW.base / GIB);
    const _: () = assert!((HEAP.end() - 1) / GIB == FIXED_LOW.base / GIB);
    const _: () = assert!(STATIC_SCRATCH.base.is_multiple_of(TABLE_SPAN));
    const _: () = assert!(DYNAMIC_RUNTIME.base.is_multiple_of(TABLE_SPAN));
    const _: () = assert!(HOSTED_PROCESS_LIMIT > STATIC_PROCESS_COUNT);
    // Every lane of every process has a mirror, whichever lanes keep legacy addresses.
    const _: () = assert!(
        (HOSTED_PROCESS_LIMIT * WORKER_LANES_PER_PROCESS) as u64 * WORKER_MIRROR_STRIDE
            <= WORKER_MIRRORS.len
    );
}

/// Bands of a hosted user process that lie among the addresses a driver host uses. A driver
/// reaches its caller's memory at the caller's own addresses (#1180), so none of these may meet
/// a [`component`] band.
pub mod client {
    use super::*;

    /// The process's ntdll. It shares the page directory of the other bands here, so a new
    /// process needs only its leaf page tables.
    pub const NTDLL: Region = Region::new("client ntdll", 0x0000_0100_0480_0000, 3 * TABLE_SPAN);
    /// The ANSI, OEM and case tables that the PEB names, in one page table.
    pub const NLS_TABLES: Region = Region::new("client NLS tables", NTDLL.end(), TABLE_SPAN);
    /// Target lane of one thread after the main one: stack, IPC buffer, TEB and trampoline.
    /// Every process has the same lanes, each in its own VSpace.
    pub const WORKER_LANE_STRIDE: u64 = 0x4_0000;
    pub const WORKER_LANES: Region = Region::new(
        "client worker lanes",
        0x0000_0100_157c_0000,
        WORKER_LANES_PER_PROCESS as u64 * WORKER_LANE_STRIDE,
    );
    /// The main thread's TEB, the PEB, the process parameters and the trampoline, in one page
    /// table. ntdll's system call stubs name the main TEB's address, so it does not move.
    pub const ENVIRONMENT: Region =
        Region::new("client environment", 0x0000_0100_1600_0000, TABLE_SPAN);

    /// Every such band, in ascending order.
    pub const REGIONS: &[Region] = &[NTDLL, NLS_TABLES, WORKER_LANES, ENVIRONMENT];

    /// Addresses at which a driver host or win32k has mappings of its own, or may get them. The
    /// executive places the bands above here; a process may place nothing else here, because no
    /// driver could reach it.
    pub const SYSTEM_RESERVED: &[Region] = &[
        Region::spanning(
            "system placements",
            root::FIXED_LOW.base,
            component::SHARED_BAND_END,
        ),
        root::DMA_GRAPH_SLOTS,
    ];
    const _: () = assert!(is_ascending(SYSTEM_RESERVED));
    const _: () = assert!(is_ascending(REGIONS));
}

/// Bands of a spawned executive-image component's VSpace that are placed against its heap.
pub mod component {
    use super::*;

    /// The executive image, which holds the driver host's entry and export code.
    pub const EXECUTIVE_IMAGE: Region =
        Region::new("executive image", IMAGE_BASE, IMAGE_RESERVATION);
    /// A driver host's image, pool, stack, data and shared pages, and its exception snapshot.
    pub const DRIVER_FIXED: Region = Region::spanning(
        "driver fixed mappings",
        0x0000_0100_0e00_0000,
        0x0000_0100_1040_0000,
    );
    /// Stacks and shared banks of a driver host's worker lanes.
    pub const DRIVER_WORKERS: Region = Region::spanning(
        "driver worker lanes",
        0x0000_0100_1100_0000,
        client::WORKER_LANES.base / TABLE_SPAN * TABLE_SPAN,
    );
    /// Windows a driver host maps device resources into, one page table each.
    pub const RESOURCE_WINDOWS: Region = Region::spanning(
        "device resource windows",
        client::ENVIRONMENT.end(),
        HEAP_BASE,
    );
    /// The most a component heap may occupy.
    pub const HEAP: Region = Region::new(
        "component heap",
        HEAP_BASE,
        COMPONENT_HEAP_MAX_FRAMES * PAGE,
    );
    /// Where the addresses begin that a process gets when it names none. Below, driver mappings
    /// and client mappings are mixed.
    pub const SHARED_BAND_END: u64 = 0x0000_0100_3000_0000;
    /// Provider views of section objects, above the user addresses like NT's session views.
    pub const SECTION_VIEWS: Region =
        Region::new("provider section views", 0x0000_0900_0000_0000, 64 * GIB);
    /// Pages of callers that the driver host has locked, above every address a caller can have.
    pub const LOCKED_PAGES: Region =
        Region::new("locked caller pages", root::PS_OBJECTS.end(), GIB);

    /// A driver host's own bands, in ascending order.
    pub const REGIONS: &[Region] = &[
        EXECUTIVE_IMAGE,
        DRIVER_FIXED,
        DRIVER_WORKERS,
        RESOURCE_WINDOWS,
        HEAP,
        SECTION_VIEWS,
        LOCKED_PAGES,
    ];

    /// Whether only the driver host itself has mappings at `address`.
    pub const fn driver_owns(address: u64) -> bool {
        let mut index = 0;
        while index < REGIONS.len() {
            if address >= REGIONS[index].base && address < REGIONS[index].end() {
                return true;
            }
            index += 1;
        }
        false
    }

    /// The band in which driver mappings and client mappings are mixed.
    pub const fn in_shared_band(address: u64) -> bool {
        address >= root::FIXED_LOW.base && address < SHARED_BAND_END
    }

    const _: () = assert!(is_ascending(REGIONS));
    const _: () = assert!(client::WORKER_LANES.end() <= client::ENVIRONMENT.base);
    const _: () = assert!(RESOURCE_WINDOWS.base.is_multiple_of(TABLE_SPAN));
    const _: () = assert!(HEAP.end() <= SHARED_BAND_END);
    const _: () = assert!(USER_ADDRESS_LIMIT <= SECTION_VIEWS.base);
    const _: () = assert!(SECTION_VIEWS.base.is_multiple_of(TABLE_SPAN));
}
