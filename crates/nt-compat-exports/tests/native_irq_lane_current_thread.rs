//! #1386: a driver reads its current thread from `gs:[0x188]`. The interrupt/DPC lane left that
//! zero, so the framework took a free lock (owner 0) for its own and deferred its DPC for ever.
//! Runs the production publication of the lane's processor block.

mod compiled_module;

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn slice(from: &str, to: &str) -> &'static str {
    let start = LAUNCH.find(from).unwrap();
    &LAUNCH[start..start + LAUNCH[start..].find(to).unwrap()]
}

#[test]
fn a_dpc_reads_its_processors_idle_thread() {
    let offsets = slice("const HOSTED_IRQ_LANE_KPCR_MAGIC: u64", "\n#[inline]");
    let publish = slice(
        "unsafe fn hosted_irq_lane_publish_context(",
        "\nfn hosted_irq_lane_protocol_fault(",
    )
    .replace("unsafe fn", "pub unsafe fn")
    .replace("FSD_WORKER_VADDR", "lane()")
    .replace("crate::ps_bootstrap", "ps_bootstrap");
    let module = format!("use super::*;\n{offsets}\n{publish}");
    compiled_module::run("irq-lane-current-thread", &[], SUPPORT, &module, CASES);
}

const SUPPORT: &str = r##"
pub use core::ptr::write_volatile;
pub use core::sync::atomic::{compiler_fence, AtomicU64, Ordering};
pub static LANE: AtomicU64 = AtomicU64::new(0);
pub fn lane() -> u64 { LANE.load(Ordering::Relaxed) }
pub const FSD_WORKER_SCRATCH_OFFSET: u64 = 0;
pub fn hosted_irq_lane_protocol_fault(_: u64) -> ! { panic!("protocol fault") }
pub mod ps_bootstrap {
    pub struct IdleProjection;
    impl IdleProjection {
        pub fn thread_body(&self, processor: u32) -> Option<u64> {
            [0x7000, 0x8000].get(processor as usize).copied()
        }
    }
    pub fn idle_projection() -> Option<IdleProjection> { Some(IdleProjection) }
}
pub mod nt_hosted_runtime {
    pub const KPCR_CURRENT_THREAD: u64 = 0x188;
    pub const KPCR_PROCESSOR_NUMBER: u64 = 0x1a4;
    #[derive(Clone, Copy)]
    pub struct HostedIrqLaneIdentity { pub domain_id: u64, pub domain_cookie: u64, pub lane_generation: u64 }
    #[derive(Clone, Copy)]
    pub struct HostedIrqTransaction { pub transaction: u64, pub class: u32 }
    #[derive(Clone, Copy)]
    pub struct HostedIrqGrantIdentity { pub grant_id: u64, pub grant_generation: u64 }
}
"##;

const CASES: &str = r##"
use nt_hosted_runtime::*;
#[test]
fn the_block_names_the_idle_thread_of_the_lanes_processor() {
    let mut block = [0u64; 512];
    LANE.store(block.as_mut_ptr() as u64, Ordering::Relaxed);
    unsafe {
        module::hosted_irq_lane_publish_context(
            0x1234,
            1,
            HostedIrqLaneIdentity { domain_id: 5, domain_cookie: 6, lane_generation: 7 },
            HostedIrqTransaction { transaction: 8, class: 2 },
            0,
            9,
            HostedIrqGrantIdentity { grant_id: 10, grant_generation: 11 },
        );
        assert_eq!(block.as_ptr().add(0x188 / 8).read_volatile(), 0x8000);
        assert_eq!(block.as_ptr().cast::<u32>().add(0x1a4 / 4).read_volatile(), 1);
        assert_eq!(block.as_ptr().add(0x10 / 8).read_volatile(), 5);
        // After the DPC the lane still runs in the idle thread, never in thread 0.
        module::hosted_irq_lane_clear_context();
        assert_eq!(block.as_ptr().read_volatile(), 0);
        assert_eq!(block.as_ptr().add(0x188 / 8).read_volatile(), 0x8000);
    }
}
"##;
