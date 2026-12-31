//! Win7 x64 `KUSER_SHARED_DATA` byte layout and page initialization.

pub const PAGE_SIZE: usize = 0x1000;
/// Kernel-mode alias of the same physical page exposed to user mode at 0x7ffe0000.
pub const KERNEL_ALIAS_VA: u64 = 0xffff_f780_0000_0000;

pub const fn kernel_alias_offset(address: u64) -> Option<usize> {
    if address >= KERNEL_ALIAS_VA && address < KERNEL_ALIAS_VA + PAGE_SIZE as u64 {
        Some((address - KERNEL_ALIAS_VA) as usize)
    } else {
        None
    }
}

pub const TICK_COUNT_LOW_DEPRECATED: usize = 0x000;
pub const TICK_COUNT_MULTIPLIER: usize = 0x004;
pub const INTERRUPT_TIME: usize = 0x008;
pub const SYSTEM_TIME: usize = 0x014;
pub const TIME_ZONE_BIAS: usize = 0x020;
pub const TIME_ZONE_ID: usize = 0x240;
pub const IMAGE_NUMBER_LOW: usize = 0x02c;
pub const IMAGE_NUMBER_HIGH: usize = 0x02e;
pub const NT_SYSTEM_ROOT: usize = 0x030;
pub const NT_PRODUCT_TYPE: usize = 0x264;
pub const PRODUCT_TYPE_IS_VALID: usize = 0x268;
pub const NT_MAJOR_VERSION: usize = 0x26c;
pub const NT_MINOR_VERSION: usize = 0x270;
pub const PROCESSOR_FEATURES: usize = 0x274;
/// Session ID of the active physical console, shared with every process.
/// The pinned LiberNT kernel's `RtlSetActiveConsoleId` writes this field.
pub const ACTIVE_CONSOLE_ID: usize = 0x2d8;
pub const NUMBER_OF_PHYSICAL_PAGES: usize = 0x2e8;
pub const TICK_COUNT: usize = 0x320;
pub const COOKIE: usize = 0x330;
pub const ACTIVE_PROCESSOR_COUNT: usize = 0x3c0;
/// NT 10 x64 `KUSER_SHARED_DATA.XState.EnabledFeatures` in the pinned LiberNT ABI.
pub const XSTATE_ENABLED_FEATURES: usize = 0x3d8;

pub const PROCESSOR_FEATURE_COUNT: usize = 64;

/// Read the authoritative processor-feature byte from a mapped shared-data page.
///
/// # Safety
/// `page` must point to one readable `KUSER_SHARED_DATA` page for the duration of the read.
pub unsafe fn mapped_processor_feature_present(page: *const u8, feature: u32) -> bool {
    if feature as usize >= PROCESSOR_FEATURE_COUNT {
        return false;
    }
    unsafe { core::ptr::read_volatile(page.add(PROCESSOR_FEATURES + feature as usize)) != 0 }
}

/// Whether the shared data names a server: any `NT_PRODUCT_TYPE` but `NtProductWinNt`.
///
/// # Safety
/// `page` must point to one readable, aligned `KUSER_SHARED_DATA` page.
pub unsafe fn mapped_product_is_server(page: *const u8) -> bool {
    const NT_PRODUCT_WIN_NT: u32 = 1;
    unsafe { core::ptr::read_volatile(page.add(NT_PRODUCT_TYPE).cast::<u32>()) != NT_PRODUCT_WIN_NT }
}

/// `KUSER_SHARED_DATA.TimeZoneBias`: system time minus local time, in 100 ns.
///
/// # Safety
/// `page` must point to one readable, aligned `KUSER_SHARED_DATA` page.
pub unsafe fn mapped_time_zone_bias(page: *const u8) -> i64 {
    // The writer stores the low 64 bits with one write.
    unsafe { core::ptr::read_volatile(page.add(TIME_ZONE_BIAS).cast()) }
}

pub const TICK_COUNT_MULTIPLIER_ONE_MS: u32 = 1 << 24;

const KF_MMX: u32 = 0x0000_0100;
const KF_FXSR: u32 = 0x0000_0800;
const KF_XMMI: u32 = 0x0000_2000;
const KF_XMMI64: u32 = 0x0001_0000;
const KF_SSE3: u32 = 0x0008_0000;
const KF_CMPXCHG16B: u32 = 0x0010_0000;
const KF_NX_ENABLED: u32 = 0x8000_0000;

const PF_COMPARE_EXCHANGE_DOUBLE: usize = 2;
const PF_MMX_INSTRUCTIONS_AVAILABLE: usize = 3;
const PF_XMMI_INSTRUCTIONS_AVAILABLE: usize = 6;
const PF_RDTSC_INSTRUCTION_AVAILABLE: usize = 8;
const PF_PAE_ENABLED: usize = 9;
const PF_XMMI64_INSTRUCTIONS_AVAILABLE: usize = 10;
const PF_NX_ENABLED: usize = 12;
const PF_SSE3_INSTRUCTIONS_AVAILABLE: usize = 13;
const PF_COMPARE_EXCHANGE128: usize = 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaticInformation {
    pub nt_product_type: u32,
    pub nt_major_version: u32,
    pub nt_minor_version: u32,
    pub image_number_low: u16,
    pub image_number_high: u16,
    pub number_of_physical_pages: u32,
    pub active_processor_count: u32,
    pub processor_feature_bits: u32,
    pub cookie: u32,
}

/// Initializes a complete page snapshot. Dynamic clocks may later be refreshed in place.
pub fn initialize_page(
    page: &mut [u8; PAGE_SIZE],
    information: StaticInformation,
    interrupt_time_100ns: u64,
    system_time_100ns: u64,
    system_root: &[u8],
) {
    assert!(system_root.len() < 260 && system_root.iter().all(u8::is_ascii));
    page.fill(0);
    put_u32(page, TICK_COUNT_MULTIPLIER, TICK_COUNT_MULTIPLIER_ONE_MS);
    put_ksystem_time(page, INTERRUPT_TIME, interrupt_time_100ns);
    put_ksystem_time(page, SYSTEM_TIME, system_time_100ns);
    update_time_zone(page, 0, 0);
    put_u16(page, IMAGE_NUMBER_LOW, information.image_number_low);
    put_u16(page, IMAGE_NUMBER_HIGH, information.image_number_high);
    put_utf16_z(page, NT_SYSTEM_ROOT, system_root);
    put_u32(page, NT_PRODUCT_TYPE, information.nt_product_type);
    page[PRODUCT_TYPE_IS_VALID] = 1;
    put_u32(page, NT_MAJOR_VERSION, information.nt_major_version);
    put_u32(page, NT_MINOR_VERSION, information.nt_minor_version);
    page[PROCESSOR_FEATURES..PROCESSOR_FEATURES + PROCESSOR_FEATURE_COUNT]
        .copy_from_slice(&processor_features(information.processor_feature_bits));
    put_u32(
        page,
        NUMBER_OF_PHYSICAL_PAGES,
        information.number_of_physical_pages,
    );
    let tick_count_ms = interrupt_time_100ns / 10_000;
    put_ksystem_time(page, TICK_COUNT, tick_count_ms);
    put_u32(page, TICK_COUNT_LOW_DEPRECATED, tick_count_ms as u32);
    put_u32(page, COOKIE, information.cookie);
    put_u32(
        page,
        ACTIVE_PROCESSOR_COUNT,
        information.active_processor_count,
    );
}

/// Construct a new process snapshot with the currently published console ID.
pub fn initialize_page_with_active_console(
    page: &mut [u8; PAGE_SIZE],
    information: StaticInformation,
    interrupt_time_100ns: u64,
    system_time_100ns: u64,
    system_root: &[u8],
    active_console_id: u32,
) {
    initialize_page(page, information, interrupt_time_100ns, system_time_100ns, system_root);
    write_active_console_id(page, active_console_id);
}

/// Read the active console session from one complete shared-data page snapshot.
pub fn read_active_console_id(page: &[u8; PAGE_SIZE]) -> u32 {
    u32::from_le_bytes(
        page[ACTIVE_CONSOLE_ID..ACTIVE_CONSOLE_ID + 4]
            .try_into()
            .expect("the active-console field fits in a KUSER page"),
    )
}

/// Publish the active console session into one complete shared-data page snapshot.
///
/// A native publisher must atomically update every live process alias and the
/// kernel alias under its own ownership protocol. This byte-slice operation is
/// for constructing or updating an exclusively owned snapshot.
pub fn write_active_console_id(page: &mut [u8; PAGE_SIZE], session_id: u32) {
    page[ACTIVE_CONSOLE_ID..ACTIVE_CONSOLE_ID + 4]
        .copy_from_slice(&session_id.to_le_bytes());
}

/// Publish the console ID to an already mapped KUSER page with one aligned store.
///
/// # Safety
/// `page` must be a writable, 4-byte-aligned KUSER page owned by the caller.
pub unsafe fn publish_active_console_id(page: *mut u8, session_id: u32) {
    debug_assert_eq!(page as usize & 3, 0);
    unsafe { core::ptr::write_volatile(page.add(ACTIVE_CONSOLE_ID) as *mut u32, session_id) };
}

/// Publish the effective timezone fields consumed directly through `KUSER_SHARED_DATA`.
pub fn update_time_zone(page: &mut [u8; PAGE_SIZE], bias_100ns: i64, time_zone_id: u32) {
    put_ksystem_time(page, TIME_ZONE_BIAS, bias_100ns as u64);
    put_u32(page, TIME_ZONE_ID, time_zone_id);
}

/// Publish timezone fields to a live, concurrently readable shared-data page.
///
/// # Safety
/// `page` is an 8-byte-aligned, writable `KUSER_SHARED_DATA` page mapping.
pub unsafe fn publish_time_zone(page: *mut u8, bias_100ns: i64, time_zone_id: u32) {
    let bias = bias_100ns as u64;
    let high = (bias >> 32) as u32;
    debug_assert_eq!(page as usize & 7, 0);
    unsafe {
        // Readers retry unless High1 == High2. Publish High2 first, then Low+High1 atomically.
        core::ptr::write_volatile(page.add(TIME_ZONE_BIAS + 8) as *mut u32, high);
        core::ptr::write_volatile(page.add(TIME_ZONE_BIAS) as *mut u64, bias);
        core::ptr::write_volatile(page.add(TIME_ZONE_ID) as *mut u32, time_zone_id);
    }
}

/// Convert a native KUSER tick counter with its fixed-point multiplier to milliseconds.
pub fn tick_count_to_milliseconds(tick_count: u64, multiplier: u32) -> u32 {
    (tick_count.wrapping_mul(u64::from(multiplier)) >> 24) as u32
}

/// Read one concurrently published `KSYSTEM_TIME` value.
///
/// # Safety
/// `page.add(offset)` identifies a readable native `KSYSTEM_TIME`.
pub unsafe fn read_ksystem_time(page: *const u8, offset: usize) -> u64 {
    loop {
        if let Some(value) = unsafe { try_read_ksystem_time(page, offset) } {
            return value;
        }
        core::hint::spin_loop();
    }
}

/// Sample one `KSYSTEM_TIME` without waiting on a concurrent publisher.
///
/// # Safety
/// `page.add(offset)` identifies a readable native `KSYSTEM_TIME`.
pub unsafe fn try_read_ksystem_time(page: *const u8, offset: usize) -> Option<u64> {
    let high1 = unsafe { core::ptr::read_volatile(page.add(offset + 4) as *const u32) };
    let low = unsafe { core::ptr::read_volatile(page.add(offset) as *const u32) };
    let high2 = unsafe { core::ptr::read_volatile(page.add(offset + 8) as *const u32) };
    (high1 == high2).then_some((u64::from(high1) << 32) | u64::from(low))
}

/// Read the shared tick counter and apply the page's fixed-point multiplier.
///
/// # Safety
/// `page` identifies a readable native `KUSER_SHARED_DATA` page.
pub unsafe fn read_tick_count(page: *const u8) -> u32 {
    let ticks = unsafe { read_ksystem_time(page, TICK_COUNT) };
    let multiplier =
        unsafe { core::ptr::read_volatile(page.add(TICK_COUNT_MULTIPLIER) as *const u32) };
    tick_count_to_milliseconds(ticks, multiplier)
}

/// Return the enabled XState bits requested by the caller. The host publishes zero
/// until it supplies an OS-backed extended-state save/restore contract.
///
/// # Safety
/// `page` identifies a readable native `KUSER_SHARED_DATA` page.
pub unsafe fn read_enabled_extended_features(page: *const u8, mask: u64) -> u64 {
    let enabled = unsafe { core::ptr::read_volatile(page.add(XSTATE_ENABLED_FEATURES) as *const u64) };
    enabled & mask
}

/// Publish the dynamic clocks consumed directly through `KUSER_SHARED_DATA`.
///
/// # Safety
/// `page` is an 8-byte-aligned, writable `KUSER_SHARED_DATA` page mapping.
pub unsafe fn publish_clocks(page: *mut u8, interrupt_time_100ns: u64, system_time_100ns: u64) {
    let tick_count = interrupt_time_100ns / 10_000;
    debug_assert_eq!(page as usize & 7, 0);
    unsafe {
        publish_ksystem_time(page, INTERRUPT_TIME, interrupt_time_100ns);
        publish_ksystem_time(page, SYSTEM_TIME, system_time_100ns);
        publish_ksystem_time(page, TICK_COUNT, tick_count);
        core::ptr::write_volatile(
            page.add(TICK_COUNT_LOW_DEPRECATED) as *mut u32,
            tick_count as u32,
        );
    }
}

unsafe fn publish_ksystem_time(page: *mut u8, offset: usize, value: u64) {
    let high = (value >> 32) as u32;
    unsafe {
        // High2 marks the update first. Windows then uses one qword store even for the deliberately
        // unaligned SystemTime field; x86-64 keeps this cache-line-contained store coherent.
        core::ptr::write_volatile(page.add(offset + 8) as *mut u32, high);
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "mov qword ptr [{address}], {value}",
            address = in(reg) page.add(offset),
            value = in(reg) value,
            options(nostack, preserves_flags),
        );
        #[cfg(not(target_arch = "x86_64"))]
        {
            core::ptr::write_volatile(page.add(offset) as *mut u32, value as u32);
            core::ptr::write_volatile(page.add(offset + 4) as *mut u32, high);
        }
    }
}

pub fn processor_features(feature_bits: u32) -> [u8; PROCESSOR_FEATURE_COUNT] {
    let mut features = [0u8; PROCESSOR_FEATURE_COUNT];
    features[PF_COMPARE_EXCHANGE_DOUBLE] = 1;
    features[PF_RDTSC_INSTRUCTION_AVAILABLE] = 1;
    features[PF_PAE_ENABLED] = 1;
    features[PF_MMX_INSTRUCTIONS_AVAILABLE] = (feature_bits & KF_MMX != 0) as u8;
    features[PF_XMMI_INSTRUCTIONS_AVAILABLE] =
        (feature_bits & (KF_FXSR | KF_XMMI) == (KF_FXSR | KF_XMMI)) as u8;
    features[PF_XMMI64_INSTRUCTIONS_AVAILABLE] =
        (feature_bits & (KF_FXSR | KF_XMMI64) == (KF_FXSR | KF_XMMI64)) as u8;
    features[PF_NX_ENABLED] = (feature_bits & KF_NX_ENABLED != 0) as u8;
    features[PF_SSE3_INSTRUCTIONS_AVAILABLE] = (feature_bits & KF_SSE3 != 0) as u8;
    features[PF_COMPARE_EXCHANGE128] = (feature_bits & KF_CMPXCHG16B != 0) as u8;
    features
}

fn put_ksystem_time(page: &mut [u8], offset: usize, value: u64) {
    put_u32(page, offset, value as u32);
    put_u32(page, offset + 4, (value >> 32) as u32);
    put_u32(page, offset + 8, (value >> 32) as u32);
}

fn put_utf16_z(page: &mut [u8], offset: usize, ascii: &[u8]) {
    for (index, &byte) in ascii.iter().enumerate() {
        put_u16(page, offset + index * 2, byte as u16);
    }
    put_u16(page, offset + ascii.len() * 2, 0);
}

fn put_u16(page: &mut [u8], offset: usize, value: u16) {
    page[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(page: &mut [u8], offset: usize, value: u32) {
    page[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_alias_covers_only_the_shared_data_page() {
        assert_eq!(kernel_alias_offset(KERNEL_ALIAS_VA - 1), None);
        assert_eq!(kernel_alias_offset(KERNEL_ALIAS_VA), Some(0));
        assert_eq!(
            kernel_alias_offset(KERNEL_ALIAS_VA + SYSTEM_TIME as u64),
            Some(SYSTEM_TIME)
        );
        assert_eq!(
            kernel_alias_offset(KERNEL_ALIAS_VA + PAGE_SIZE as u64 - 1),
            Some(PAGE_SIZE - 1)
        );
        assert_eq!(kernel_alias_offset(KERNEL_ALIAS_VA + PAGE_SIZE as u64), None);
        assert_eq!(kernel_alias_offset(u64::MAX), None);
    }

    fn read_u32(page: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(page[offset..offset + 4].try_into().unwrap())
    }

    #[test]
    fn initializes_win7_x64_offsets_and_clocks() {
        let mut page = [0xcc; PAGE_SIZE];
        initialize_page(
            &mut page,
            StaticInformation {
                nt_product_type: 1,
                nt_major_version: 6,
                nt_minor_version: 1,
                image_number_low: 0x14c,
                image_number_high: 0x8664,
                number_of_physical_pages: 0x1_0000,
                active_processor_count: 4,
                processor_feature_bits: KF_MMX | KF_FXSR | KF_XMMI | KF_XMMI64 | KF_NX_ENABLED,
                cookie: 0xa3b1_c2d3,
            },
            1_230_000,
            0x01da_0000_0012_3456,
            b"C:\\reactos",
        );
        assert_eq!(
            u16::from_le_bytes(page[NT_SYSTEM_ROOT..NT_SYSTEM_ROOT + 2].try_into().unwrap()),
            b'C' as u16
        );
        assert_eq!(
            u16::from_le_bytes(page[NT_SYSTEM_ROOT + 6..NT_SYSTEM_ROOT + 8].try_into().unwrap()),
            b'r' as u16
        );
        assert_eq!(read_u32(&page, TICK_COUNT_MULTIPLIER), 1 << 24);
        assert_eq!(read_u32(&page, INTERRUPT_TIME), 1_230_000);
        assert_eq!(read_u32(&page, SYSTEM_TIME), 0x0012_3456);
        assert_eq!(read_u32(&page, NUMBER_OF_PHYSICAL_PAGES), 0x1_0000);
        assert_eq!(read_u32(&page, TICK_COUNT), 123);
        assert_eq!(read_u32(&page, COOKIE), 0xa3b1_c2d3);
        assert_eq!(read_u32(&page, ACTIVE_PROCESSOR_COUNT), 4);
        assert_eq!(page[PROCESSOR_FEATURES], 0);
        assert_eq!(
            page[PROCESSOR_FEATURES + PF_XMMI64_INSTRUCTIONS_AVAILABLE],
            1
        );
    }

    #[test]
    fn does_not_advertise_xsave_without_an_os_backed_flag() {
        const PF_XSAVE_ENABLED: usize = 17;
        let features = processor_features(u32::MAX);
        assert_eq!(features[PF_XSAVE_ENABLED], 0);
    }

    #[test]
    fn mapped_processor_feature_read_is_bounded_by_shared_data_layout() {
        let mut page = [0u8; PAGE_SIZE];
        page[PROCESSOR_FEATURES + 14] = 1;
        page[PROCESSOR_FEATURES + PROCESSOR_FEATURE_COUNT - 1] = 1;
        assert!(unsafe { mapped_processor_feature_present(page.as_ptr(), 14) });
        assert!(!unsafe { mapped_processor_feature_present(page.as_ptr(), 13) });
        assert!(unsafe {
            mapped_processor_feature_present(page.as_ptr(), (PROCESSOR_FEATURE_COUNT - 1) as u32)
        });
        assert!(!unsafe {
            mapped_processor_feature_present(page.as_ptr(), PROCESSOR_FEATURE_COUNT as u32)
        });
        assert!(!unsafe { mapped_processor_feature_present(page.as_ptr(), u32::MAX) });
    }

    #[test]
    fn enabled_extended_features_reads_the_pinned_nt10_field_and_masks_it() {
        #[repr(align(8))]
        struct AlignedPage([u8; PAGE_SIZE]);

        let mut page = AlignedPage([0u8; PAGE_SIZE]);
        assert_eq!(unsafe { read_enabled_extended_features(page.0.as_ptr(), !0) }, 0);
        page.0[XSTATE_ENABLED_FEATURES..XSTATE_ENABLED_FEATURES + 8]
            .copy_from_slice(&0b1011u64.to_le_bytes());
        assert_eq!(unsafe { read_enabled_extended_features(page.0.as_ptr(), 0b0110) }, 0b0010);
    }

    #[test]
    fn publishes_signed_timezone_bias_and_id() {
        #[repr(align(8))]
        struct AlignedPage([u8; PAGE_SIZE]);

        let mut page = AlignedPage([0u8; PAGE_SIZE]);
        unsafe { publish_time_zone(page.0.as_mut_ptr(), -36_000_000_000, 2) };
        assert_eq!(read_u32(&page.0, TIME_ZONE_BIAS), 0x9e3b_9800);
        assert_eq!(unsafe { mapped_time_zone_bias(page.0.as_ptr()) }, 0xffff_fff7_9e3b_9800_u64 as i64);
        assert_eq!(read_u32(&page.0, TIME_ZONE_BIAS + 4), 0xffff_fff7);
        assert_eq!(read_u32(&page.0, TIME_ZONE_BIAS + 8), 0xffff_fff7);
        assert_eq!(read_u32(&page.0, TIME_ZONE_ID), 2);
    }

    #[test]
    fn every_product_but_the_workstation_is_a_server() {
        #[repr(align(8))]
        struct AlignedPage([u8; PAGE_SIZE]);
        let mut page = AlignedPage([0u8; PAGE_SIZE]);
        for (product, server) in [(1, false), (2, true), (3, true)] {
            put_u32(&mut page.0, NT_PRODUCT_TYPE, product);
            assert_eq!(unsafe { mapped_product_is_server(page.0.as_ptr()) }, server);
        }
    }

    #[test]
    fn publishes_and_reads_live_clocks_with_native_tick_math() {
        #[repr(align(8))]
        struct AlignedPage([u8; PAGE_SIZE]);

        let mut page = AlignedPage([0u8; PAGE_SIZE]);
        let interrupt = 0x0000_0003_ffff_ffff;
        let system = 0x01da_0003_ffff_ffff;
        put_u32(
            &mut page.0,
            TICK_COUNT_MULTIPLIER,
            TICK_COUNT_MULTIPLIER_ONE_MS,
        );
        unsafe { publish_clocks(page.0.as_mut_ptr(), interrupt, system) };

        assert_eq!(
            unsafe { read_ksystem_time(page.0.as_ptr(), INTERRUPT_TIME) },
            interrupt
        );
        assert_eq!(
            unsafe { read_ksystem_time(page.0.as_ptr(), SYSTEM_TIME) },
            system
        );
        assert_eq!(
            read_u32(&page.0, TICK_COUNT_LOW_DEPRECATED),
            (interrupt / 10_000) as u32
        );
        assert_eq!(
            unsafe { read_tick_count(page.0.as_ptr()) },
            (interrupt / 10_000) as u32
        );
        for offset in [INTERRUPT_TIME, SYSTEM_TIME, TICK_COUNT] {
            assert_eq!(read_u32(&page.0, offset + 4), read_u32(&page.0, offset + 8));
        }
    }

    #[test]
    fn single_sample_declines_a_clock_during_high_word_publication() {
        #[repr(align(8))]
        struct AlignedPage([u8; PAGE_SIZE]);

        let mut page = AlignedPage([0; PAGE_SIZE]);
        let sample = |page: &AlignedPage| unsafe {
            try_read_ksystem_time(page.0.as_ptr(), INTERRUPT_TIME)
        };
        put_u32(&mut page.0, INTERRUPT_TIME + 4, 3);
        put_u32(&mut page.0, INTERRUPT_TIME + 8, 4);
        assert_eq!(sample(&page), None);
        put_u32(&mut page.0, INTERRUPT_TIME, 11);
        put_u32(&mut page.0, INTERRUPT_TIME + 4, 4);
        assert_eq!(sample(&page), Some((4u64 << 32) | 11));
    }

    #[test]
    fn tick_multiplier_conversion_wraps_to_the_native_ulong() {
        assert_eq!(
            tick_count_to_milliseconds(1234, TICK_COUNT_MULTIPLIER_ONE_MS),
            1234
        );
        assert_eq!(
            tick_count_to_milliseconds(u64::from(u32::MAX) + 2, TICK_COUNT_MULTIPLIER_ONE_MS),
            1
        );
    }
}
