use nt_ntdll_layout::{ClientId, Peb, RtlUserProcessParameters, UnicodeString};
use nt_wow64::peb::{fill_page, Wow64Info};
use nt_wow64::teb::{teb64_links, Stack32, CPU_AREA_SLOT};
use nt_wow64::{parameters, AboveFourGigabytes, Parameters32, Peb32, Plain, Teb32};

const TEB64: u64 = 0x7FFD_B000;
const PEB32: u32 = 0x7FFD_A000;

fn zeroed<T>() -> T {
    // SAFETY: used for layout structures that consist of integers only.
    unsafe { core::mem::zeroed() }
}

#[test]
fn both_tebs_point_at_each_other() {
    let stack = Stack32 {
        base: 0x0013_0000,
        limit: 0x0012_C000,
        allocation: 0x0003_0000,
    };
    let client = ClientId {
        unique_process: 0x3A8,
        unique_thread: 0x3AC,
    };
    let teb32 = Teb32::new(TEB64, &client, PEB32, stack).unwrap();
    let address = TEB64 as u32 + 0x2000;
    assert_eq!(teb32.self_address, address);
    assert_eq!(teb32.exception_list, u32::MAX);
    assert_eq!(
        (
            teb32.stack_base,
            teb32.stack_limit,
            teb32.deallocation_stack
        ),
        (0x0013_0000, 0x0012_C000, 0x0003_0000)
    );
    assert_eq!(teb32.client_id, [0x3A8, 0x3AC]);
    assert_eq!(teb32.real_client_id, [0x3A8, 0x3AC]);
    assert_eq!(teb32.process_environment_block, PEB32);
    assert_eq!(teb32.static_unicode_string.maximum_length, 522);
    assert_eq!(teb32.static_unicode_string.buffer, address + 0xC00);
    assert_eq!(teb32.gdi_batch_count, TEB64 as u32);
    assert_eq!(teb32.wow_teb_offset, -0x2000);

    assert_eq!(
        teb64_links(TEB64),
        ((0, u64::from(address)), (0x180C, 0x2000))
    );
    assert_eq!(CPU_AREA_SLOT, 0x1488);
    let stack = Stack32 {
        base: 3,
        limit: 2,
        allocation: 1,
    };
    assert_eq!(stack.teb_fields(), [(4, 3), (8, 2), (0xE0C, 1)]);
}

#[test]
fn a_teb_pair_must_be_below_four_gigabytes() {
    let client: ClientId = zeroed();
    let make = |teb64| Teb32::new(teb64, &client, PEB32, Stack32::default()).map(|_| ());
    assert_eq!(make(0xFFFF_D000), Ok(()));
    assert_eq!(make(0xFFFF_E000), Err(AboveFourGigabytes(0x1_0000_0FFF)));
    assert!(make(0x100_0000_0000).is_err());
}

fn native_peb() -> Peb {
    let mut peb: Peb = zeroed();
    peb.flags_bytes = [0, 0, 1, 0];
    peb.mutant = u64::MAX;
    peb.image_base_address = 0x0040_0000;
    peb.ansi_code_page_data = 0x7F00_0000;
    peb.oem_code_page_data = 0x7F01_0000;
    peb.unicode_case_table_data = 0x7F02_0000;
    peb.number_of_processors = 4;
    peb.nt_global_flag = 0x70;
    peb.critical_section_timeout = -25_920_000_000_000;
    peb.heap_segment_reserve = 0x10_0000;
    peb.heap_segment_commit = 0x2000;
    peb.heap_decommit_total_free_threshold = 0x1_0000;
    peb.heap_decommit_free_block_threshold = 0x1000;
    peb.os_major_version = 10;
    peb.os_build_number = 26100;
    peb.os_platform_id = 2;
    peb.image_subsystem = 3;
    peb.image_subsystem_major_version = 5;
    peb.active_process_affinity_mask = 0xF;
    peb.session_id = 1;
    peb.process_parameters = 0x100_0000_0000;
    peb
}

#[test]
fn the_32_bit_peb_page_follows_the_native_peb() {
    let mut page = [0xA5; 0x1000];
    fill_page(&mut page, PEB32, &native_peb()).unwrap();
    let peb = Peb32::from_bytes(&page).unwrap();
    assert_eq!(peb.flags_bytes, [0, 0, 1, 0]);
    assert_eq!((peb.mutant, peb.image_base_address), (u32::MAX, 0x40_0000));
    assert_eq!(peb.ansi_code_page_data, 0x7F00_0000);
    assert_eq!(peb.unicode_case_table_data, 0x7F02_0000);
    let [low, high] = peb.critical_section_timeout.map(u64::from);
    assert_eq!((high << 32 | low) as i64, -25_920_000_000_000);
    assert_eq!(
        (peb.heap_segment_reserve, peb.heap_segment_commit),
        (0x10_0000, 0x2000)
    );
    assert_eq!((peb.os_major_version, peb.os_build_number), (10, 26100));
    assert_eq!((peb.image_subsystem, peb.session_id), (3, 1));
    // Not the 64-bit block: the creator links the 32-bit one.
    assert_eq!((peb.process_parameters, peb.ldr), (0, 0));

    let info = Wow64Info::from_bytes(&page[0x480..]).unwrap();
    assert_eq!(info.native_system_page_size, 0x1000);
    assert_eq!(
        (info.native_machine_type, info.emulated_machine_type),
        (0x8664, 0x14C)
    );
    assert_eq!(peb.process_heaps, PEB32 + 0x4A8);
    assert_eq!(peb.maximum_number_of_heaps, (0x1000 - 0x4A8) / 4);
    assert!(
        page[0x4A8..].iter().all(|byte| *byte == 0),
        "an empty heap list"
    );
}

#[test]
fn a_shared_table_above_four_gigabytes_is_refused() {
    let mut native = native_peb();
    native.oem_code_page_data = 0x100_1000_0000;
    assert_eq!(
        fill_page(&mut [0; 0x1000], PEB32, &native),
        Err(AboveFourGigabytes(0x100_1000_0000))
    );
}

/// A caller's memory: each string is `address -> text`.
struct Caller(Vec<(u64, Vec<u8>)>);

impl Caller {
    fn string(&mut self, text: &str, spare: u16) -> UnicodeString {
        let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut string: UnicodeString = zeroed();
        string.length = bytes.len() as u16;
        string.maximum_length = string.length + spare;
        string.buffer = 0x200_0000_0000 + self.0.len() as u64 * 0x1_0000;
        self.0.push((string.buffer, bytes));
        string
    }

    fn read(&self, address: u64, into: &mut [u8]) -> Result<(), u32> {
        let (_, bytes) = self.0.iter().find(|(at, _)| *at == address).ok_or(5u32)?;
        into.copy_from_slice(bytes);
        Ok(())
    }
}

fn text_at(block: &[u8], target: u32, string: nt_wow64::UnicodeString32) -> String {
    let start = (string.buffer - target) as usize;
    let units: Vec<u16> = block[start..start + usize::from(string.length)]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|unit| u16::from_le_bytes(*unit))
        .collect();
    String::from_utf16(&units).unwrap()
}

#[test]
fn the_parameter_block_is_complete_and_addresses_itself() {
    const TARGET: u32 = 0x0001_0000;
    let mut caller = Caller(Vec::new());
    let mut native: RtlUserProcessParameters = zeroed();
    native.current_directory_dospath = caller.string("C:\\", 514);
    native.current_directory_handle = 0x24;
    native.image_path_name = caller.string("C:\\Windows\\SysWOW64\\cmd.exe", 2);
    native.command_line = caller.string("cmd /c ver", 2);
    native.desktop_info = caller.string("WinSta0\\Default", 2);
    native.flags = 0x4000;
    native.console_handle = -2i64 as u64;
    native.standard_output = 0x1C;
    native.show_window_flags = 5;
    native.process_group_id = 0x3A8;
    let environment: Vec<u8> = "A=1\0\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();

    let total = parameters::block_bytes(&native, environment.len()).unwrap();
    assert_eq!(total, 0x2C4 + 520 + 56 + 22 + 32 + 10);
    let block = parameters::build(&native, &environment, TARGET, 0x1000, |at, into| {
        caller.read(at, into)
    })
    .unwrap()
    .unwrap();
    assert_eq!(block.len(), total as usize);
    let built = Parameters32::from_bytes(&block).unwrap();
    assert_eq!((built.maximum_length, built.length), (0x1000, total));
    assert_eq!(built.flags, 0x4001, "normalized");
    assert_eq!(built.console_handle, -2i32 as u32);
    assert_eq!((built.standard_output, built.show_window_flags), (0x1C, 5));
    assert_eq!(built.process_group_id, 0x3A8);
    assert_eq!(built.current_directory.handle, 0x24);
    assert_eq!(
        text_at(&block, TARGET, built.current_directory.dos_path),
        "C:\\"
    );
    assert_eq!(built.current_directory.dos_path.maximum_length, 520);
    assert_eq!(
        text_at(&block, TARGET, built.image_path_name),
        "C:\\Windows\\SysWOW64\\cmd.exe"
    );
    assert_eq!(text_at(&block, TARGET, built.command_line), "cmd /c ver");
    assert_eq!(
        text_at(&block, TARGET, built.desktop_info),
        "WinSta0\\Default"
    );
    assert_eq!(
        built.runtime_data,
        Default::default(),
        "no buffer, no address"
    );
    assert_eq!(built.environment_size as usize, environment.len());
    assert_eq!(
        block[(built.environment - TARGET) as usize..],
        environment[..]
    );
}

#[test]
fn a_block_that_cannot_exist_is_refused() {
    let mut caller = Caller(Vec::new());
    let mut native: RtlUserProcessParameters = zeroed();
    native.command_line = caller.string("cmd", 2);
    let build = |native: &RtlUserProcessParameters, target, region| {
        parameters::build(native, &[], target, region, |at, into| {
            caller.read(at, into)
        })
        .map(|block| block.is_some())
    };
    assert_eq!(build(&native, 0x1_0000, 0x1000), Ok(true));
    assert_eq!(
        build(&native, 0x1_0000, 0x2C4),
        Ok(false),
        "the region is too small"
    );
    assert_eq!(build(&native, 0xFFFF_F000, 0x1000), Ok(false));
    let mut longer = native;
    longer.command_line.length = longer.command_line.maximum_length + 2;
    assert_eq!(build(&longer, 0x1_0000, 0x1000), Ok(false));
    let mut unreadable = native;
    unreadable.command_line.buffer = 1;
    assert_eq!(build(&unreadable, 0x1_0000, 0x1000), Err(5));
}
