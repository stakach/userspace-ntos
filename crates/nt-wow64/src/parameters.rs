//! The 32-bit `RTL_USER_PROCESS_PARAMETERS`.

use alloc::vec;
use alloc::vec::Vec;
use core::mem::{offset_of, size_of};

use nt_ntdll_layout::{
    RtlUserProcessParameters, UnicodeString, RTL_MAX_DRIVE_LETTERS, RTL_USER_PROC_PARAMS_NORMALIZED,
};

use crate::{Plain, UnicodeString32};

/// `CURDIR` of a 32-bit program.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CurrentDirectory32 {
    pub dos_path: UnicodeString32,
    pub handle: u32,
}

/// `RTL_DRIVE_LETTER_CURDIR` of a 32-bit program.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DriveLetterDirectory32 {
    pub flags: u16,
    pub length: u16,
    pub time_stamp: u32,
    pub dos_path: UnicodeString32,
}

/// `RTL_USER_PROCESS_PARAMETERS` of a 32-bit program.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Parameters32 {
    pub maximum_length: u32,
    pub length: u32,
    pub flags: u32,
    pub debug_flags: u32,
    pub console_handle: u32,
    pub console_flags: u32,
    pub standard_input: u32,
    pub standard_output: u32,
    pub standard_error: u32,
    pub current_directory: CurrentDirectory32,
    pub dll_path: UnicodeString32,
    pub image_path_name: UnicodeString32,
    pub command_line: UnicodeString32,
    pub environment: u32,
    pub starting_x: u32,
    pub starting_y: u32,
    pub count_x: u32,
    pub count_y: u32,
    pub count_chars_x: u32,
    pub count_chars_y: u32,
    pub fill_attribute: u32,
    pub window_flags: u32,
    pub show_window_flags: u32,
    pub window_title: UnicodeString32,
    pub desktop_info: UnicodeString32,
    pub shell_info: UnicodeString32,
    pub runtime_data: UnicodeString32,
    /// Empty in a new process: its loader fills them from the environment.
    pub current_directories: [DriveLetterDirectory32; RTL_MAX_DRIVE_LETTERS],
    pub environment_size: u32,
    pub environment_version: u32,
    pub package_dependency_data: u32,
    pub process_group_id: u32,
    pub loader_threads: u32,
    pub redirection_dll_name: UnicodeString32,
    pub heap_partition_name: UnicodeString32,
    pub default_threadpool_cpu_set_masks: u32,
    pub default_threadpool_cpu_set_mask_count: u32,
    pub default_threadpool_thread_maximum: u32,
    pub heap_memory_type_mask: u32,
}

const _: () = assert!(offset_of!(Parameters32, current_directory) == 0x24);
const _: () = assert!(offset_of!(Parameters32, dll_path) == 0x30);
const _: () = assert!(offset_of!(Parameters32, environment) == 0x48);
const _: () = assert!(offset_of!(Parameters32, window_title) == 0x70);
const _: () = assert!(offset_of!(Parameters32, current_directories) == 0x90);
const _: () = assert!(offset_of!(Parameters32, environment_size) == 0x290);
const _: () = assert!(offset_of!(Parameters32, process_group_id) == 0x29C);
const _: () = assert!(offset_of!(Parameters32, heap_memory_type_mask) == 0x2C0);
const _: () = assert!(size_of::<Parameters32>() == 0x2C4);

// SAFETY: `repr(C)`, u32 fields and pairs of u16: no padding.
unsafe impl Plain for Parameters32 {}

/// The strings a block carries, in the order they follow the structure.
fn strings(parameters: &RtlUserProcessParameters) -> [&UnicodeString; 8] {
    [
        &parameters.current_directory_dospath,
        &parameters.dll_path,
        &parameters.image_path_name,
        &parameters.command_line,
        &parameters.window_title,
        &parameters.desktop_info,
        &parameters.shell_info,
        &parameters.runtime_data,
    ]
}

/// Bytes of the 32-bit block for `native` with an environment of `environment` bytes. `None` when
/// a string is longer than its buffer or the block does not fit a 32-bit length.
pub fn block_bytes(native: &RtlUserProcessParameters, environment: usize) -> Option<u32> {
    let mut total = size_of::<Parameters32>();
    for string in strings(native) {
        if string.length > string.maximum_length {
            return None;
        }
        total += usize::from(string.maximum_length);
    }
    u32::try_from(total.checked_add(environment)?).ok()
}

/// Build the block that goes to `target`, [`block_bytes`] long, with absolute addresses.
///
/// `read` fills a buffer from a string of `native`, whose addresses are the caller's.
/// `region` is the size of the allocation at `target`.
pub fn build<E>(
    native: &RtlUserProcessParameters,
    environment: &[u8],
    target: u32,
    region: u32,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> Result<Option<Vec<u8>>, E> {
    let Some(total) = block_bytes(native, environment.len()) else {
        return Ok(None);
    };
    if region < total || target.checked_add(region).is_none() {
        return Ok(None);
    }
    let mut block = vec![0; total as usize];
    let mut offset = size_of::<Parameters32>();
    let mut placed = [UnicodeString32::default(); 8];
    for (string, place) in strings(native).into_iter().zip(&mut placed) {
        if string.maximum_length == 0 {
            continue;
        }
        let length = usize::from(string.length);
        if length != 0 {
            read(string.buffer, &mut block[offset..offset + length])?;
        }
        *place = UnicodeString32 {
            length: string.length,
            maximum_length: string.maximum_length,
            buffer: target + offset as u32,
        };
        offset += usize::from(string.maximum_length);
    }
    let [current_directory, dll_path, image_path_name, command_line, window_title, desktop_info, shell_info, runtime_data] =
        placed;
    block[offset..].copy_from_slice(environment);
    let parameters = Parameters32 {
        maximum_length: region,
        length: total,
        flags: native.flags | RTL_USER_PROC_PARAMS_NORMALIZED,
        debug_flags: native.debug_flags,
        // Handles are small or negative; both survive the cut to 32 bits.
        console_handle: native.console_handle as u32,
        console_flags: native.console_flags,
        standard_input: native.standard_input as u32,
        standard_output: native.standard_output as u32,
        standard_error: native.standard_error as u32,
        current_directory: CurrentDirectory32 {
            dos_path: current_directory,
            handle: native.current_directory_handle as u32,
        },
        dll_path,
        image_path_name,
        command_line,
        environment: if environment.is_empty() {
            0
        } else {
            target + offset as u32
        },
        starting_x: native.starting_x,
        starting_y: native.starting_y,
        count_x: native.count_x,
        count_y: native.count_y,
        count_chars_x: native.count_chars_x,
        count_chars_y: native.count_chars_y,
        fill_attribute: native.fill_attribute,
        window_flags: native.window_flags,
        show_window_flags: native.show_window_flags,
        window_title,
        desktop_info,
        shell_info,
        runtime_data,
        environment_size: environment.len() as u32,
        environment_version: native.environment_version as u32,
        process_group_id: native.process_group_id,
        loader_threads: native.loader_threads,
        default_threadpool_thread_maximum: native.default_threadpool_thread_maximum,
        heap_memory_type_mask: native.heap_memory_type_mask,
        ..Parameters32::zeroed()
    };
    block[..size_of::<Parameters32>()].copy_from_slice(parameters.as_bytes());
    Ok(Some(block))
}
