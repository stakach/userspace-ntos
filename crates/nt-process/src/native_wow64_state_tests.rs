use crate::{ProcessManager, Vec, STATUS_INVALID_HANDLE, STATUS_INVALID_IMAGE_FORMAT};
use nt_driver_test_fixtures::{minimal_pe, DEFAULT_IMAGE_BASE};
use nt_pe_loader::PeFile;

#[test]
fn wow64_pointer_requires_validated_image_and_exact_live_process_body() {
    let image = minimal_pe();
    let parsed = PeFile::parse(&image).unwrap();
    let mut manager = ProcessManager::new();
    let first = manager.create_process("first.exe", None, None);
    let second = manager.create_process("second.exe", None, None);
    assert!(manager.publish_process_kernel_object(first, 0x1000));
    assert!(manager.publish_process_kernel_object(second, 0x2000));

    assert_eq!(manager.process_wow64_pointer(first), Err(STATUS_INVALID_IMAGE_FORMAT));
    assert_eq!(
        manager.wow64_pointer_for_kernel_process_object(0x1000),
        Err(STATUS_INVALID_IMAGE_FORMAT)
    );
    assert_eq!(
        manager.wow64_pointer_for_kernel_process_object(0xDEAD),
        Err(STATUS_INVALID_HANDLE)
    );
    assert_eq!(manager.admit_validated_process_image(first, &parsed), Ok(()));
    assert_eq!(manager.process_wow64_pointer(first), Ok(0));
    assert_eq!(manager.process_machine(first), Ok(0x8664));
    assert_eq!(manager.process_machine(second), Err(STATUS_INVALID_IMAGE_FORMAT));
    assert_eq!(manager.process_machine(9999), Err(STATUS_INVALID_HANDLE));
    assert_eq!(manager.wow64_pointer_for_kernel_process_object(0x1000), Ok(0));
    assert_eq!(manager.process_wow64_pointer(second), Err(STATUS_INVALID_IMAGE_FORMAT));
    assert_eq!(
        manager.wow64_pointer_for_kernel_process_object(0x2000),
        Err(STATUS_INVALID_IMAGE_FORMAT)
    );
    assert_eq!(manager.admit_validated_process_image(first, &parsed), Ok(()));
    assert_eq!(manager.admit_validated_process_image(9999, &parsed), Err(STATUS_INVALID_HANDLE));
}

#[test]
fn image_section_process_inherits_validated_amd64_machine_proof() {
    let image = minimal_pe();
    let mut manager = ProcessManager::new();
    let section = manager
        .create_image_section("section.exe", &image, DEFAULT_IMAGE_BASE)
        .unwrap();
    let process = manager.create_process("section.exe", None, Some(section));
    assert_eq!(manager.process_wow64_pointer(process), Ok(0));
}

#[test]
fn designated_initial_system_has_native_kernel_architecture_proof() {
    let mut manager = ProcessManager::new();
    let system = manager.create_process("System", None, None);
    let thread = manager.create_thread(system, 0, 0, true).unwrap();
    assert_eq!(manager.process_wow64_pointer(system), Err(STATUS_INVALID_IMAGE_FORMAT));
    manager.designate_initial_system(system, thread).unwrap();
    assert_eq!(manager.process_wow64_pointer(system), Ok(0));
}

/// The AMD64 fixture's headers as those of an i386 program.
fn i386_program() -> Vec<u8> {
    let mut image = minimal_pe();
    let nt = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
    let optional = nt + 24;
    let (entry, size) = (image[optional + 16..optional + 20].to_vec(), image[optional + 56..optional + 64].to_vec());
    let length = usize::from(u16::from_le_bytes([image[nt + 20], image[nt + 21]]));
    let (alignments, subsystem) =
        (image[optional + 32..optional + 40].to_vec(), image[optional + 68..optional + 70].to_vec());
    image[nt + 4..nt + 6].copy_from_slice(&0x014c_u16.to_le_bytes());
    image[optional..optional + length].fill(0);
    image[optional..optional + 2].copy_from_slice(&0x010b_u16.to_le_bytes());
    image[optional + 16..optional + 20].copy_from_slice(&entry);
    image[optional + 28..optional + 32].copy_from_slice(&0x0040_0000_u32.to_le_bytes());
    image[optional + 32..optional + 40].copy_from_slice(&alignments);
    image[optional + 56..optional + 64].copy_from_slice(&size);
    image[optional + 68..optional + 70].copy_from_slice(&subsystem);
    image
}

#[test]
fn a_wow64_process_answers_with_its_32_bit_peb() {
    let image = i386_program();
    let parsed = PeFile::parse_program(&image).unwrap();
    let mut manager = ProcessManager::new();
    let process = manager.create_process("program.exe", None, None);
    assert!(manager.publish_process_kernel_object(process, 0x1000));
    assert!(!manager.set_wow64_peb(process, 0x7ffd_f000));
    manager.admit_validated_process_image(process, &parsed).unwrap();
    assert_eq!(manager.process_machine(process), Ok(0x014c));
    // Zero would say that the process is native.
    assert_eq!(manager.process_wow64_pointer(process), Err(STATUS_INVALID_IMAGE_FORMAT));
    assert!(manager.set_wow64_peb(process, 0x7ffd_f000));
    assert_eq!(manager.process_wow64_pointer(process), Ok(0x7ffd_f000));
    assert_eq!(manager.peb32_for_kernel_process_object(0x1000), Ok(0x7ffd_f000));
}

#[test]
fn a_native_process_takes_no_32_bit_peb() {
    let image = minimal_pe();
    let parsed = PeFile::parse(&image).unwrap();
    let mut manager = ProcessManager::new();
    let process = manager.create_process("program.exe", None, None);
    manager.admit_validated_process_image(process, &parsed).unwrap();
    assert!(!manager.set_wow64_peb(process, 0x7ffd_f000));
    assert_eq!(manager.process_wow64_pointer(process), Ok(0));
}
