use nt_kernel_exec::processor_topology::{
    dpc_number_for_target, dpc_processor, processor_number_for_index,
};

#[test]
fn a_dpc_runs_on_the_processor_its_driver_chose() {
    for index in 0..4 {
        let encoded = processor_number_for_index(4, index).unwrap();
        let number = dpc_number_for_target(4, encoded).unwrap();
        assert_eq!(number, 64 + index as u16);
        assert_eq!(dpc_processor(4, number, 0), Some(index as u8));
    }
    assert_eq!(dpc_processor(4, 0, 2), Some(2), "without a target it stays where it was queued");
}

#[test]
fn only_a_processor_that_runs_can_be_chosen() {
    assert_eq!(dpc_number_for_target(4, 4 << 16), None);
    assert_eq!(dpc_number_for_target(4, 1), None, "another group");
    assert_eq!(dpc_number_for_target(4, 1 << 24), None, "the reserved byte");
    assert_eq!(dpc_processor(4, 68, 0), None);
    assert_eq!(dpc_processor(4, u16::MAX, 0), None);
}
