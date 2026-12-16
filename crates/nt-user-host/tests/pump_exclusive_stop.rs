use nt_user_host::pump_exclusive_stop::PumpExclusiveStop;

#[test]
fn receive_and_provider_wait_own_distinct_exclusive_stop_payloads() {
    let receive = PumpExclusiveStop::<u32, u64>::Receive(0x1234);
    assert_eq!(receive.receive(), Some(0x1234));
    assert_eq!(receive.provider_wait(), None);
    assert_eq!(receive.clear_provider_wait(), receive);

    let provider = PumpExclusiveStop::<u32, u64>::ProviderWait(0x5678);
    assert_eq!(provider.receive(), None);
    assert_eq!(provider.provider_wait(), Some(0x5678));
    assert_eq!(provider.clear_provider_wait(), PumpExclusiveStop::None);

    let empty = PumpExclusiveStop::<u32, u64>::None;
    assert_eq!(empty.receive(), None);
    assert_eq!(empty.provider_wait(), None);
}
