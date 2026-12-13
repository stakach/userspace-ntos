use crate::service_wait_trace::trace_service_wait_lifecycle;

#[test]
fn service_wait_samples_first_64_and_late_power_of_two_lifecycles() {
    for ordinal in 1..=64 {
        assert!(trace_service_wait_lifecycle(ordinal, false, false, false),
            "early successful park {ordinal} must retain its lifecycle");
    }
    for ordinal in [65, 66, 127, 129, 511, 513, 777, 1023, 1025] {
        assert!(!trace_service_wait_lifecycle(ordinal, false, false, false),
            "ordinary successful park {ordinal} must not be selected");
    }
    for ordinal in [128, 256, 512, 1024, 2048] {
        assert!(trace_service_wait_lifecycle(ordinal, false, false, false),
            "power-of-two successful park {ordinal} must retain its lifecycle");
    }
    assert!(!trace_service_wait_lifecycle(0, false, false, false),
        "zero is not a successful park ordinal");
}

#[test]
fn selected_pnp_anomaly_and_full_trace_override_sampling() {
    for ordinal in [0, 65, 777, 1025] {
        assert!(trace_service_wait_lifecycle(ordinal, true, false, false));
        assert!(trace_service_wait_lifecycle(ordinal, false, true, false));
        assert!(trace_service_wait_lifecycle(ordinal, false, false, true));
    }
}
