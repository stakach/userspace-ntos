//! Classify the first owner of a returned nested receive before settling its result.

/// Status and retained yields in one returned pump. The native caller keeps the
/// corresponding typed payload and physical Reply; these bits grant no authority themselves.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NestedReceiveYields {
    pub status: u32,
    pub completed: bool,
    pub capture_refused: bool,
    pub nested: bool,
    pub receive: bool,
    pub service_wait: bool,
    pub maintenance: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NestedReceiveDisposition {
    CaptureRefused,
    Nested,
    Receive,
    ServiceWait,
    Maintenance,
    Conflicting,
    Settle,
}

/// Exactly one retained yield may choose a destination. `Settle` leaves the
/// provider/LPC/callback/completion result to the native owner and retains its status on
/// an incomplete pump. A conflicting result has no unique owner and must stay retained.
pub const fn classify_nested_receive_yield(
    yields: NestedReceiveYields,
) -> NestedReceiveDisposition {
    let count = yields.capture_refused as u8 + yields.nested as u8 + yields.receive as u8
        + yields.service_wait as u8 + yields.maintenance as u8;
    if count > 1 {
        NestedReceiveDisposition::Conflicting
    } else if yields.capture_refused {
        NestedReceiveDisposition::CaptureRefused
    } else if yields.nested {
        NestedReceiveDisposition::Nested
    } else if yields.receive {
        NestedReceiveDisposition::Receive
    } else if yields.service_wait {
        NestedReceiveDisposition::ServiceWait
    } else if yields.maintenance {
        NestedReceiveDisposition::Maintenance
    } else {
        NestedReceiveDisposition::Settle
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_receive_classification_preserves_existing_single_yields() {
        assert_eq!(classify_nested_receive_yield(NestedReceiveYields {
            capture_refused: true, ..NestedReceiveYields::default()
        }),
            NestedReceiveDisposition::CaptureRefused);
        assert_eq!(classify_nested_receive_yield(NestedReceiveYields {
            nested: true, ..NestedReceiveYields::default()
        }), NestedReceiveDisposition::Nested);
        assert_eq!(classify_nested_receive_yield(NestedReceiveYields {
            receive: true, ..NestedReceiveYields::default()
        }), NestedReceiveDisposition::Receive);
        assert_eq!(classify_nested_receive_yield(NestedReceiveYields {
            service_wait: true, ..NestedReceiveYields::default()
        }), NestedReceiveDisposition::ServiceWait);
        assert_eq!(classify_nested_receive_yield(NestedReceiveYields::default()),
            NestedReceiveDisposition::Settle);
    }

    #[test]
    fn pending_root_maintenance_yield_has_a_destination_before_status_fallback() {
        // KVM 46653747938 returned STATUS_PENDING (259), completed=false, with this
        // yield as its sole owner. `Settle` would retain 259 as a false failure.
        assert_eq!(classify_nested_receive_yield(NestedReceiveYields {
            status: 259, completed: false, maintenance: true,
            ..NestedReceiveYields::default()
        }), NestedReceiveDisposition::Maintenance);
    }

    #[test]
    fn simultaneous_nested_receive_yields_cannot_select_one_owner() {
        for yields in [
            NestedReceiveYields {
                maintenance: true, receive: true, ..NestedReceiveYields::default()
            },
            NestedReceiveYields {
                maintenance: true, service_wait: true, ..NestedReceiveYields::default()
            },
        ] {
            assert_eq!(classify_nested_receive_yield(yields),
                NestedReceiveDisposition::Conflicting);
        }
    }
}
