//! The BootReader GDI service runs in the executive's hosted component pump. A provider
//! thread can own the physical pool lock while that pump holds its execution, so the root
//! must retain the authenticated Call and Reply before trying to read the request packet.

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const IMAGE: &str = include_str!("../../../components/ntos-executive/src/win32k_image_loader.rs");

fn function<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect("native function entry");
    let end = source[start..].find("\n}\n").expect("native function end") + start + 2;
    &source[start..end]
}

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let first = source.find(start).expect("native branch start");
    let last = source[first..].find(end).expect("native branch end") + first;
    &source[first..last]
}

#[test]
fn boot_reader_busy_keeps_the_authenticated_call_and_reply_before_packet_capture() {
    let service = function(
        SERVICE,
        "pub(crate) unsafe fn service_win32k_gdi_image_request(",
    );
    let boot = between(
        service,
        "Some(nt_fs::InstalledImageReader::BootReader) =>",
        "Some(nt_fs::InstalledImageReader::MountedVolume) =>",
    );
    assert!(
        !boot.contains("SubmitResult::Ready(")
            && !boot.contains("service_win32k_gdi_image_request(packet, length, source)"),
        "BootReader must not synchronously capture the packet and return a terminal reply on pool Busy",
    );
    assert!(
        boot.contains("gdi_routed_image_work::"),
        "BootReader must use a retained root image service owner",
    );
    for exact in [
        "route",
        "dispatch",
        "reply_cap",
        "caller",
        "source",
        "packet",
        "length",
    ] {
        assert!(
            boot.contains(exact),
            "BootReader must hand the retained owner the authenticated {exact}",
        );
    }

    let pump = function(PUMP, "unsafe fn component_pump_loop(");
    let gdi = between(pump, "W32_GDI_LOAD_LABEL", "W32_LPC_LABEL");
    assert!(
        gdi.contains("SubmitResult::Deferred") && gdi.contains("service_wait_yields(ch)"),
        "a deferred GDI Call must keep its physical Reply while the root waits for pool ownership",
    );
}

#[test]
fn direct_boot_reader_service_cannot_treat_pool_busy_as_invalid_packet() {
    let direct_uses_legacy_pool = IMAGE
        .find("pub(crate) unsafe fn service_request(")
        .map(|_| function(IMAGE, "pub(crate) unsafe fn service_request("))
        .is_some_and(|service| {
            service.contains("capture_provider_pool_packet(")
                || service.contains("provider_pool_packet_lease_live(")
        });
    let entry = function(
        SERVICE,
        "pub(crate) unsafe fn service_win32k_gdi_image_request(",
    );
    let boot = between(
        entry,
        "Some(nt_fs::InstalledImageReader::BootReader) =>",
        "Some(nt_fs::InstalledImageReader::MountedVolume) =>",
    );
    assert!(
        !direct_uses_legacy_pool || !boot.contains("service_win32k_gdi_image_request("),
        "the legacy direct path maps a lock-held Busy to INVALID or terminal DEVICE_BUSY; it cannot own the original Call for retry",
    );
}
