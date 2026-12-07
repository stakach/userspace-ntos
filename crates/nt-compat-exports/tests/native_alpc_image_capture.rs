//! ALPC port names may be static strings in a newly mapped SEC_IMAGE view. The
//! kernel must fault in that exact view before copying the caller's bytes.

#[test]
fn alpc_connect_reads_the_callers_image_through_the_residency_path() {
    let alpc = include_str!("../../../components/ntos-executive/src/native_alpc_connect_accept_work.rs");
    let connect = alpc
        .split_once("pub(crate) unsafe fn begin_connect(")
        .expect("native ALPC connect entry")
        .1
        .split_once("pub(crate) unsafe fn begin_accept(")
        .expect("native ALPC accept entry")
        .0;
    assert!(connect.contains("handler.capture_client(|memory| {\n        nt_alpc_native_later::capture_connect_port(args,"),
        "ALPC capture must fault in an exact mapped image view before reading its port name");
    assert!(!connect.contains("xas_read("),
        "the legacy PE fallback does not know dynamically mapped image views");

    let copy = include_str!("../../../components/ntos-executive/src/exec_virtual_memory_copy.rs");
    let reader = copy
        .split_once("unsafe fn copy_read_page(")
        .expect("page reader")
        .1
        .split_once("unsafe fn copy_write_page(")
        .expect("end of page reader")
        .0;
    // #677: the page reader prepares through `ProcessPageReader` before its prepared copy.
    assert!(reader.contains("read_prepared_page("));
    assert!(reader.contains("ProcessPageReader { handler: self, pi, mode: PrepareMode::Capture }"));
    let source = copy
        .split_once("impl PreparedPageSource for ProcessPageReader<'_> {")
        .expect("prepared page source")
        .1
        .split_once("pub(super) struct ProcessWriteProbe")
        .expect("end of prepared page source")
        .0;
    assert!(source.contains("prepare_copy_page_checked(self.pi, address, FaultAccess::Read, self.mode)"));
    assert!(source.contains("copy_prepared_page(self.pi, address, output)"));
    let copy_prepared = copy
        .split_once("unsafe fn copy_prepared_page(")
        .expect("prepared copy")
        .1
        .split_once("pub(crate) unsafe fn copy_write_page(")
        .expect("end of prepared copy")
        .0;
    assert!(copy_prepared.contains("client_copyin_process_mapped_for("));
}

/// #677 S5: every native ALPC ingress captures through the prepared reader, so a cold image or
/// mapped page reaches the syscall tail as a plain-status failure that pages in and reissues.
#[test]
fn alpc_accept_send_and_create_capture_through_the_prepared_reader() {
    let alpc = include_str!("../../../components/ntos-executive/src/native_alpc_connect_accept_work.rs");
    let accept = alpc
        .split_once("pub(crate) unsafe fn begin_accept(")
        .expect("native ALPC accept entry")
        .1
        .split_once("\n}\n")
        .expect("end of accept entry")
        .0;
    let send = include_str!("../../../components/ntos-executive/src/native_alpc_send_receive_work.rs");
    let send = send
        .split_once("pub(crate) unsafe fn begin(")
        .expect("native ALPC send entry")
        .1
        .split_once("\n}\n")
        .expect("end of send entry")
        .0;
    let create = include_str!("../../../components/ntos-executive/src/native_alpc_create.rs");
    let create = create
        .split_once("fn prepare_native_alpc_create_port(")
        .expect("native ALPC create entry")
        .1
        .split_once("\n    }\n")
        .expect("end of create entry")
        .0;
    for (name, body) in [("accept", accept), ("send", send), ("create", create)] {
        assert!(!body.contains("xas_read("), "ALPC {name} copies through an unprepared alias");
        assert!(body.contains("capture_client(|memory|"),
            "ALPC {name} captures through the prepared reader and keeps its exact status");
    }
    // A refused capture returns its status through the ingress' plain `Err` arm, so the tail's
    // `settle_input_pagein` sees a plain-status reply and may page in and reissue the call.
    let route = include_str!("../../../components/ntos-executive/src/executor/syscall_nt.rs");
    for entry in ["native_alpc_connect_accept_work::begin_accept(",
        "native_alpc_send_receive_work::begin("] {
        let tail = route.split_once(entry).expect("ALPC ingress route").1;
        let arm = tail.find("Err(status) => sc.result = status as u64,").expect("plain status arm");
        let next = tail.find("NativeAlpcService::").unwrap_or(tail.len());
        assert!(arm < next, "{entry} reports its capture failure as the plain call status");
    }
    assert!(accept.contains("handler.capture_user_u32(id_address)?"),
        "the accepted connection id is captured, not read through the alias");

    // The adapter keeps the first failed read's exact status; the capture's own refusal loses.
    let reader = include_str!("../../../components/ntos-executive/src/exec_user_capture.rs");
    assert!(reader.contains("Some(status) => Err(status),"));
    assert!(reader.contains("pub(crate) fn probe_output(&self, address: u64, length: usize) -> bool"));
}
