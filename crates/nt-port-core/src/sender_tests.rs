use super::*;

const CLIENT: ClientId = ClientId {
    process: 0x220,
    thread: 0x224,
};
const SENDER: SenderLifetime = SenderLifetime {
    process_generation: 7,
    thread_generation: 9,
};

fn connected(admission: PortAdmission) -> (PortCore, u64, u64, u64) {
    let name: Vec<u16> = "\\Sender".encode_utf16().collect();
    let mut core = PortCore::new();
    core.set_accept_policy(AcceptPolicy::Manual);
    let listen = core
        .create_port_with_owner_and_limits_checked_admission(
            &name,
            PortApi::Alpc,
            ClientId {
                process: 0x100,
                thread: 0x104,
            },
            PortLimits {
                max_connection_info: 0,
                max_message: 0x100,
                max_pool_usage: 0,
            },
            admission,
        )
        .unwrap();
    let connection = match core
        .connect_with_client_id(&name, PortApi::Alpc, 0, &[], CLIENT)
        .unwrap()
    {
        ConnectOutcome::Pending { connection_id } => connection_id,
        _ => unreachable!("manual accept parks the connector"),
    };
    core.receive(listen).unwrap();
    let server = core.accept(connection, true, 0).unwrap();
    let client = core.complete(connection).unwrap().0;
    (core, listen, server, client)
}

fn identity(message_id: u32) -> MessageIdentity {
    MessageIdentity {
        client: CLIENT,
        message_id,
    }
}

#[test]
fn a_delivered_request_reports_its_exact_sender_lifetime_and_port_policy() {
    let admission = PortAdmission {
        allow_lpc_requests: false,
        allow_impersonation: true,
    };
    let (mut core, listen, server, client) = connected(admission);
    core.send_request_message_as(
        client,
        b"request",
        MessageAttrs::default(),
        identity(5),
        SENDER,
    )
    .unwrap();
    core.receive_message(server).unwrap().unwrap();

    for port in [server, listen] {
        let info = core.delivered_request(port, identity(5)).unwrap();
        assert_eq!(info.sender, Some(SENDER));
        assert!(info.allow_impersonation);
    }
}

#[test]
fn a_port_without_the_impersonation_flag_says_so() {
    let admission = PortAdmission {
        allow_lpc_requests: false,
        allow_impersonation: false,
    };
    let (mut core, _listen, server, client) = connected(admission);
    core.send_request_message_as(
        client,
        b"request",
        MessageAttrs::default(),
        identity(6),
        SENDER,
    )
    .unwrap();
    core.receive_message(server).unwrap().unwrap();
    assert!(
        !core
            .delivered_request(server, identity(6))
            .unwrap()
            .allow_impersonation
    );
}

#[test]
fn a_request_without_a_recorded_sender_has_no_lifetime() {
    let (mut core, _listen, server, client) = connected(PortAdmission::default());
    core.send_request_message(client, b"request", MessageAttrs::default(), identity(7))
        .unwrap();
    core.receive_message(server).unwrap().unwrap();
    assert_eq!(
        core.delivered_request(server, identity(7)).unwrap().sender,
        None
    );
}

#[test]
fn a_requests_buffers_are_known_only_while_the_server_holds_it() {
    let (mut core, listen, server, client) = connected(PortAdmission {
        allow_lpc_requests: true,
        allow_impersonation: false,
    });
    let data = RequestData {
        address: 0x1_0000,
        length: 0x20,
    };
    let attrs = MessageAttrs {
        request_data: Vec::from([data]),
        ..Default::default()
    };
    core.send_request_message(client, &[0; 0x28], attrs, identity(3))
        .unwrap();
    let held = |core: &PortCore, port, index| core.delivered_request_data(port, identity(3), index);
    assert_eq!(
        held(&core, server, 0),
        Err(NtStatus::REPLY_MESSAGE_MISMATCH)
    );
    let received = core.receive_message(server).unwrap().unwrap();
    assert!(received.attrs.request_data.is_empty());
    assert_eq!(held(&core, server, 0), Ok(data));
    assert_eq!(held(&core, listen, 0), Ok(data));
    assert_eq!(held(&core, server, 1), Err(NtStatus::INVALID_PARAMETER));
    assert_eq!(held(&core, client, 0), Err(NtStatus::INVALID_PORT_HANDLE));
    core.send_reply_message(server, &[0; 0x28], MessageAttrs::default(), identity(3))
        .unwrap();
    assert_eq!(
        held(&core, server, 0),
        Err(NtStatus::REPLY_MESSAGE_MISMATCH)
    );
}
