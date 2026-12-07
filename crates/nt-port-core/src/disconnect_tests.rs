use super::*;

const CLIENT: ClientId = ClientId {
    process: 0x120,
    thread: 0x124,
};

struct Pair {
    core: PortCore,
    listen: u64,
    connection: u64,
    server: u64,
    client: u64,
}

fn connected_pair() -> Pair {
    let name: Vec<u16> = "\\Disconnect".encode_utf16().collect();
    let mut core = PortCore::new();
    core.set_accept_policy(AcceptPolicy::Manual);
    let listen = core.create_port(&name, PortApi::Alpc);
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
    Pair {
        core,
        listen,
        connection,
        server,
        client,
    }
}

fn identity(message_id: u32) -> MessageIdentity {
    MessageIdentity {
        client: CLIENT,
        message_id,
    }
}

fn assert_port_closed(message: &QueuedMessage) {
    let header = &message.bytes;
    assert_eq!(header.len(), PORT_MESSAGE_HEADER_LEN);
    assert_eq!(u16::from_le_bytes([header[0], header[1]]), 0, "DataLength");
    assert_eq!(
        usize::from(u16::from_le_bytes([header[2], header[3]])),
        PORT_MESSAGE_HEADER_LEN,
        "TotalLength"
    );
    assert_eq!(
        u16::from_le_bytes([header[4], header[5]]),
        port_message_type::PORT_CLOSED
    );
    assert_eq!(&header[8..16], &CLIENT.process.to_le_bytes());
    assert_eq!(&header[16..24], &CLIENT.thread.to_le_bytes());
    assert_eq!(message.request_identity, None);
}

#[test]
fn parked_requester_gets_reply_lost_when_the_server_disconnects() {
    let Pair {
        mut core,
        connection,
        server,
        client,
        ..
    } = connected_pair();
    core.send_request_message(client, b"request", MessageAttrs::default(), identity(7))
        .unwrap();
    core.receive_message(server).unwrap().unwrap();
    assert_eq!(core.receive_reply_message(client, identity(7)), Ok(None));

    core.disconnect_port(server).unwrap();

    assert_eq!(
        core.receive_reply_message(client, identity(7)),
        Err(NtStatus::LPC_REPLY_LOST)
    );
    assert_eq!(
        core.send_reply_message(server, b"late", MessageAttrs::default(), identity(7)),
        Err(NtStatus::PORT_DISCONNECTED)
    );
    assert_eq!(core.connection_pool_usage(connection), Some(0));
}

#[test]
fn own_disconnect_loses_the_reply_of_a_parked_requester() {
    let Pair {
        mut core, client, ..
    } = connected_pair();
    core.send_request_message(client, b"request", MessageAttrs::default(), identity(9))
        .unwrap();
    assert_eq!(core.receive_reply_message(client, identity(9)), Ok(None));

    core.disconnect_port(client).unwrap();

    assert_eq!(
        core.receive_reply_message(client, identity(9)),
        Err(NtStatus::LPC_REPLY_LOST)
    );
}

#[test]
fn parked_receiver_gets_port_disconnected() {
    let Pair {
        mut core,
        server,
        client,
        ..
    } = connected_pair();
    assert_eq!(core.receive_message(client), Ok(None));

    core.disconnect_port(server).unwrap();

    assert_eq!(
        core.receive_message(client),
        Err(NtStatus::PORT_DISCONNECTED)
    );
    assert!(
        core.handle_info(client).is_some(),
        "disconnect severs the connection but leaves the handle to its owner"
    );
}

#[test]
fn server_receives_exactly_one_port_closed_when_the_client_disconnects() {
    let Pair {
        mut core,
        connection,
        server,
        client,
        ..
    } = connected_pair();
    core.send_message(client, b"unread", MessageAttrs::default())
        .unwrap();

    core.disconnect_port(client).unwrap();
    assert_eq!(
        core.disconnect_port(client),
        Err(NtStatus::PORT_DISCONNECTED),
        "a second disconnect posts nothing"
    );

    let closed = core.receive_message(server).unwrap().unwrap();
    assert_port_closed(&closed);
    assert_eq!(closed.provenance.connection_id, connection);
    assert_eq!(
        core.receive_message(server),
        Err(NtStatus::PORT_DISCONNECTED),
        "queued traffic is discarded and only one PORT_CLOSED is posted"
    );
    assert_eq!(core.connection_pool_usage(connection), Some(0));
}

#[test]
fn connection_port_receive_drains_the_port_closed_datagram_once() {
    let Pair {
        mut core,
        listen,
        client,
        ..
    } = connected_pair();
    core.disconnect_port(client).unwrap();

    assert_port_closed(&core.receive_message(listen).unwrap().unwrap());
    assert_eq!(core.receive_message(listen), Ok(None));
}

#[test]
fn nothing_is_posted_after_disconnect() {
    let Pair {
        mut core,
        listen,
        connection,
        server,
        client,
    } = connected_pair();
    core.disconnect_port(server).unwrap();

    assert_eq!(
        core.send_message(server, b"late", MessageAttrs::default()),
        Err(NtStatus::PORT_DISCONNECTED)
    );
    assert_eq!(
        core.send_message(client, b"late", MessageAttrs::default()),
        Err(NtStatus::PORT_DISCONNECTED)
    );
    assert_eq!(
        core.send_request_message(client, b"late", MessageAttrs::default(), identity(11)),
        Err(NtStatus::PORT_DISCONNECTED)
    );
    assert_eq!(core.connection_pool_usage(connection), Some(0));
    assert_eq!(core.receive_message(listen), Ok(None));
    assert_eq!(
        core.receive_message(client),
        Err(NtStatus::PORT_DISCONNECTED)
    );

    core.close_port_checked(client).unwrap();
    core.close_port_checked(server).unwrap();
    assert!(core.handle_info(client).is_none());
}

#[test]
fn only_communication_ports_can_be_disconnected() {
    let Pair {
        mut core, listen, ..
    } = connected_pair();
    assert_eq!(
        core.disconnect_port(listen),
        Err(NtStatus::INVALID_PORT_HANDLE)
    );
    assert_eq!(core.disconnect_port(0), Err(NtStatus::INVALID_PORT_HANDLE));
}
