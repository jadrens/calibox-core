//! Tests for post-handshake TLS 1.3 0x16 record handling in REALITY client and server.
use crate::{
    RealityClientConnection, RealityServerConnection,
    common::{HANDSHAKE_TYPE_KEY_UPDATE, HANDSHAKE_TYPE_NEW_SESSION_TICKET},
    hybrid_tests::{configs, flush_client, flush_server},
};
use std::io::{ErrorKind, Read, Write};

fn establish() -> (RealityClientConnection, RealityServerConnection) {
    let (client_config, server_config) = configs();
    let mut client = RealityClientConnection::new(client_config).unwrap();
    let hello = flush_client(&mut client);
    let mut server = RealityServerConnection::new(server_config).unwrap();
    server.validate_client_hello(&hello).unwrap();
    server.build_server_response(vec![]).unwrap();
    let flight = flush_server(&mut server);
    client.read_tls(&mut flight.as_slice()).unwrap();
    client.process_new_packets().unwrap();
    let finished = flush_client(&mut client);
    server.read_tls(&mut finished.as_slice()).unwrap();
    server.process_new_packets().unwrap();
    assert!(!client.is_handshaking() && !server.is_handshaking());
    (client, server)
}

fn handshake_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(msg_type);
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.extend_from_slice(body);
    out
}

#[test]
fn client_ignores_post_handshake_new_session_tickets_including_coalesced_and_fragmented() {
    let (mut client, mut server) = establish();

    let ticket1 = handshake_msg(HANDSHAKE_TYPE_NEW_SESSION_TICKET, &[1u8; 48]);
    let ticket2 = handshake_msg(HANDSHAKE_TYPE_NEW_SESSION_TICKET, &[2u8; 32]);
    let ticket3 = handshake_msg(HANDSHAKE_TYPE_NEW_SESSION_TICKET, &[3u8; 64]);

    // 1. Single NewSessionTicket record.
    server.queue_handshake_for_test(&ticket1).unwrap();
    // 2. Coalesced pair of NewSessionTicket messages in one record.
    let mut coalesced = Vec::new();
    coalesced.extend_from_slice(&ticket2);
    coalesced.extend_from_slice(&ticket3);
    server.queue_handshake_for_test(&coalesced).unwrap();
    // 3. Fragmented NewSessionTicket split across two 0x16 records.
    let ticket4 = handshake_msg(HANDSHAKE_TYPE_NEW_SESSION_TICKET, &[4u8; 80]);
    let (part_a, part_b) = ticket4.split_at(19);
    server.queue_handshake_for_test(part_a).unwrap();
    server.queue_handshake_for_test(part_b).unwrap();
    // 4. Subsequent application data must decrypt intact.
    let expected = b"hello-after-tickets";
    server.writer().write_all(expected).unwrap();
    let mut wire = flush_server(&mut server);
    server.send_close_notify();
    wire.extend(flush_server(&mut server));
    client.read_tls(&mut wire.as_slice()).unwrap();
    client.process_new_packets().unwrap();

    let mut plain = Vec::new();
    client.reader().read_to_end(&mut plain).unwrap();
    assert_eq!(plain, expected);
}

#[test]
fn client_rejects_post_handshake_key_update_and_interleaved_app_data_without_panic() {
    let (mut client, mut server) = establish();
    let key_update = handshake_msg(HANDSHAKE_TYPE_KEY_UPDATE, &[0]);
    server.queue_handshake_for_test(&key_update).unwrap();
    let wire = flush_server(&mut server);
    client.read_tls(&mut wire.as_slice()).unwrap();
    let err = client.process_new_packets().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);

    let (mut client, mut server) = establish();
    let ticket = handshake_msg(HANDSHAKE_TYPE_NEW_SESSION_TICKET, &[9u8; 40]);
    let (partial, _) = ticket.split_at(10);
    server.queue_handshake_for_test(partial).unwrap();
    server.writer().write_all(b"interleaved").unwrap();
    let wire = flush_server(&mut server);
    client.read_tls(&mut wire.as_slice()).unwrap();
    let err = client.process_new_packets().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
}

#[test]
fn server_rejects_post_handshake_0x16_from_client_without_panic() {
    for msg in [
        handshake_msg(HANDSHAKE_TYPE_KEY_UPDATE, &[0]),
        handshake_msg(HANDSHAKE_TYPE_NEW_SESSION_TICKET, &[1u8; 16]),
    ] {
        let (mut client, mut server) = establish();
        client.queue_handshake_for_test(&msg).unwrap();
        let wire = flush_client(&mut client);
        server.read_tls(&mut wire.as_slice()).unwrap();
        let err = server.process_new_packets().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }
}
