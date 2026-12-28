//! Diagnostics from a native WebSocket opening refused by a loopback peer.
#![cfg(feature = "websocket")]

extern crate alloc;

use alloc::sync::Arc;
use core::time::Duration;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread::{self, JoinHandle};
use std::time::Instant;

use coqui_transport_web::websocket::{DialError, Dialer, Refusal};
use coqui_transport_web::{Dialer as _, Failure, Kind};
use url::Url;

const LIMIT: Duration = Duration::from_secs(2);

fn reply(stream: &mut (impl Read + Write), response: &[u8]) {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        request.push(byte[0]);
    }
    stream.write_all(response).unwrap();
    stream.flush().unwrap();
}

fn serve(response: Vec<u8>, keep_open: bool) -> (Url, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = Url::parse(&format!("ws://{}/", listener.local_addr().unwrap())).unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(3 * LIMIT)).unwrap();
        reply(&mut stream, &response);
        if keep_open {
            // Hold the body open until the dialer drops the connection.
            let _ = stream.read(&mut [0]);
        }
    });
    (url, server)
}

fn refused(response: &[u8], keep_open: bool) -> Refusal {
    let (url, server) = serve(response.to_vec(), keep_open);
    let start = Instant::now();
    let error = Dialer::default().dial_detailed(&url, LIMIT).unwrap_err();
    assert!(
        start.elapsed() < LIMIT,
        "refusal waited for more body bytes"
    );
    server.join().unwrap();
    match error {
        DialError::Refused(refusal) => refusal,
        other => panic!("expected HTTP refusal, got {other:?}"),
    }
}

#[test]
fn a_401_carries_the_body_without_formatting_it() {
    let refusal = refused(
        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 11\r\n\r\nwrong token",
        false,
    );
    assert_eq!(refusal.status, 401);
    assert_eq!(refusal.body, b"wrong token");
    assert!(refusal.retry_after.is_none());
    let error = DialError::Refused(refusal);
    assert_eq!(format!("{error:?}"), "Refused(Refusal { status: 401 })");
    assert_eq!(error.to_string(), "WebSocket opening refused (HTTP 401)");
    assert_eq!(Failure::from(error), Failure::Permission);
}

#[test]
fn a_503_carries_retry_after_as_sent() {
    let refusal = refused(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: Wed, 21 Oct 2015 07:28:00 GMT\r\nContent-Length: 0\r\n\r\n", false);
    assert_eq!(refusal.status, 503);
    assert_eq!(
        refusal.retry_after.unwrap().as_bytes(),
        b"Wed, 21 Oct 2015 07:28:00 GMT"
    );
    assert!(refusal.body.is_empty());
}

#[test]
fn a_large_body_yields_only_a_bounded_prefix() {
    let mut response = b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 8192\r\n\r\n".to_vec();
    response.extend_from_slice(&[b'x'; 8192]);
    let refusal = refused(&response, false);
    assert_eq!(refusal.status, 429);
    assert!((1..=4096).contains(&refusal.body.len()));
    assert!(refusal.body.iter().all(|&byte| byte == b'x'));
}

#[test]
fn a_body_without_an_end_does_not_hold_the_dial() {
    let refusal = refused(
        b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\nfirst bytes",
        true,
    );
    assert_eq!(refusal.status, 403);
    assert_eq!(refusal.body, b"first bytes");
}

#[test]
fn a_truncated_body_keeps_the_bytes_that_arrived() {
    let refusal = refused(
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 9999\r\n\r\nshort",
        false,
    );
    assert_eq!(refusal.status, 404);
    assert_eq!(refusal.body, b"short");
}

#[test]
fn a_chunked_body_keeps_payload_even_in_an_unfinished_chunk() {
    let refusal = refused(b"HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\na;name=value\r\ndef", true);
    assert_eq!(refusal.status, 403);
    assert_eq!(refusal.body, b"abcdef");
}

#[test]
fn a_refusal_keeps_its_legacy_failure() {
    let (url, server) = serve(b"HTTP/1.1 401 Unauthorized\r\n\r\n".to_vec(), false);
    assert_eq!(
        Dialer::default()
            .dial(Kind::WebSocket, &url, LIMIT)
            .unwrap_err(),
        Failure::Permission
    );
    server.join().unwrap();
}

#[test]
fn a_non_http_failure_keeps_its_kind() {
    let (url, server) = serve(b"broken HTTP response\r\n\r\n".to_vec(), false);
    assert!(matches!(
        Dialer::default().dial_detailed(&url, LIMIT),
        Err(DialError::Failed(Failure::Protocol))
    ));
    server.join().unwrap();
}

#[test]
#[allow(deprecated)]
fn a_tls_peer_can_send_an_http_refusal() {
    use rustls::pki_types::PrivateKeyDer;
    use rustls::{ClientConfig, RootCertStore, ServerConfig, ServerConnection, StreamOwned};

    let identity = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let certificate = identity.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(identity.signing_key.serialize_der().into());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let client_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = Url::parse(&format!("wss://{}/", listener.local_addr().unwrap())).unwrap();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(3 * LIMIT)).unwrap();
        let tls = ServerConnection::new(Arc::new(server_config)).unwrap();
        reply(
            &mut StreamOwned::new(tls, tcp),
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 7\r\n\r\nmissing",
        );
    });
    let error = Dialer::builder()
        .tls(Arc::new(client_config))
        .build()
        .unwrap()
        .dial_detailed(&url, LIMIT)
        .unwrap_err();
    server.join().unwrap();
    let DialError::Refused(refusal) = error else {
        panic!("expected HTTP refusal, got {error:?}");
    };
    assert_eq!(refusal.status, 404);
    assert_eq!(refusal.body, b"missing");
}
