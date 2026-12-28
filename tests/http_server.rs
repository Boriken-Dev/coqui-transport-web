//! A WebSocket on the port of an HTTP server: axum answers the request, and the connection it gives up becomes a channel.
#![cfg(feature = "websocket")]
// The ring provider, which rustls deprecates from 0.23.48 and this crate stays on.
#![allow(deprecated)]
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{Response, StatusCode, header};
use axum::routing::get;
use coqui_transport_web::websocket::{self, Answer, Frames, Taken};
use coqui_transport_web::{Channel, Dialer, Failure, Kind, Limits};
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::upgrade::downcast;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use url::Url;

const WAIT: Duration = Duration::from_secs(10);
/// How long a server that waits for a peer's first bytes gives it.
const PATIENCE: Duration = Duration::from_secs(1);

/// The listener an HTTPS daemon writes for axum.
struct Tls(TcpListener, TlsAcceptor);

impl axum::serve::Listener for Tls {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (tcp, peer) = self.0.accept().await.unwrap();
            if let Ok(tls) = self.1.accept(tcp).await {
                return (tls, peer);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

/// Whether the peer sends something within `within`. It takes no thread, and reads nothing.
async fn speaks(tcp: &TcpStream, within: Duration) -> bool {
    matches!(
        tokio::time::timeout(within, tcp.peek(&mut [0])).await,
        Ok(Ok(1))
    )
}

/// The connection, or `None` when its peer said nothing `within` that time.
async fn taken(upgraded: hyper::upgrade::Upgraded, within: Option<Duration>) -> Option<Taken> {
    let taken = match downcast::<TokioIo<TcpStream>>(upgraded) {
        Ok(parts) => {
            let tcp = parts.io.into_inner();
            if let Some(within) = within
                && parts.read_buf.is_empty()
                && !speaks(&tcp, within).await
            {
                return None;
            }
            Taken {
                tcp: tcp.into_std().unwrap(),
                tls: None,
                read: parts.read_buf.to_vec(),
            }
        }
        Err(upgraded) => {
            let parts = downcast::<TokioIo<TlsStream<TcpStream>>>(upgraded).unwrap();
            let (tcp, mut tls) = parts.io.into_inner().into_inner();
            // What the session decrypted and nobody read is no longer on the socket.
            let waits = tls.process_new_packets().unwrap().plaintext_bytes_to_read() > 0;
            if let Some(within) = within
                && parts.read_buf.is_empty()
                && !waits
                && !speaks(&tcp, within).await
            {
                return None;
            }
            Taken {
                tcp: tcp.into_std().unwrap(),
                tls: Some(tls),
                read: parts.read_buf.to_vec(),
            }
        }
    };
    Some(taken)
}

/// An HTTP server with a page at `/` and a link at `/link`, and the channels it was given: of every peer, or of those that say
/// something `within` a time.
fn serve(
    tls: Option<Arc<rustls::ServerConfig>>,
    within: Option<Duration>,
) -> (
    tokio::runtime::Runtime,
    SocketAddr,
    mpsc::Receiver<websocket::Channel>,
) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (tx, rx) = mpsc::channel();
    let link = move |mut request: Request| {
        let tx = tx.clone();
        async move {
            let headers = request.headers();
            let answer = Answer::to(
                headers[header::SEC_WEBSOCKET_KEY].as_bytes(),
                headers
                    .get_all(header::SEC_WEBSOCKET_PROTOCOL)
                    .iter()
                    .filter_map(|value| value.to_str().ok()),
            );
            let upgrading = hyper::upgrade::on(&mut request);
            let mut response = Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header(header::CONNECTION, "upgrade")
                .header(header::UPGRADE, "websocket")
                .header(header::SEC_WEBSOCKET_ACCEPT, answer.accept());
            if let Some(protocol) = answer.protocol() {
                response = response.header(header::SEC_WEBSOCKET_PROTOCOL, protocol);
            }
            tokio::spawn(async move {
                let Some(taken) = taken(upgrading.await.unwrap(), within).await else {
                    return;
                };
                let channel = answer.channel(taken, Limits::default(), Frames::Binary);
                tx.send(channel.unwrap()).unwrap();
            });
            response.body(Body::empty()).unwrap()
        }
    };
    let app = Router::new()
        .route("/", get(|| async { "a page" }))
        .route("/link", get(link));
    let address = runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        match tls {
            None => drop(tokio::spawn(
                async move { axum::serve(listener, app).await },
            )),
            Some(tls) => drop(tokio::spawn(async move {
                axum::serve(Tls(listener, TlsAcceptor::from(tls)), app).await
            })),
        }
        address
    });
    (runtime, address, rx)
}

/// Messages both ways, a large one among them, then an orderly end.
fn exchange(near: &websocket::Channel, far: &websocket::Channel) {
    let big = vec![7_u8; Limits::default().max_message];
    for message in [&b"hello"[..], &big, b"bye"] {
        near.send(message).unwrap();
        assert_eq!(far.receive(Some(WAIT)).unwrap().unwrap(), message);
        far.send(message).unwrap();
        assert_eq!(near.receive(Some(WAIT)).unwrap().unwrap(), message);
    }
    near.close();
    assert_eq!(far.receive(Some(WAIT)), Ok(None));
}

/// A peer that says nothing meets the end of its connection, and one that speaks is heard whole.
fn only_who_speaks(
    channels: &mpsc::Receiver<websocket::Channel>,
    mut dial: impl FnMut() -> websocket::Channel,
) {
    let silent = dial();
    assert!(!matches!(
        silent.receive(Some(WAIT)),
        Ok(Some(_)) | Err(Failure::Timeout)
    ));
    assert!(channels.try_recv().is_err());
    let near = dial();
    near.send(b"first").unwrap();
    let far = channels.recv_timeout(WAIT).unwrap();
    assert_eq!(far.receive(Some(WAIT)).unwrap().unwrap(), b"first");
    exchange(&near, &far);
}

#[test]
fn a_plain_connection_axum_gives_up_is_a_channel_beside_its_pages() {
    let (_runtime, address, channels) = serve(None, None);
    let url = Url::parse(&format!("ws://{address}/link")).unwrap();
    let mut dialer = websocket::Dialer::builder()
        .frames(Frames::Binary)
        .build()
        .unwrap();
    for _ in 0..3 {
        let near = dialer.dial(Kind::WebSocket, &url, WAIT).unwrap();
        exchange(&near, &channels.recv_timeout(WAIT).unwrap());
    }
    let mut page = std::net::TcpStream::connect(address).unwrap();
    page.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut said = String::new();
    page.read_to_string(&mut said).unwrap();
    assert!(said.ends_with("a page"), "{said}");
}

#[test]
fn a_tls_connection_axum_gives_up_keeps_its_session() {
    let made = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let der = made.cert.der().clone();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![der.clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(made.signing_key.serialize_der().into()),
        )
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = Arc::new(server);
    let (_runtime, address, channels) = serve(Some(Arc::clone(&server)), None);
    let url = Url::parse(&format!("wss://{address}/link")).unwrap();
    let mut dialer = websocket::Dialer::builder()
        .frames(Frames::Binary)
        .tls(Arc::new(client))
        .build()
        .unwrap();
    for _ in 0..3 {
        let near = dialer.dial(Kind::WebSocket, &url, WAIT).unwrap();
        exchange(&near, &channels.recv_timeout(WAIT).unwrap());
    }
    let (_waiting, address, channels) = serve(Some(server), Some(PATIENCE));
    let url = Url::parse(&format!("wss://{address}/link")).unwrap();
    only_who_speaks(&channels, || {
        dialer.dial(Kind::WebSocket, &url, WAIT).unwrap()
    });
}

#[test]
fn a_silent_peer_never_becomes_a_channel_where_the_server_waits_first() {
    let (_runtime, address, channels) = serve(None, Some(PATIENCE));
    let url = Url::parse(&format!("ws://{address}/link")).unwrap();
    let mut dialer = websocket::Dialer::builder()
        .frames(Frames::Binary)
        .build()
        .unwrap();
    only_who_speaks(&channels, || {
        dialer.dial(Kind::WebSocket, &url, WAIT).unwrap()
    });
}

#[test]
fn a_message_that_came_with_the_request_is_the_channels_first() {
    let (_runtime, address, channels) = serve(None, Some(PATIENCE));
    let mut raw = std::net::TcpStream::connect(address).unwrap();
    let mut sent =
        b"GET /link HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
        Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            .to_vec();
    // A masked binary frame of `early`, its mask zero.
    sent.extend_from_slice(&[0x82, 0x85, 0, 0, 0, 0]);
    sent.extend_from_slice(b"early");
    raw.write_all(&sent).unwrap();
    let far = channels.recv_timeout(WAIT).unwrap();
    assert_eq!(far.receive(Some(WAIT)).unwrap().unwrap(), b"early");
}

#[test]
fn datagrams_go_beside_the_messages_as_through_a_listener() {
    let (_runtime, address, channels) = serve(None, None);
    let url = Url::parse(&format!("ws://{address}/link")).unwrap();
    let mut dialer = websocket::Dialer::builder()
        .frames(Frames::Binary)
        .datagrams(true)
        .build()
        .unwrap();
    let near = dialer.dial(Kind::WebSocket, &url, WAIT).unwrap();
    let far = channels.recv_timeout(WAIT).unwrap();
    near.datagrams().unwrap().send(b"beside").unwrap();
    let arrived = far.datagrams().unwrap().receive(Some(WAIT));
    assert_eq!(arrived.unwrap().unwrap(), b"beside");
    exchange(&near, &far);
}

#[test]
fn a_peer_that_stays_silent_does_not_hold_the_server() {
    let (_runtime, address, channels) = serve(None, None);
    let key = "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==";
    let mut raw = std::net::TcpStream::connect(address).unwrap();
    raw.write_all(
        format!(
            "GET /link HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\n{key}\r\n\r\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let far = channels.recv_timeout(WAIT).unwrap();
    let mut said = [0; 512];
    let read = raw.read(&mut said).unwrap();
    // RFC 6455, section 1.3: the answer to its sample key.
    let said = String::from_utf8_lossy(&said[..read]).to_ascii_lowercase();
    assert!(said.contains("s3pplmbitxaq9kygzzhzrbk+xoo="), "{said}");
    assert!(!said.contains("sec-websocket-protocol"), "{said}");
    assert_eq!(
        far.receive(Some(Duration::from_millis(100))),
        Err(Failure::Timeout)
    );
    drop(raw);
    assert!(!matches!(far.receive(Some(WAIT)), Ok(Some(_))));
}
