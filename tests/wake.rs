//! `Channel::wake`, `unwake` and `can_wake` on every channel of this crate: the contract coqui-transport states, over real sockets on
//! loopback.
// The ring provider, which rustls deprecates from 0.23.48 and this crate stays on.
#![allow(deprecated)]
#![cfg(all(feature = "websocket", feature = "webtransport"))]
#![allow(
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    clippy::result_large_err
)]

use std::net::SocketAddr;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use coqui_transport_web::websocket::{self, Frames};
use coqui_transport_web::{CertificatePin, Channel, Dialer as _, Failure, Kind, webtransport};
use rustls::pki_types::PrivatePkcs8KeyDer;
use url::Url;

const WAIT: Duration = Duration::from_secs(30);
/// How soon a woken receive returns: generous for a loaded machine, a fraction of `WAIT`.
const PROMPT: Duration = Duration::from_secs(5);
/// How long a wait that nothing ends is watched.
const SHORT: Duration = Duration::from_millis(150);

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn websockets() -> (websocket::Channel, websocket::Channel) {
    websockets_by(
        websocket::Listener::builder(loopback(), websocket::ServerTls::Plain),
        websocket::Dialer::builder(),
    )
}

fn websockets_by(
    listener: websocket::ListenerBuilder,
    dialer: websocket::DialerBuilder,
) -> (websocket::Channel, websocket::Channel) {
    let listener = listener.frames(Frames::Binary).build().unwrap();
    let url = Url::parse(&format!("ws://{}/", listener.local_addr().unwrap())).unwrap();
    let accepted = thread::spawn(move || listener.accept(Some(WAIT)).unwrap());
    let near = dialer
        .frames(Frames::Binary)
        .build()
        .unwrap()
        .dial(Kind::WebSocket, &url, WAIT)
        .unwrap();
    (near, accepted.join().unwrap())
}

fn webtransports() -> (webtransport::Channel, webtransport::Channel) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
    params.not_after = params.not_before + time::Duration::days(10);
    let certificate = params.self_signed(&key).unwrap().der().clone();
    let hash = wtransport::tls::Certificate::from_der(certificate.to_vec())
        .unwrap()
        .hash();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    let listener = webtransport::Listener::builder(loopback(), Arc::new(tls))
        .build()
        .unwrap();
    let port = listener.local_addr().port();
    let accepted = thread::spawn(move || listener.accept(Some(WAIT)).unwrap());
    let pin = CertificatePin::from_bytes(*hash.as_ref());
    let near = webtransport::Dialer::builder(webtransport::ClientTrust::Pinned(vec![pin]))
        .build()
        .unwrap()
        .dial(
            Kind::WebTransport,
            &Url::parse(&format!("https://127.0.0.1:{port}/channel")).unwrap(),
            WAIT,
        )
        .unwrap();
    // The listener has no stream to accept until something travels on it.
    near.send(b"open").unwrap();
    let far = accepted.join().unwrap();
    assert_eq!(far.receive(Some(WAIT)).unwrap().unwrap(), b"open");
    (near, far)
}

fn waits_out(reader: &dyn Channel, timeout: Duration) {
    let started = Instant::now();
    assert_eq!(reader.receive(Some(timeout)), Err(Failure::Timeout));
    assert!(started.elapsed() >= timeout.mul_f32(0.8), "ended early");
}

fn ends_at_once(reader: &dyn Channel) {
    let started = Instant::now();
    assert_eq!(reader.receive(Some(WAIT)), Err(Failure::Timeout));
    assert!(started.elapsed() < PROMPT, "took {:?}", started.elapsed());
}

fn still_carries(reader: &dyn Channel, writer: &dyn Channel) {
    writer.send(b"after").unwrap();
    assert_eq!(reader.receive(Some(WAIT)).unwrap().unwrap(), b"after");
    reader.send(b"back").unwrap();
    assert_eq!(writer.receive(Some(WAIT)).unwrap().unwrap(), b"back");
    assert!(!reader.is_closed());
}

/// What `reader` holds, asked for beside a wake. A timeout says the message had not arrived, so it is asked for again; one every
/// time says a wake hides it.
fn held_beside_a_wake(reader: &dyn Channel) -> Vec<u8> {
    for nap in [50, 200, 1000, 5000] {
        thread::sleep(Duration::from_millis(nap));
        reader.wake();
        match reader.receive(Some(WAIT)) {
            Err(Failure::Timeout) => {}
            next => return next.unwrap().unwrap(),
        }
    }
    panic!("a wake hides a message that is held");
}

/// The whole contract over one connection, whose `reader` it closes at the end.
fn keeps_the_contract(reader: impl Channel + 'static, writer: impl Channel) {
    const ROUNDS: u32 = 2000;
    let reader: Arc<dyn Channel> = Arc::new(reader);
    assert!(reader.can_wake());

    // Many short rounds, so the wake lands before, inside and after the wait.
    let (ended, ends) = mpsc::channel();
    let blocked = Arc::clone(&reader);
    let handle = thread::spawn(move || {
        for _ in 0..ROUNDS {
            ended.send(blocked.receive(None)).unwrap();
        }
    });
    for round in 0..ROUNDS {
        for _ in 0..(round % 50) * 20 {
            std::hint::spin_loop();
        }
        reader.wake();
        assert_eq!(
            ends.recv_timeout(WAIT),
            Ok(Err(Failure::Timeout)),
            "round {round}"
        );
    }
    handle.join().unwrap();
    still_carries(&*reader, &writer);

    // With nobody blocked it ends the next receive, and only that one; two are one.
    reader.wake();
    reader.wake();
    ends_at_once(&*reader);
    waits_out(&*reader, SHORT);

    // What is held comes first, whichever came first, and spends the wake.
    writer.send(b"one").unwrap();
    writer.send(b"two").unwrap();
    assert_eq!(held_beside_a_wake(&*reader), b"one");
    assert_eq!(held_beside_a_wake(&*reader), b"two");
    waits_out(&*reader, SHORT);
    reader.wake();
    writer.send(b"later").unwrap();
    assert_eq!(held_beside_a_wake(&*reader), b"later");
    waits_out(&*reader, SHORT);

    // Cancelled, it ends nothing, and what is held stays.
    reader.wake();
    reader.unwake();
    waits_out(&*reader, SHORT);
    writer.send(b"held").unwrap();
    thread::sleep(SHORT);
    reader.wake();
    reader.unwake();
    assert_eq!(reader.receive(Some(WAIT)).unwrap().unwrap(), b"held");
    still_carries(&*reader, &writer);

    // Closing from another thread ends a wait without limit, and the end is answered however often it is asked or woken.
    let blocked = Arc::clone(&reader);
    let handle = thread::spawn(move || blocked.receive(None));
    thread::sleep(Duration::from_millis(20));
    reader.close();
    let ended = handle.join().unwrap();
    assert_ne!(ended, Err(Failure::Timeout));
    reader.wake();
    assert_eq!(reader.receive(None), ended);
    assert_eq!(reader.receive(None), ended);
}

/// The peer's end reaches a reader that waits without limit.
fn hears_the_peer_end(reader: impl Channel + 'static, writer: impl Channel) {
    let handle = thread::spawn(move || reader.receive(None));
    thread::sleep(Duration::from_millis(20));
    writer.close();
    assert_ne!(handle.join().unwrap(), Err(Failure::Timeout));
}

#[test]
fn a_websocket_channel_keeps_the_contract_at_both_ends() {
    let (near, far) = websockets();
    keeps_the_contract(near, far);
    let (near, far) = websockets();
    keeps_the_contract(far, near);
    let (near, far) = websockets();
    hears_the_peer_end(near, far);
}

#[test]
fn a_webtransport_channel_keeps_the_contract_at_both_ends() {
    let (near, far) = webtransports();
    keeps_the_contract(near, far);
    let (near, far) = webtransports();
    keeps_the_contract(far, near);
    let (near, far) = webtransports();
    hears_the_peer_end(near, far);
}

#[cfg(feature = "webrtc")]
#[test]
fn a_websocket_channel_climbed_onto_a_data_channel_keeps_the_contract() {
    use coqui_transport_web::Delivery;
    use coqui_transport_web::webrtc::{Port, Settings};
    let port = Port::bind(loopback(), Settings::default()).unwrap();
    let (near, far) = websockets_by(
        websocket::Listener::builder(loopback(), websocket::ServerTls::Plain).webrtc(&port),
        websocket::Dialer::builder().webrtc(Settings::default()),
    );
    let changes = near.datagrams().unwrap().path_changes().unwrap();
    far.datagrams().unwrap();
    assert_eq!(changes.recv_timeout(WAIT), Ok(Delivery::Unreliable));
    keeps_the_contract(near, far);
}
