//! What a WebTransport peer can leave in this side's memory on streams nobody reads, over loopback. Each binds port 0.
#![cfg(feature = "webtransport")]
// The ring provider, which rustls deprecates from 0.23.48 and this crate stays on.
#![allow(deprecated)]
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use coqui_transport_web::webtransport::{self, ClientTrust};
use coqui_transport_web::{CertificatePin, Channel, Dialer as _, Failure, Kind, Limits, frame};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use url::Url;
use wtransport::quinn;

const WAIT: Duration = Duration::from_secs(20);

/// What one connection may send that nobody has read, over all its streams.
const CONNECTION_WINDOW: usize = 1_500_000;
/// The largest message in the tests that fill a session.
const MESSAGE: usize = 64 * 1024;
/// Room for what the channel reads off its stream itself: one message, and the read that ended it.
const READ_AHEAD: usize = MESSAGE + 32 * 1024;

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

struct Identity {
    certificate: CertificateDer<'static>,
    key: Vec<u8>,
}

impl Identity {
    fn new() -> Self {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        params.not_before = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
        params.not_after = params.not_before + time::Duration::days(10);
        let certificate = params.self_signed(&key).unwrap();
        Self {
            certificate: certificate.der().clone(),
            key: key.serialize_der(),
        }
    }

    fn tls(&self) -> rustls::ServerConfig {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![self.certificate.clone()],
                PrivatePkcs8KeyDer::from(self.key.clone()).into(),
            )
            .unwrap()
    }

    fn hash(&self) -> wtransport::tls::Sha256Digest {
        wtransport::tls::Certificate::from_der(self.certificate.to_vec())
            .unwrap()
            .hash()
    }

    fn dialer(&self) -> webtransport::DialerBuilder {
        let pin = CertificatePin::from_bytes(*self.hash().as_ref());
        webtransport::Dialer::builder(ClientTrust::Pinned(vec![pin]))
    }
}

/// Holds one message ahead of its reader, so what a peer sends stays on the stream.
fn unread() -> Limits {
    let mut limits = Limits::default();
    limits.max_message = MESSAGE;
    limits.pending = 1;
    limits
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// A session opened with none of this crate's own driver, so it does what a peer may.
async fn session(
    identity: &Identity,
    port: u16,
) -> (
    wtransport::Endpoint<wtransport::endpoint::endpoint_side::Client>,
    wtransport::Connection,
) {
    let config = wtransport::ClientConfig::builder()
        .with_bind_address(loopback())
        .with_server_certificate_hashes([identity.hash()])
        .build();
    let endpoint = wtransport::Endpoint::client(config).unwrap();
    let session = endpoint
        .connect(format!("https://127.0.0.1:{port}/"))
        .await
        .unwrap();
    (endpoint, session)
}

/// Writes for as long as it is let, counting what is accepted.
async fn pour(mut stream: quinn::SendStream, accepted: Arc<AtomicUsize>) {
    let data = vec![0; 16 * 1024];
    while let Ok(count) = stream.write(&data).await {
        accepted.fetch_add(count, Ordering::Relaxed);
    }
    // Refused: kept, so that it still counts against the streams allowed.
    std::future::pending().await
}

/// Opens every stream the peer allows, then writes on all of them until no write is accepted. Returns how many bytes were, and
/// the streams, which a drop would end. The first of each kind stop inside their type, so the peer's HTTP/3 layer waits on
/// them and takes up none of the others.
async fn flood(quic: &quinn::Connection) -> (usize, impl Sized + use<>) {
    const ALLOWED: Duration = Duration::from_millis(500);
    // The first byte of an eight-byte varint.
    const UNFINISHED: [u8; 1] = [0xc0];
    let (mut held, mut free) = (Vec::new(), Vec::new());
    let mut opened = 0;
    while let Ok(stream) = tokio::time::timeout(ALLOWED, quic.open_uni()).await {
        opened += 1;
        let kept = if opened <= 4 { &mut held } else { &mut free };
        kept.push(stream.unwrap());
    }
    let mut opened = 0;
    while let Ok(stream) = tokio::time::timeout(ALLOWED, quic.open_bi()).await {
        opened += 1;
        let kept = if opened == 1 { &mut held } else { &mut free };
        kept.push(stream.unwrap().0);
    }
    for stream in &mut held {
        stream.write_all(&UNFINISHED).await.unwrap();
    }
    let accepted = Arc::new(AtomicUsize::new(0));
    let mut pouring = tokio::task::JoinSet::new();
    for stream in free {
        pouring.spawn(pour(stream, Arc::clone(&accepted)));
    }
    let mut before = usize::MAX;
    loop {
        let now = accepted.load(Ordering::Relaxed);
        if now == before {
            return (now, (held, pouring));
        }
        before = now;
        tokio::time::sleep(Duration::from_millis(750)).await;
    }
}

#[test]
fn a_client_fills_no_more_than_one_window_before_its_channel_opens() {
    let identity = Identity::new();
    let listener = webtransport::Listener::builder(loopback(), Arc::new(identity.tls()))
        .limits(unread())
        .build()
        .unwrap();
    let port = listener.local_addr().port();
    let server = thread::spawn(move || listener.accept(Some(WAIT)).map(|_| ()));
    let accepted = runtime().block_on(async {
        let (_endpoint, session) = session(&identity, port).await;
        flood(session.quic_connection()).await.0
    });
    assert!(accepted > 0 && accepted <= CONNECTION_WINDOW, "{accepted}");
    assert!(server.join().unwrap().is_err());
}

#[test]
fn a_client_fills_no_more_than_one_window_beside_a_channel_nobody_reads() {
    let identity = Identity::new();
    let listener = webtransport::Listener::builder(loopback(), Arc::new(identity.tls()))
        .limits(unread())
        .build()
        .unwrap();
    let port = listener.local_addr().port();
    let server = thread::spawn(move || listener.accept(Some(WAIT)).unwrap());
    let accepted = runtime().block_on(async {
        let (_endpoint, session) = session(&identity, port).await;
        let (mut send, _receive) = session.open_bi().await.unwrap().await.unwrap();
        send.write_all(&frame::encode(b"open", MESSAGE).unwrap())
            .await
            .unwrap();
        let (accepted, _streams) = flood(session.quic_connection()).await;
        // The channel's own stream too, message after message.
        let message = frame::encode(&[7; MESSAGE], MESSAGE).unwrap();
        let mut more = 0;
        while let Ok(count) = tokio::time::timeout(
            Duration::from_millis(750),
            send.write(&message[more % message.len()..]),
        )
        .await
        {
            more += count.unwrap();
        }
        accepted + more
    });
    drop(server.join().unwrap());
    assert!(
        accepted > 0 && accepted <= CONNECTION_WINDOW + READ_AHEAD,
        "{accepted}"
    );
}

#[test]
fn a_server_fills_no_more_than_one_window_of_a_dialer() {
    let identity = Identity::new();
    let runtime = runtime();
    let endpoint = {
        let _inside = runtime.enter();
        let mut tls = identity.tls();
        tls.alpn_protocols = vec![wtransport::tls::WEBTRANSPORT_ALPN.to_vec()];
        let config = wtransport::ServerConfig::builder()
            .with_bind_address(loopback())
            .with_custom_tls(tls)
            .build();
        wtransport::Endpoint::server(config).unwrap()
    };
    let port = endpoint.local_addr().unwrap().port();
    let flooding = runtime.spawn(async move {
        let session = endpoint
            .accept()
            .await
            .await
            .unwrap()
            .accept()
            .await
            .unwrap();
        let _channel = session.accept_bi().await.unwrap();
        flood(session.quic_connection()).await.0
    });
    let client = identity
        .dialer()
        .limits(unread())
        .build()
        .unwrap()
        .dial(
            Kind::WebTransport,
            &Url::parse(&format!("https://127.0.0.1:{port}/")).unwrap(),
            WAIT,
        )
        .unwrap();
    client.send(b"open").unwrap();
    let accepted = runtime.block_on(flooding).unwrap();
    assert!(accepted > 0 && accepted <= CONNECTION_WINDOW, "{accepted}");
}

#[test]
fn streams_opened_beside_the_channel_do_not_stall_it() {
    const MESSAGES: usize = 64;
    let identity = Identity::new();
    let listener = webtransport::Listener::builder(loopback(), Arc::new(identity.tls()))
        .build()
        .unwrap();
    let port = listener.local_addr().port();
    let server = thread::spawn(move || {
        let channel = listener.accept(Some(WAIT)).unwrap();
        for _ in 0..MESSAGES {
            let message = channel.receive(Some(WAIT)).unwrap().unwrap();
            assert_eq!(message, [7; MESSAGE]);
        }
    });
    runtime().block_on(async {
        let (_endpoint, session) = session(&identity, port).await;
        let mut kept = Vec::new();
        // Each writes until it is refused, or until nothing more is taken.
        let beside = async |count: usize| {
            let mut streams = Vec::new();
            for _ in 0..count {
                let opening = tokio::time::timeout(WAIT, session.open_uni()).await;
                let mut stream = opening.unwrap().unwrap().await.unwrap();
                let whole = stream.write_all(&[0; 1_000_000]);
                let _ = tokio::time::timeout(Duration::from_millis(500), whole).await;
                streams.push(stream);
            }
            streams
        };
        kept.extend(beside(3).await);
        let opening = tokio::time::timeout(WAIT, session.open_bi()).await;
        let (mut send, _receive) = opening.unwrap().unwrap().await.unwrap();
        let message = frame::encode(&[7; MESSAGE], MESSAGE).unwrap();
        for sent in 0..MESSAGES {
            if sent == 1 {
                kept.extend(beside(3).await);
            }
            tokio::time::timeout(WAIT, send.write_all(&message))
                .await
                .expect("the channel stalled")
                .unwrap();
        }
        tokio::task::spawn_blocking(|| server.join().unwrap())
            .await
            .unwrap();
    });
}

#[test]
fn the_largest_messages_cross_both_ways_at_once_and_datagrams_beside_them() {
    // Each way carries several windows, in messages of the default limit.
    const MESSAGES: usize = 12;
    fn exchange(channel: &webtransport::Channel) {
        let size = Limits::default().max_message;
        thread::scope(|scope| {
            scope.spawn(|| {
                for index in 0..MESSAGES {
                    channel.send(&vec![index as u8; size]).unwrap();
                }
            });
            for index in 0..MESSAGES {
                let message = channel.receive(Some(WAIT)).unwrap().unwrap();
                assert_eq!(message.len(), size);
                assert!(message.iter().all(|byte| *byte == index as u8));
            }
        });
        let datagrams = channel.datagrams().unwrap();
        // One may be lost, so it is said until the other end has heard.
        let mut heard = false;
        for _ in 0..200 {
            datagrams.send(b"here").unwrap();
            match datagrams.receive(Some(Duration::from_millis(50))) {
                Ok(Some(payload)) => {
                    assert_eq!(payload, b"here");
                    heard = true;
                    break;
                }
                Ok(None) | Err(Failure::Timeout) => {}
                Err(failure) => panic!("{failure:?}"),
            }
        }
        assert!(heard);
        datagrams.send(b"here").unwrap();
        // Ends once the other end has heard too.
        channel.send(b"done").unwrap();
        assert_eq!(channel.receive(Some(WAIT)).unwrap().unwrap(), b"done");
    }
    let identity = Identity::new();
    let listener = webtransport::Listener::builder(loopback(), Arc::new(identity.tls()))
        .build()
        .unwrap();
    let port = listener.local_addr().port();
    let server = thread::spawn(move || {
        let channel = listener.accept(Some(WAIT)).unwrap();
        exchange(&channel);
        channel
    });
    let client = identity
        .dialer()
        .build()
        .unwrap()
        .dial(
            Kind::WebTransport,
            &Url::parse(&format!("https://127.0.0.1:{port}/")).unwrap(),
            WAIT,
        )
        .unwrap();
    exchange(&client);
    server.join().unwrap();
}

#[test]
fn datagrams_nobody_reads_are_held_up_to_a_bound_and_the_newest_stay() {
    const SENT: usize = 3000;
    const SIZE: usize = 1000;
    // The bound, and the one or two the driver has already taken up.
    const HELD: usize = 256 * 1024 + 2 * SIZE;
    let mut limits = Limits::default();
    limits.pending_datagrams = SENT;
    let identity = Identity::new();
    let listener = webtransport::Listener::builder(loopback(), Arc::new(identity.tls()))
        .limits(limits)
        .build()
        .unwrap();
    let port = listener.local_addr().port();
    let server = thread::spawn(move || listener.accept(Some(WAIT)).unwrap());
    let client = identity
        .dialer()
        .build()
        .unwrap()
        .dial(
            Kind::WebTransport,
            &Url::parse(&format!("https://127.0.0.1:{port}/")).unwrap(),
            WAIT,
        )
        .unwrap();
    client.send(b"open").unwrap();
    let server = server.join().unwrap();
    let sending = client.datagrams().unwrap();
    for index in 0..SENT {
        let mut payload = vec![0; SIZE];
        payload[..4].copy_from_slice(&(index as u32).to_le_bytes());
        sending.send(&payload).unwrap();
        // Paced, so they arrive rather than being dropped from the sender's queue.
        if index % 50 == 0 {
            thread::sleep(Duration::from_millis(5));
        }
    }
    thread::sleep(Duration::from_millis(500));
    let receiving = server.datagrams().unwrap();
    let mut held = 0;
    let mut last = 0;
    while let Ok(Some(payload)) = receiving.receive(Some(Duration::from_millis(500))) {
        held += payload.len();
        last = u32::from_le_bytes(payload[..4].try_into().unwrap()) as usize;
    }
    assert!(held > HELD / 2 && held <= HELD, "{held}");
    assert!(last > SENT / 2, "{last}");
}
