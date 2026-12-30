//! What a listener's `next` answers when it has no connection to give, over real sockets on loopback.
#![cfg(any(feature = "websocket", feature = "webtransport"))]
// The ring provider, which rustls deprecates from 0.23.48 and this crate stays on.
#![allow(deprecated)]
#![allow(
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    clippy::result_large_err
)]

use std::net::SocketAddr;
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use coqui_transport_web::{Channel, Failure, ListenError, ListenFault};

const WAIT: Duration = Duration::from_secs(10);
const REFUSED: ListenError = ListenError {
    fault: ListenFault::Connection,
    failure: Failure::Permission,
};

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// An admission that refuses the first source it is asked about, each time it asks, and admits every other.
fn all_but_the_first() -> impl Fn(SocketAddr) -> bool + Send + Sync + 'static {
    let first = Mutex::new(None);
    move |source| {
        let mut first = first.lock().unwrap_or_else(PoisonError::into_inner);
        *first.get_or_insert(source) != source
    }
}

fn says_something<C: Channel>(client: &C, server: &C) {
    client.send(b"here").unwrap();
    assert_eq!(server.receive(Some(WAIT)).unwrap().unwrap(), b"here");
}

#[cfg(feature = "websocket")]
mod websocket {
    use super::*;
    use coqui_transport_web::websocket::{Channel, Dialer, Listener, ServerTls};
    use coqui_transport_web::{Dialer as _, Kind};
    use std::net::TcpStream;
    use url::Url;

    fn listener() -> Listener {
        Listener::builder(loopback(), ServerTls::Plain)
            .build()
            .unwrap()
    }

    fn dial(address: SocketAddr) -> thread::JoinHandle<Result<Channel, Failure>> {
        let url = Url::parse(&format!("ws://{address}/channel")).unwrap();
        thread::spawn(move || {
            Dialer::builder()
                .build()
                .unwrap()
                .dial(Kind::WebSocket, &url, WAIT)
        })
    }

    #[test]
    fn nothing_that_came_is_no_error() {
        let listener = listener();
        for wait in [Duration::ZERO, Duration::from_millis(50)] {
            assert!(matches!(listener.next(Some(wait)), Ok(None)), "{wait:?}");
            assert_eq!(
                listener.accept(Some(wait)).map(|_| ()),
                Err(Failure::Timeout)
            );
        }
    }

    #[test]
    fn a_refused_source_is_one_connection_and_the_next_is_taken() {
        let listener = Listener::builder(loopback(), ServerTls::Plain)
            .admission(all_but_the_first())
            .build()
            .unwrap();
        let address = listener.local_addr().unwrap();
        let _refused = TcpStream::connect(address).unwrap();
        let told = listener.next(Some(WAIT)).map(|_| ()).unwrap_err();
        assert_eq!(told, REFUSED);
        assert_eq!(Failure::from(told), Failure::Permission);
        assert_eq!(
            told.to_string(),
            "a connection was not taken: the operation was refused"
        );
        let client = dial(address);
        let pending = listener.next(Some(WAIT)).unwrap().expect("the good one");
        let server = pending.handshake().unwrap();
        says_something(&client.join().unwrap().unwrap(), &server);
    }

    #[test]
    fn accept_passes_over_a_refused_source() {
        let listener = Listener::builder(loopback(), ServerTls::Plain)
            .admission(all_but_the_first())
            .build()
            .unwrap();
        let address = listener.local_addr().unwrap();
        let _refused = TcpStream::connect(address).unwrap();
        let client = dial(address);
        let server = listener.accept(Some(WAIT)).unwrap();
        says_something(&client.join().unwrap().unwrap(), &server);
    }

    // The limit is the process's, so the test runs again in a process of its own, which lowers it.
    #[cfg(target_os = "linux")]
    #[test]
    fn no_descriptor_left_is_a_lack_of_resources_and_the_connection_waits() {
        const CHILD: &str = "COQUI_TEST_NO_DESCRIPTORS";
        if std::env::var_os(CHILD).is_none() {
            let ran = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "websocket::no_descriptor_left_is_a_lack_of_resources_and_the_connection_waits",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&ran.stdout);
            assert!(
                ran.status.success() && said.contains("1 passed"),
                "{said}{}",
                String::from_utf8_lossy(&ran.stderr)
            );
            return;
        }
        let listener = listener();
        let _waiting = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut before = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `before` is a live `rlimit` for the call to fill.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut before) },
            0
        );
        let none = libc::rlimit {
            rlim_cur: 0,
            ..before
        };
        // SAFETY: `none` is a live `rlimit`, and only this process's soft limit changes.
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const none) },
            0
        );
        let told = listener.next(Some(WAIT)).map(|_| ());
        let accepted = listener.accept(Some(WAIT)).map(|_| ());
        // SAFETY: `before` holds the limit the process came with.
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const before) },
            0
        );
        assert_eq!(told.unwrap_err().fault, ListenFault::Resources);
        assert_eq!(accepted, Err(Failure::PathLost));
        assert!(listener.next(Some(WAIT)).unwrap().is_some(), "it waited");
    }
}

#[cfg(feature = "webtransport")]
mod webtransport {
    use super::*;
    use coqui_transport_web::webtransport::{Channel, ClientTrust, Dialer, Listener};
    use coqui_transport_web::{CertificatePin, Dialer as _, Kind};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use std::sync::Arc;
    use url::Url;

    /// A listener with a certificate made for it, and the pin of that certificate.
    fn listener(
        admit: impl Fn(SocketAddr) -> bool + Send + Sync + 'static,
    ) -> (Listener, CertificatePin) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        // What pinning by hash requires: at most 14 days.
        params.not_before = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
        params.not_after = params.not_before + time::Duration::days(10);
        let certificate = params.self_signed(&key).unwrap().der().clone();
        let hash = wtransport::tls::Certificate::from_der(certificate.to_vec())
            .unwrap()
            .hash();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
        let listener = Listener::builder(loopback(), Arc::new(tls))
            .admission(admit)
            .build()
            .unwrap();
        (listener, CertificatePin::from_bytes(*hash.as_ref()))
    }

    fn dial(
        listener: &Listener,
        pin: CertificatePin,
    ) -> thread::JoinHandle<Result<Channel, Failure>> {
        let port = listener.local_addr().port();
        let url = Url::parse(&format!("https://127.0.0.1:{port}/channel")).unwrap();
        thread::spawn(move || {
            Dialer::builder(ClientTrust::Pinned(vec![pin]))
                .build()
                .unwrap()
                .dial(Kind::WebTransport, &url, WAIT)
        })
    }

    #[test]
    fn nothing_that_came_is_no_error() {
        let (listener, _pin) = listener(|_| true);
        for wait in [Duration::ZERO, Duration::from_millis(50)] {
            assert!(matches!(listener.next(Some(wait)), Ok(None)), "{wait:?}");
            assert_eq!(
                listener.accept(Some(wait)).map(|_| ()),
                Err(Failure::Timeout)
            );
        }
    }

    #[test]
    fn a_refused_source_is_one_connection_and_the_next_is_taken() {
        let (listener, pin) = listener(all_but_the_first());
        let refused = dial(&listener, pin);
        let told = listener.next(Some(WAIT)).map(|_| ()).unwrap_err();
        assert_eq!(told, REFUSED);
        assert_eq!(
            refused.join().unwrap().map(|_| ()),
            Err(Failure::Permission)
        );
        let client = dial(&listener, pin);
        // What the refused client sent again before it heard is refused again.
        let pending = loop {
            match listener.next(Some(WAIT)) {
                Err(told) => assert_eq!(told, REFUSED),
                Ok(pending) => break pending.expect("the good one"),
            }
        };
        let server = pending.handshake().unwrap();
        says_something(&client.join().unwrap().unwrap(), &server);
    }
}
