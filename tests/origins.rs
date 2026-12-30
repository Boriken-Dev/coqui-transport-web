//! Which origins a listener's `origins` lets connect, the same over both carriers. Each test binds port 0 on loopback.
#![cfg(all(feature = "websocket", feature = "webtransport"))]
// The ring provider, which rustls deprecates from 0.23.48 and this crate stays on.
#![allow(deprecated)]
#![allow(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use coqui_transport_web::{Failure, websocket, webtransport};
use rustls::pki_types::PrivatePkcs8KeyDer;

const WAIT: Duration = Duration::from_secs(20);
const LISTED: &str = "https://app.example";
const OTHER: &str = "https://other.example";

/// A setting, the `Origin` a request names, and whether it may connect.
type Case = (Option<&'static [&'static str]>, Option<&'static str>, bool);

const CASES: [Case; 10] = [
    (None, None, true),
    (None, Some(LISTED), true),
    (None, Some(OTHER), true),
    (Some(&[]), None, true),
    (Some(&[]), Some(LISTED), false),
    (Some(&[]), Some("null"), false),
    (Some(&[LISTED]), None, true),
    (Some(&[LISTED]), Some(LISTED), true),
    (Some(&[LISTED]), Some(OTHER), false),
    (Some(&[OTHER, LISTED]), Some(LISTED), true),
];

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn setting(origins: Option<&[&str]>) -> Option<Vec<String>> {
    origins.map(|list| list.iter().map(|&origin| origin.to_owned()).collect())
}

/// What the listener's side says of a request that may connect or not.
fn expected(allowed: bool) -> Result<(), Failure> {
    if allowed {
        Ok(())
    } else {
        Err(Failure::Permission)
    }
}

#[test]
fn a_websocket_listener_takes_the_origins_its_setting_allows() {
    use tungstenite::client::IntoClientRequest;
    for (origins, named, allowed) in CASES {
        let listener = websocket::Listener::builder(loopback(), websocket::ServerTls::Plain)
            .origins(setting(origins))
            .build()
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || listener.accept(Some(WAIT)).map(|_| ()));
        let tcp = std::net::TcpStream::connect(address).unwrap();
        let mut request = format!("ws://{address}/").into_client_request().unwrap();
        if let Some(origin) = named {
            let headers = request.headers_mut();
            headers.insert("origin", origin.parse().unwrap());
        }
        let opened = tungstenite::client::client(request, tcp).is_ok();
        assert_eq!(opened, allowed, "{origins:?} {named:?}");
        assert_eq!(
            server.join().unwrap(),
            expected(allowed),
            "{origins:?} {named:?}"
        );
    }
}

#[test]
fn a_webtransport_listener_takes_the_origins_its_setting_allows() {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
    params.not_after = params.not_before + time::Duration::days(10);
    let certificate = params.self_signed(&key).unwrap().der().clone();
    let hash = wtransport::tls::Certificate::from_der(certificate.to_vec())
        .unwrap()
        .hash();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap(),
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    for (origins, named, allowed) in CASES {
        let listener = webtransport::Listener::builder(loopback(), Arc::clone(&tls))
            .origins(setting(origins))
            .build()
            .unwrap();
        let port = listener.local_addr().port();
        let server = thread::spawn(move || listener.accept(Some(WAIT)).map(|_| ()));
        let config = wtransport::ClientConfig::builder()
            .with_bind_address(loopback())
            .with_server_certificate_hashes([hash.clone()])
            .build();
        let mut options =
            wtransport::endpoint::ConnectOptions::builder(format!("https://127.0.0.1:{port}/"));
        if let Some(origin) = named {
            options = options.add_header("origin", origin);
        }
        runtime.block_on(async {
            let endpoint = wtransport::Endpoint::client(config).unwrap();
            let session = endpoint.connect(options.build()).await;
            assert_eq!(session.is_ok(), allowed, "{origins:?} {named:?}");
            if let Ok(session) = session {
                // The channel's stream, which ends the listener's handshake.
                let mut stream = session.open_bi().await.unwrap().await.unwrap();
                stream.0.write_all(&[0]).await.unwrap();
                let served = tokio::task::spawn_blocking(|| server.join().unwrap());
                assert_eq!(served.await.unwrap(), expected(allowed));
            } else {
                assert_eq!(server.join().unwrap(), expected(allowed));
            }
        });
    }
}

#[test]
fn origins_left_out_are_none_and_an_empty_list_is_a_setting() {
    use coqui_builder::{Partial, non_defaults};
    /// What a listener's `origins` came to be, and the keys that differ from their default.
    type Read = (Option<Vec<String>>, Vec<String>);
    fn read(text: &str) -> [Read; 2] {
        let names = |differing: Vec<coqui_builder::NonDefault>| {
            differing.into_iter().map(|one| one.setting).collect()
        };
        let websocket = toml::from_str::<Partial<websocket::ListenerSettings>>(text)
            .unwrap()
            .build()
            .unwrap();
        let webtransport = toml::from_str::<Partial<webtransport::ListenerSettings>>(text)
            .unwrap()
            .build()
            .unwrap();
        [
            (websocket.origins.clone(), names(non_defaults(&websocket))),
            (
                webtransport.origins.clone(),
                names(non_defaults(&webtransport)),
            ),
        ]
    }
    for (origins, differing) in read("") {
        assert_eq!(origins, None);
        assert!(differing.is_empty(), "{differing:?}");
    }
    for (origins, differing) in read("origins = []") {
        assert_eq!(origins, Some(Vec::new()));
        assert_eq!(differing, ["origins"]);
    }
    for (origins, differing) in read("origins = [\"https://app.example\"]") {
        assert_eq!(origins, Some(vec![LISTED.to_owned()]));
        assert_eq!(differing.len(), 1, "{differing:?}");
        assert!(differing[0].starts_with("origins"), "{differing:?}");
    }
}
