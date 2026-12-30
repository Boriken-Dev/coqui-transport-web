# `coqui-transport-web` — API header

Header-file-style reference for the `coqui-transport-web` crate: every public item with its signature, contract and gotchas, so the crate can be used without reading its source. It ships inside the package and is self-contained. Development documentation lives with the source at <https://github.com/Boriken-Dev/coqui-transport-web>.

| Feature | Adds | Default |
| --- | --- | --- |
| `websocket` | `websocket::{Channel, Dialer, DialError, Frames, Listener, Refusal}`, on `tungstenite`, `rustls`, `mio` and `socket2` | off |
| `webtransport` | `webtransport::{Channel, Dialer, Listener}`, on `wtransport`, with a small runtime inside | off |
| `webrtc` | `webrtc::{Port, Settings, Signaling}`, and a WebSocket channel that climbs onto a data channel, on `str0m`; implies both others | off |

MSRV Rust 1.89. A default build depends on `url`, `coqui-builder` and `coqui-transport` (by git revision: the family has no releases yet). Version
`0.0.0-alpha.0`, not published; the API may change in any release before 1.0.

Imports: the crate root holds the channel contract (`Channel`, `Datagrams`, `Delivery`, `Failure`, `Capabilities`, `Carrier`,
re-exported from `coqui-transport`, which defines them), `connect`, `Dialer`, `FailureExt`, `Endpoints`, `NonDefault` and, with a
driver feature, `Limits`, `Admission`, `Cancel`, `ListenError` and `ListenFault`. Public modules: `frame`, `prelude`, `webrtc`, `websocket`, `webtransport`.

`prelude` re-exports the settings setters traits (`LimitsSetters`, `WebSocketDialerSettingsSetters`, `WebSocketListenerSettingsSetters`, `WebTransportDialerSettingsSetters`, `WebTransportListenerSettingsSetters`, `WebrtcSettingsSetters`) for a builder in another crate that holds one of these settings types. This crate's own builders have the setters as methods and need no import.

The builders are `coqui_builder` derives (`#[derive(Builder)]` on a `*Parts` struct, named below): `Partial`, `Source`, `FillError`, `Missing` and `builder::BuildError` are coqui-builder's, not re-exported here. A driver's `build` is `Result<X, BuildError<Failure>>` where it can fail (`Missing(..)` for an input not given, `Failed(failure)` for what the old `Result<X, Failure>` said), `Result<Dialer, Missing>` for the WebSocket dialer. A builder is not `Clone`: keep the inputs and the `Partial`, and build twice from them.

It was `coqui-web-channel`, now a deprecated crate that re-exports this one and `coqui-transport`. A name that crate had is
here, except that `Failure::recovery` is a method of the `FailureExt` trait: import it.

No `unsafe` code (`#![forbid(unsafe_code)]`). No process-wide state. A dialer holds no trust roots: TLS is the caller's.

## Channels (crate root)

```rust
pub enum Kind {
    WebTransport,
    WebSocket,
}
```

A transport a channel runs over.

The contract below is `coqui_transport::Channel`, `Datagrams`, `Delivery` and `Failure`, re-exported unchanged. Both drivers
implement it, and `capabilities()` and `is_closed()` too.

```rust
pub trait Channel: Send + Sync {
    fn send(&self, message: &[u8]) -> Result<(), Failure>;
    fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure>;
    fn close(&self);
    fn set_max_message(&self, _bytes: usize) {}   // both ways, from the next read; a peer's answer to anything sent after this call meets it; default ignores it
    fn set_max_receive(&self, _bytes: usize) {}   // what it reads only, as above
    fn set_max_receive_after(&self, messages: usize, bytes: usize) -> Result<(), Failure> { /* 0: set_max_receive; else Err(Unsupported) */ }
    fn set_pending(&self, _messages: usize) -> Result<(), Failure> { Err(Failure::Unsupported) }   // how many unread messages the driver holds; 0 is 1
    fn set_max_send(&self, _bytes: usize) {}      // what it sends only: a side reading under a small bound can still answer up to the peer's
    fn send_timeout(&self, message: &[u8], _timeout: Option<Duration>) -> Result<(), Failure> { self.send(message) }   // waits for room
    fn datagrams(&self) -> Option<&dyn Datagrams> { None }   // Some on WebTransport; a WebSocket, or a channel wrapping another, has none
    fn peer_certificates(&self) -> Option<&[Vec<u8>]> { None }   // DER, the peer's own first; Some on a TLS WebSocket and on WebTransport
    fn capabilities(&self) -> Capabilities { /* only what datagrams() says */ }   // both drivers override it
    fn is_closed(&self) -> bool { false }                                          // both drivers track it
}
```

`capabilities()` on a WebSocket reports `Carrier::Messages`, the send and read bounds in force, and datagrams only where both ends
agreed (`Delivery::OverStream`, or `Unreliable` while a data channel is open); on WebTransport `Carrier::Stream`, the bounds, and
`Delivery::Unreliable` with the connection's current datagram size. It starts nothing: unlike `datagrams()`, it neither makes a
WebSocket hold datagrams nor begins a data-channel attempt. `is_closed()` is true once this side closed the channel or knows the
peer or a failure ended it; false promises nothing.

A reliable, ordered channel of whole messages. `peer_certificates` is the chain the peer presented and this side's rustls configuration accepted: the server's on a client, the client's on a server whose configuration asked for one. `None` without TLS, or when the peer presented none, as a client does when not asked. It proves what that configuration's verifier checked, and nothing about a channel wrapping this one.

`set_max_receive_after(n, bytes)` stages the read bound by position: the next `n` messages `receive` has not yet returned are held to the bound in force now, and every one after them to `bytes`. Both drivers judge each message by its position as they read it, however far they have read ahead of the reader, so the bound for message k does not depend on timing: a large message right behind the small one is taken, and one in its place is refused as any message over its bound is (on a WebSocket, a close with 1009 and `Failure::Protocol` at both ends). Positions count from what `receive` has returned at the call, so stage before the peer can send what the stage is for. A message already read when the call is made keeps its judgement. A later `set_max_receive_after`, `set_max_receive` or `set_max_message` replaces a stage not yet reached. Both drivers return `Ok`; the default, for a channel that cannot stage, changes nothing and returns `Failure::Unsupported`, except `n` = 0, which is `set_max_receive`. `Box<dyn Channel>` forwards it.

`wake()` ends one blocked `receive`, or the next, with `Failure::Timeout`, after what is held and leaving the channel open; `unwake()` cancels one no `receive` has spent. `websocket::Channel` (climbed onto a data channel or not) and `webtransport::Channel` implement both, and `can_wake()` is `true` for them: a `wake`, or a `close` from another thread, always ends a `receive(None)`, so a reader needs no timeout to be stopped. They are the messages' own: `Datagrams::receive` is not woken.

`set_pending(n)` sets how far one channel reads ahead of its reader: the driver holds at most `n` messages `receive` has not yet returned, and reads nothing more from the peer until the reader takes one, which holds the peer's sends back exactly as a slow reader does (on a WebSocket it still pings every `idle`, and neither end is taken for gone). A channel starts at its driver's `Limits::pending`; 0 is 1. A new limit governs only reading not yet done: a message already read stays, a lower limit drops nothing and holds the driver until the reader is below it, and a higher one wakes the driver at once. The bound for each message is still fixed by its position, staged or not, so the two combine in any order. Both drivers return `Ok`; the default, for a channel that cannot bound its read-ahead, changes nothing and returns `Failure::Unsupported`. `Box<dyn Channel>` forwards it.

`send_timeout` queues as `send` does but waits up to `timeout` for room rather than refusing; `None` waits as long as the channel lives. `Failure::Timeout` means no room in time: nothing was sent and the channel goes on. Each driver's own terms are in its section.

```rust
pub trait Datagrams: Send + Sync {
    fn max_size(&self) -> Option<usize>;                                          // what fits now; it can change; None: the peer takes none
    fn send(&self, payload: &[u8]) -> Result<(), Failure>;                        // Protocol if too large, and the channel goes on; Unsupported; PathLost
    fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure>;   // None once the connection ended; Timeout
    fn dropped(&self) -> u64;                                                     // discarded here: a reader behind, or on a WebSocket a link behind; network loss cannot be seen
    fn delivery(&self) -> Delivery;                                               // how they travel now
    fn path_changes(&self) -> Option<Receiver<Delivery>> { None }                 // each change from this call on, as the Delivery now in force; None: this path never changes
}
pub enum Delivery { Unreliable, OverStream }   // non_exhaustive
```

Raw datagrams beside the messages, whole or not at all. `Unreliable` (WebTransport): lost, reordered or repeated without notice. `OverStream` (a WebSocket whose client asked with `websocket::DialerBuilder::datagrams` and whose server agreed, which a `Listener` always does): in order and late rather than lost on the way, as tagged binary messages. **Outside any identity proof run on the messages**, so TLS is all that protects them. Read only once `datagrams()` is first called. Until then WebTransport's transport holds them in its bounded buffer, and a WebSocket discards and counts them. A WebSocket with the `webrtc` feature can change from `OverStream` to `Unreliable` and back during a connection: `max_size` follows the path, and one over it is refused with `Failure::Protocol` rather than moved.

```rust
pub trait Dialer {
    type Connection: Channel;
    fn dial(&mut self, kind: Kind, endpoint: &Url, timeout: Duration) -> Result<Self::Connection, Failure>;
}
```

Opens a channel of one kind. A driver, or a test.

```rust
pub trait Preflight<C: Channel> {
    fn check(&mut self, kind: Kind, channel: &C) -> Result<(), Failure>;
}
```

An optional liveness probe on a channel that just opened, before any authentication or application message.

```rust
pub struct NoPreflight;
```

No probe.

```rust
pub struct Unverified<C: Channel> { /* private */ }
```

A channel that is open and **not yet trusted**. Run the peer's identity proof on it before delivering any application message.

```rust
pub fn connect<D, P>(
    endpoints: &Endpoints,
    dialer: &mut D,
    probe: &mut P,
    timeout: Duration,
) -> Result<Unverified<D::Connection>, Failure>
where
    D: Dialer,
    P: Preflight<D::Connection>,
```

Opens WebTransport first, and WebSocket when that fails on the path before anything crossed.

```rust
pub trait FailureExt { fn recovery(self, failed: Kind, phase: Phase, has_websocket: bool) -> Recovery; }   // implemented for Failure
```

What a failure allows next. Only a path failure on `WebTransport`, with a WebSocket endpoint the peer advertised, allows a
fallback (`VerifyFallback` while opening, `VerifyAndReconcile` once active); a protocol failure only while opening; a certificate,
peer-proof, permission or cancel failure never. An operation of uncertain outcome is never replayed.

```rust
pub use coqui_builder::NonDefault;   // { setting: String (a key path in the settings type), value: Shown, default: Shown }; Shown prints `Type(text)` (`bool(true)`, `Duration(30s)`, `unset`); coqui_builder::non_defaults(&T) lists a settings type's differences from its defaults
```

A setting that differs from its default, as data. `websocket::Dialer::non_defaults()` and `websocket::Listener::non_defaults()` return
them (today `plain_beyond_loopback` only). The crate never logs or warns about one: the application decides what it means.

## Endpoints (crate root)

```rust
pub struct CertificatePin([u8; 32]);
```

The SHA-256 of a certificate a WebTransport client pins, written `sha256:<64 hex digits>`.

```rust
pub enum EndpointError {
    Empty,
    Url,
    WebTransport,
    WebSocket,
    NotPlain,
    HostMismatch,
    Pin,
}
```

Why a set of endpoints was refused.

```rust
pub struct Endpoints { /* private */ }
```

Explicit endpoints for one expected peer.

```rust
pub struct EndpointsBuilder { /* private */ }
```

Builds [`Endpoints`]; all validation happens in [`build`](Self::build). The defaults are the ones listed here; each of these three is the caller's to change:

```rust
pub fn EndpointsBuilder::allow_plain_websocket(self, allow: bool) -> Self   // ws:// on any host; default false
pub fn EndpointsBuilder::require_same_host(self, require: bool) -> Self     // default true; false lets the WebSocket URL name another host
pub fn EndpointsBuilder::fallback_with_pins(self, allow: bool) -> Self      // default false; true lets a path failure of a pinned WebTransport fall back
pub const fn Endpoints::{plain_websocket, same_host, fallback_with_pins}(&self) -> bool   // what was chosen, for the host to report
```

What each costs: a plain WebSocket is neither encrypted nor authenticated, so anything on the path reads and changes it; `websocket::Dialer` still
needs its own `plain_beyond_loopback(true)` to open one. Different hosts mean a fallback can reach another machine than WebTransport named. A
fallback while pins are held leaves the WebSocket with no certificate pin. In all three the application's peer proof is what vouches for the
other end. A certificate failure never falls back. Dart's `WebEndpoints` has `allowPlainWebSocket` and `requireSameHost` (no pin-fallback switch:
it never fell back on a pinned certificate failure and still falls back on `TransportUnavailable`).

## Failures (crate root)

```rust
pub enum Failure {
    Unsupported,
    Timeout,
    PathLost,
    NoProgress,
    SuspectedMtu,
    Certificate,
    PeerProof,
    Protocol,
    Permission,
    Cancelled,
}
```

A failure a driver can distinguish.

```rust
pub enum Phase {
    Opening,
    Active,
}
```

Whether application traffic has already crossed the channel.

```rust
pub enum Recovery {
    Deny,
    VerifyFallback,
    VerifyAndReconcile,
}
```

What a failed channel allows next.

## Framing (coqui_transport_web::frame)

```rust
pub const WEBTRANSPORT: coqui_transport::frame::LengthPrefix;   // LengthPrefix::u32_le().refuse_empty()
```

The framing of a WebTransport stream, as `coqui-transport`'s length-prefix codec, held to the old bytes by `tests/vectors/webtransport_frame.json`.
`encode` and `Decoder` delegate to it; `FrameError` and `DEFAULT_MAX_MESSAGE` are `coqui_transport::frame`'s.

```rust
pub const DEFAULT_MAX_MESSAGE: usize = 1024 * 1024;
```

The largest body a peer may send unless the application chooses otherwise: 1 MiB.

```rust
pub enum FrameError {
    Size,
}
```

A frame outside the bounds this side accepts.

```rust
pub fn encode(body: &[u8], maximum: usize) -> Result<Vec<u8>, FrameError> {
    // ...
}
```

Prefixes a non-empty body of at most `maximum` bytes with its length.

```rust
pub struct Decoder { /* private */ }
```

An incremental decoder for fragmented or coalesced stream bytes.

```rust
impl Decoder {
    pub const fn new(maximum: usize) -> Self {
        // ...
    }
    pub fn push(&mut self, part: &[u8]) {
        // ...
    }
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        // ...
    }
}
```

Methods for the `Decoder` struct.

## Limits (crate root, with a driver feature)

```rust
#[non_exhaustive] pub struct Limits { pub max_message: usize, pub pending: usize, pub pending_bytes: usize, pub handshake: Duration, pub queued_bytes: usize, pub send: Duration, pub idle: Duration, pub pending_datagrams: usize, pub websocket_datagram: usize }
// A coqui_builder::Describe type: every key optional, unknown keys refused, a duration is a number with an optional unit (`30`, `250ms`, `1.5h`); read a file's text as `Partial<Limits>` (coqui-builder's `serde` feature) and `build()`.
```

`#[non_exhaustive]`. Defaults: 1 MiB, 64 messages, 64 MiB of them, 10 s in total for a handshake, 64 MiB queued to send, 30 s for a WebSocket peer to take nothing while there is something to send, which ends the channel with `Failure::NoProgress`, a ping after 60 s of silence and `Failure::NoProgress` after 120 s. A message over `max_message` ends the channel with `Failure::Protocol`. When `pending`
messages or `pending_bytes` bytes of them wait for a slow reader, the driver stops reading from the peer, which holds the peer's sends back; `pending` is where each
channel starts, `Channel::set_pending` changes it for one, and 0 is 1. The message that reaches `pending_bytes` is still read whole, so a
channel holds under that and one message more. A WebSocket that has
stopped reading does not count the peer's silence, which it cannot hear, and pings the peer every `idle`, so neither end takes a
stalled reader for gone. The sending end still ends the channel with `Failure::NoProgress` once the peer has taken nothing for `send`.

## Admission (crate root, with a driver feature)

```rust
pub struct Admission                  // Clone, Debug; a listener builder's admission input
impl<F: Fn(SocketAddr) -> bool + Send + Sync + 'static> From<F> for Admission
```

Decides, for each connection and before any handshake work, whether a source address may start one. Pass a closure to a listener builder's `admission`; `Admission` only gives that setter a type to convert into.

## Cancelling a handshake (crate root, with a driver feature)

```rust
pub struct Cancel                     // Clone; Debug; from websocket::Pending::canceller or webtransport::Pending::canceller
pub fn cancel(&self) -> bool          // whether this call stopped a handshake that had not finished
```

A cancel before or during `Pending::handshake`, from any thread, makes it return `Failure::Cancelled` at once and closes the connection: a WebSocket's socket, or a WebTransport session (one not yet accepted is refused, which its dialer reads as `Failure::Permission`). Once the handshake has finished, a cancel does nothing and returns `false`. A server WebSocket handshake waits on the socket's readiness, its deadline and a cancel together, on the caller's thread and no other.

## Listening failures (crate root, with a driver feature)

```rust
pub struct ListenError { pub fault: ListenFault, pub failure: Failure }   // Copy; Eq, Debug, Display, Error; Failure: From<ListenError>
pub use coqui_transport::ListenFault;   // { Connection, Resources, Listener }; ListenFault::of(&std::io::Error) -> ListenFault
```

What a listener's `next` answers when it gives no connection for another reason than time (no connection in time is `Ok(None)`).
`fault` says what a host does, `failure` what happened.

| `fault` | What happened | What a host does | WebSocket | WebTransport |
| --- | --- | --- | --- | --- |
| `Connection` | one connection was not taken | asks again | admission refused it (`Failure::Permission`), or it broke before it was taken | admission refused it (`Failure::Permission`) |
| `Resources` | no descriptor or memory for another; it stays queued | waits, then asks again | yes | never told |
| `Listener` | the listener takes nothing more | ends it | any other error of accepting | its endpoint ended (`Failure::PathLost`) |

A WebTransport endpoint ends for good when its UDP socket fails (quinn stops it and only logs the system's error), so that is
`Listener`, and no lack of descriptors or memory can be told there. On a `Binding::Port` the public socket is the port's, whose
failures its listener does not see: `next` then only answers `Ok(None)`.

A listener's `accept`, and `coqui_transport::Listener::accept`, answer a `Failure`: they pass over a source admission refuses and
return every other failure, after a pause of up to 100 ms when there was no descriptor or memory.

## WebSocket (`coqui_transport_web::websocket`, feature `websocket`)

```rust
pub enum Frames { Text, Binary }            // default Text; a binary message on a Text channel is Failure::Protocol
pub struct Channel                          // implements coqui_transport_web::Channel
pub fn Dialer::builder() -> DialerBuilder     // no TLS until .tls(..): reaches only ws://; wss:// fails with Failure::Certificate
pub struct DialerParts                        // Debug (a header's value never prints); what DialerBuilder holds (derived by coqui_builder::Builder): settings, tls, headers
impl DialerBuilder {                          // derived; every setter takes and returns self, the last write wins; no Clone
    pub fn tls(self, tls: impl Into<Arc<rustls::ClientConfig>>) -> Self         // optional input
    pub fn headers(self, headers: impl Into<Vec<(String, String)>>) -> Self     // optional input: the whole list, in order, replacing the one before; a value never prints
    pub fn limits(self, limits: impl Into<Limits>) -> Self                        // a setter for every DialerSettings key
    pub fn local_addr(self, address: impl Into<Option<SocketAddr>>) -> Self    // binds each connection's socket there first
    pub fn frames(self, frames: impl Into<Frames>) -> Self
    pub fn datagrams(self, datagrams: bool) -> Self          // asks the server to agree; one that does not makes the dial Failure::Unsupported
    pub fn webrtc(self, settings: impl Into<Option<webrtc::Settings>>) -> Self  // feature webrtc; Some asks for datagrams too, and a climb where the listener can
    pub fn plain_beyond_loopback(self, allow: bool) -> Self  // ws:// beyond loopback too: not the default, reported
    pub fn fill(self, settings: Partial<DialerSettings>) -> Self                  // layers: only the keys the partial sets
    pub fn fill_from(self, source: &mut impl Source) -> Result<Self, FillError>
    pub fn build(self) -> Result<Dialer, Missing>   // nothing can be missing: every input is optional
    pub fn parts(self) -> Result<DialerParts, Missing>
}
#[non_exhaustive] pub struct DialerSettings { pub frames: Frames, pub datagrams: bool, pub limits: Limits, pub plain_beyond_loopback: bool, pub local_addr: Option<SocketAddr>, pub webrtc: Option<webrtc::Settings> }  // coqui_builder::Describe; webrtc with feature webrtc; trait DialerSettingsSetters
pub fn Dialer::settings(&self) -> DialerSettings
pub const fn Dialer::plain_beyond_loopback(&self) -> bool
pub fn Dialer::non_defaults(&self) -> Vec<NonDefault>   // every DialerSettings key that differs, by key path
pub fn Dialer::dial_detailed(&self, endpoint: &Url, timeout: Duration) -> Result<Channel, DialError>
#[non_exhaustive] pub enum DialError { Failed(Failure), Refused(Refusal) }  // Debug, Display, Error, From<Failure>; Failure: From<DialError>
#[non_exhaustive] pub struct Refusal { pub status: u16, pub retry_after: Option<tungstenite::http::HeaderValue>, pub body: Vec<u8> }  // Debug shows status
pub struct Connector                                                        // Clone, Debug; a coqui_transport::Connector
pub const fn Connector::new(dialer: Dialer, endpoint: Url) -> Self          // connect(timeout) dials that endpoint, each call with a clone of the dialer
pub fn Listener::builder(address: SocketAddr, tls: impl Into<ServerTls>) -> ListenerBuilder   // ServerTls::{Plain, Config(Arc<rustls::ServerConfig>)}, non_exhaustive; From<Arc<ServerConfig>>; ListenerBuilder::new().address(address).tls(tls)
pub struct ListenerParts                      // Debug; settings, address, tls, admission, webrtc
impl ListenerBuilder {                        // derived; no Clone
    pub fn new() -> Self                      // also Default
    pub fn address(self, address: impl Into<SocketAddr>) -> Self   // required input: placement, not a setting
    pub fn tls(self, tls: impl Into<ServerTls>) -> Self            // required input
    pub fn admission(self, admit: impl Into<Admission>) -> Self    // any Fn(SocketAddr) -> bool + Send + Sync + 'static; decided on each connection
    pub fn webrtc(self, port: impl Into<webrtc::Port>) -> Self     // feature webrtc; a &Port converts; a port whose settings are not enabled is the same as none
    pub fn limits(self, limits: impl Into<Limits>) -> Self
    pub fn frames(self, frames: impl Into<Frames>) -> Self
    pub fn origins(self, origins: impl Into<Option<Vec<String>>>) -> Self   // the list, replacing the one before; None, the default: any origin
    pub fn plain_beyond_loopback(self, allow: bool) -> Self         // plain WebSocket beyond loopback, such as 0.0.0.0: reported
    pub fn fill(self, settings: Partial<ListenerSettings>) -> Self
    pub fn fill_from(self, source: &mut impl Source) -> Result<Self, FillError>
    pub fn build(self) -> Result<Listener, BuildError<Failure>>     // Missing(address, tls), or Failed(Failure::Permission | why it could not bind)
    pub fn parts(self) -> Result<ListenerParts, Missing>
}
#[non_exhaustive] pub struct ListenerSettings { pub frames: Frames, pub limits: Limits, pub origins: Option<Vec<String>>, pub plain_beyond_loopback: bool }  // coqui_builder::Describe; trait ListenerSettingsSetters
pub fn Listener::plain_beyond_loopback(&self) -> bool
pub fn Listener::non_defaults(&self) -> Vec<NonDefault>
pub fn Listener::local_addr(&self) -> Result<SocketAddr, Failure>
pub fn Listener::next(&self, timeout: Option<Duration>) -> Result<Option<Pending>, ListenError>   // Ok(None): none came in time
pub const fn Pending::peer_addr(&self) -> SocketAddr                         // the source Listener::next admitted
pub fn Pending::canceller(&self) -> Cancel                                   // abandons the handshake from another thread
pub fn Pending::handshake(self) -> Result<Channel, Failure>
pub fn Pending::handshake_until(self, deadline: Instant) -> Result<Channel, Failure>   // as handshake, and no later than deadline: Failure::Timeout
pub fn Listener::accept(&self, timeout: Option<Duration>) -> Result<Channel, Failure>
// on the port of an HTTP server: it answers the request, then gives up the connection
pub fn Answer::to<'a>(key: &[u8], protocols: impl IntoIterator<Item = &'a str>) -> Answer   // Sec-WebSocket-Key; the Sec-WebSocket-Protocol values
pub fn Answer::accept(&self) -> &str                                         // Sec-WebSocket-Accept
pub const fn Answer::protocol(&self) -> Option<&'static str>                 // Sec-WebSocket-Protocol, left out when None
pub fn Answer::channel(&self, taken: Taken, limits: Limits, frames: Frames) -> Result<Channel, Failure>   // after the 101
pub struct Taken { pub tcp: std::net::TcpStream, pub tls: Option<rustls::ServerConnection>, pub read: Vec<u8> }
pub fn Channel::send_completed_until(&self, message: &[u8], deadline: Instant) -> Result<(), Failure>  // Ok once the socket has taken the message whole
pub fn Channel::abort_without_drain(&self)                                    // ends the channel now: nothing more is sent, no close frame, no waiting
pub fn Channel::next_signal(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure>  // feature webrtc, Signaling::ByCaller
pub fn Channel::deliver_signal(&self, signal: &[u8]) -> Result<(), Failure>                        // feature webrtc, Signaling::ByCaller
```

`ServerTls::Plain` on a non-loopback address is `BuildError::Failed(Failure::Permission)` at `build`, unless `plain_beyond_loopback(true)` makes the deliberate choice. A dialer refuses `ws://` beyond loopback with `Failure::Permission` before connecting, unless `plain_beyond_loopback(true)`. A listener or dialer that allows it says so in `plain_beyond_loopback()` and in its `Debug`, for the host to show; neither prints. `Endpoints` takes `ws://` on any host when `allow_plain_websocket(true)`. `accept` runs one handshake, bounded in total by `Limits::handshake`, passing over a source admission refuses. `Listener::next` returns a `Pending` before its handshake, for a server that runs `Pending::handshake` on threads of its own so one slow peer cannot hold up others. `send` answers `Failure::NoProgress` at once while `Limits::queued_bytes`, or 256 messages, wait to be sent; `send_timeout` waits for room instead, woken by the worker only while a sender waits, and answers why the worker ended once it has: `Failure::Protocol` when either end refused what the other sent, otherwise `Failure::PathLost`. A message over the bound a reader set, or one that breaks the wire, ends the channel with a close code saying so (1009, 1002, 1003 or 1007): the reading end reports `Failure::Protocol`, and so does the sending end once the close arrives, to its reader and its senders. The reading end then reads and discards what the peer still sends until the peer closes, for up to 500 ms, so the close is not lost to a reset. `close` returns once what was queued has gone, or the peer has taken nothing for `Limits::send`. Each channel has a worker thread that sleeps on its socket and on its callers, so an idle channel takes no CPU and a message goes as soon as it is sent; the wait holds up to two file handles beside the socket. `Failure::Certificate` means a certificate was rejected, by this side or the peer's; any other TLS error is `Failure::Protocol`, since one forged record can cause it.

**On an HTTP server's port.** The server judges the request (who may ask, the `Origin`, `GET`, `Upgrade: websocket`, version 13),
answers `101` with `Answer`'s headers, and gives up the connection whole: the socket out of its runtime, the TLS session, and what it
read past the request. `Answer::channel` runs a listener's own driver on it; it does not wait for the peer. No web framework is a
dependency. With axum: `hyper::upgrade::on(request)`, then `hyper_util::server::conn::auto::upgrade::downcast::<TokioIo<Io>>`, where
`Io` is what its listener serves (`TcpStream`, or `tokio_rustls`'s `TlsStream<TcpStream>`, whose `into_inner` gives both halves); hyper's
own `downcast` answers no there. `tests/http_server.rs` is that server. HTTP/2 has no connection to give, and the data-channel climb is a
listener's alone.

`Answer::channel` starts a thread at once. **A server open to peers that have proved nothing waits for a peer's first bytes before it**, on its
own runtime and with a limit: not at all when hyper's `read_buf` holds something, or the TLS session has decrypted something
(`process_new_packets()?.plaintext_bytes_to_read()`), else `timeout(within, tcp.peek(&mut [0]))`, dropping the connection unless that is
`Ok(Ok(1))`. A silent peer then costs no thread. One that sends a byte costs one, so the first `receive` keeps a timeout.

`send_completed_until` queues as `send_timeout` does, then waits until the socket (and TLS) has taken every byte of that message and of what was queued before it, or `deadline`: `send` answers once a message is queued, this once it has gone. It does not say the peer read it. `Failure::Timeout` means the deadline passed, and the message may still be queued and go out, so a caller that gives up ends the channel; `Failure::Protocol` and `Failure::NoProgress` are `send`'s (a message over `Limits::queued_bytes` never finds room); once the channel ended it is why it ended (`Failure::Cancelled` after `abort_without_drain`). Datagrams are not counted. `abort_without_drain` drops what is queued, sends no close frame and does not wait for the peer, where `close` sends it all first and may wait up to `Limits::send` on a peer that reads nothing: the peer sees the connection drop. A sender waiting meets `Failure::Cancelled`, as does any send after; a repeat call, or `close` after it, does nothing. `handshake_until` bounds one handshake by a caller's deadline as well as `Limits::handshake`; `accept(timeout)` and `Dialer::dial(.., timeout)` already took a wait.

Both listeners are `coqui_transport::Listener`s: `accept()` with no timeout waits for the next connection, and a failed handshake
fails that call only. Their own `accept(timeout)` is the inherent method; call the trait's as `coqui_transport::Listener::accept(&l)`.

`Dialer::dial_detailed` returns `DialError::Refused` for an HTTP response that declines the upgrade, over TCP or TLS.
The body is untrusted text as bytes. It has at most 4 KiB, and can be empty or partial because the dial uses only what arrived
with the headers. Chunk framing is removed and content encodings are left intact. The first Retry-After header is kept as
received. `Debug` and `Display` show the refusal's status alone. It blocks, as every dial does.
`Failure::from(error)` gives `Permission` for a refusal and the original failure otherwise. The `Dialer` trait, `Connector` and
`connect` still return `Failure`. A browser exposes neither the HTTP status nor the body to the page.

`origins`, of both drivers' `ListenerSettings`, is the browser origins that may connect. `None`, the default and what a configuration
that leaves the key out gives, allows any. A list allows the origins in it, compared as whole strings, and a request with no `Origin`
header, as one from outside a browser has none; an empty list so refuses every request that names an origin. A refused one is answered
403, and `handshake` and `accept` fail.

## WebTransport (`coqui_transport_web::webtransport`, feature `webtransport`)

The WebTransport dependency discards the HTTP status of a refused session. The dialer reports `Failure::Unsupported`.

```rust
pub struct Channel                          // implements coqui_transport_web::Channel
pub fn Dialer::builder(trust: impl Into<ClientTrust>) -> DialerBuilder   // ClientTrust::{Pinned(Vec<CertificatePin>), Config(Arc<rustls::ClientConfig>)}, non_exhaustive; DialerBuilder::new().trust(trust)
pub struct Connector                                                        // Clone, Debug; a coqui_transport::Connector
pub const fn Connector::new(dialer: Dialer, endpoint: Url) -> Self
pub struct DialerParts                                  // Debug; what DialerBuilder holds (derived by coqui_builder::Builder): settings, trust
impl DialerBuilder {                                    // derived; Debug is not promised; no Clone
    pub fn new() -> Self                                // also Default
    pub fn trust(self, trust: impl Into<ClientTrust>) -> Self   // required input
    pub fn limits(self, limits: impl Into<Limits>) -> Self       // a setter for every DialerSettings key, the last write wins
    pub fn mtu(self, mtu: impl Into<Mtu>) -> Self                  // UDP payload sizes and path-MTU discovery; see below
    pub fn local_addr(self, address: impl Into<Option<SocketAddr>>) -> Self   // binds the UDP socket there, one per address tried
    pub fn fill(self, settings: Partial<DialerSettings>) -> Self                        // layers: only the keys the partial sets
    pub fn fill_from(self, source: &mut impl Source) -> Result<Self, FillError>
    pub fn build(self) -> Result<Dialer, BuildError<Failure>>    // Missing(trust), or Failed(Failure::Unsupported) when the runtime could not start
    pub fn parts(self) -> Result<DialerParts, Missing>
}
#[non_exhaustive] pub struct DialerSettings { pub limits: Limits, pub local_addr: Option<SocketAddr>, pub mtu: Mtu }  // coqui_builder::Describe; trait DialerSettingsSetters
pub fn Dialer::settings(&self) -> DialerSettings
pub fn Dialer::non_defaults(&self) -> Vec<NonDefault>
pub fn Listener::builder(binding: impl Into<Binding>, tls: impl Into<ServerTls>) -> ListenerBuilder   // ServerTls::{Config(Arc<rustls::ServerConfig>), PerConnection(Arc<dyn Fn(SocketAddr, SocketAddr) -> Arc<ServerConfig>>)} (ServerTls::per_connection(f); From<Arc<ServerConfig>>), non_exhaustive; Binding::{Address(SocketAddr), Port(webrtc::Port)} (feature webrtc: one listener per port, a second is Failure::Permission), non_exhaustive; ListenerBuilder::new().binding(binding).tls(tls)
pub struct ListenerParts                                // Debug; settings, binding, tls, admission
impl ListenerBuilder {                                  // derived; no Clone
    pub fn new() -> Self                                // also Default
    pub fn binding(self, binding: impl Into<Binding>) -> Self    // required input
    pub fn tls(self, tls: impl Into<ServerTls>) -> Self          // required input
    pub fn admission(self, admit: impl Into<Admission>) -> Self  // any Fn(SocketAddr) -> bool + Send + Sync + 'static
    pub fn limits(self, limits: impl Into<Limits>) -> Self
    pub fn origins(self, origins: impl Into<Option<Vec<String>>>) -> Self   // the list, replacing the one before; None, the default: any origin
    pub fn mtu(self, mtu: impl Into<Mtu>) -> Self
    pub fn fill(self, settings: Partial<ListenerSettings>) -> Self
    pub fn fill_from(self, source: &mut impl Source) -> Result<Self, FillError>
    pub fn build(self) -> Result<Listener, BuildError<Failure>>
    pub fn parts(self) -> Result<ListenerParts, Missing>
}
#[non_exhaustive] pub struct ListenerSettings { pub limits: Limits, pub origins: Option<Vec<String>>, pub mtu: Mtu }  // coqui_builder::Describe; trait ListenerSettingsSetters
pub fn Listener::settings(&self) -> ListenerSettings
pub fn Listener::non_defaults(&self) -> Vec<NonDefault>
pub const fn Listener::local_addr(&self) -> SocketAddr
pub fn Listener::next(&self, timeout: Option<Duration>) -> Result<Option<Pending>, ListenError>   // Ok(None): none came in time
pub const fn Pending::peer_addr(&self) -> SocketAddr                         // the source admission judged; on a Port the client's, not its relay's
pub const fn Pending::local_addr(&self) -> SocketAddr                        // the address the client reached; on a wildcard bind the one it sent to, on a Port the port's
pub fn Pending::canceller(&self) -> Cancel                                   // abandons the handshake from another thread
pub fn Pending::handshake(self) -> Result<Channel, Failure>
pub fn Listener::accept(&self, timeout: Option<Duration>) -> Result<Channel, Failure>
```

`ServerTls::PerConnection` builds each connection's TLS configuration in `Pending::handshake`, before its QUIC handshake, from the source and the local address `Pending` reports, so a client certificate verifier can judge a client by both, or keep strangers from different sources apart. The handshake itself runs on the listener's runtime threads, where nothing set up around `Pending::handshake` (a thread-local scope) is in force. Its ALPN is set to WebTransport's; `ServerTls::Config` gives every connection the one configuration. A dialer whose certificate the server refuses, or which presented none to a server requiring one, fails with `Failure::Certificate`, as a TLS WebSocket reads the same alerts (bad, unsupported, revoked, expired or unknown certificate, unknown CA, access denied, certificate required); another TLS alert is `Failure::Unsupported`.

```rust
pub const MIN_MTU: u16 = 1200;
#[non_exhaustive] pub struct Mtu { pub initial: u16, pub min: u16, pub discovery: bool, pub upper_bound: u16 }   // Copy; coqui_builder::Describe; defaults 1200, 1200, true, 1452
pub const fn Mtu::check(&self) -> Result<(), MtuError>                       // the first of initial/min below MIN_MTU
pub struct MtuError                                                            // Display names the key and value; key() -> &'static str, value() -> u16
```

`mtu` (a setting of both builders, keys `mtu.initial`, `mtu.min`, `mtu.discovery`, `mtu.upper_bound`) sets the UDP payload sizes of that side's connections; each end searches on its own and the two directions of a path need not agree. The defaults are quinn's, so nothing changes unless set. `initial` is the size used before discovery measures the path: larger is more efficient where the path carries it, and a path that does not drops those packets until black-hole detection falls to `min`, stalling meanwhile. `min` is what the path is known to carry, and Initial packets are padded to it: above what the path carries, no connection opens. `discovery` off keeps the size at `initial` (no probe is ever lost; a path that could carry more is not used to the full). `upper_bound` is how far discovery searches (quinn caps it at 65527): every probe above the path's size is lost, which on a tunnel with a smaller MTU than 1452 a host may log as a send error (Windows 10040, 1389-byte datagrams); set it to the path's size, or turn discovery off. A datagram's `max_size` follows the size in force. `initial` or `min` below 1200 is `Failure::Unsupported` from `build` (quinn would raise it silently); `Mtu::check` says which value. Dart and JS have no such setting.

`Listener::next` sends a source to retry first, since UDP sources are forgeable, then judges it by admission, and `Pending::handshake` completes it. A source admission refuses, or a `Pending` dropped before its handshake, is closed with QUIC's CONNECTION_REFUSED, which its dialer reports as `Failure::Permission` and never falls back from. `next` answers a source admission refuses as `ListenFault::Connection`; `accept` passes over it. The client cannot tell that from any QUIC server refusing a connection (quinn also does when it runs out of connection IDs), and anyone who saw its first packet can forge one, as with a TCP reset. Each dialer and listener runs its own runtime, and its calls block. Inside an async runtime, call them from its blocking pool.

`send` waits up to `Limits::send` for the peer's flow control, then ends the stream with `Failure::NoProgress`. `send_timeout(Some(t))` waits `t` instead: `Failure::Timeout` if nothing of the message went, and the channel goes on; `Failure::NoProgress` if part of it went, and the stream ends, since nothing can follow half a frame. Flow control often takes part of a message before it stops, so expect either. `send_timeout(None)` is `send`.

## The ladder (`coqui_transport_web::webrtc`, feature `webrtc`)

```rust
pub struct Settings { pub enabled: bool, pub attempt: Duration, pub path_mtu: usize, pub public_address: Option<SocketAddr>, pub any_candidate: bool, pub signaling: Signaling, pub max_sessions: usize, pub max_relays: usize, pub max_per_address: usize, pub relay_idle: Duration }
// A coqui_builder::Describe type; signaling is "on-channel" or "by-caller"; trait SettingsSetters.
pub enum Signaling { OnChannel, ByCaller }            // non_exhaustive; default OnChannel
pub struct Port                                       // Clone; Debug
pub fn Port::bind(address: SocketAddr, settings: Settings) -> Result<Self, Failure>   // Permission when taken or not allowed; Unsupported for settings that leave no room
pub fn Port::local_addr(&self) -> SocketAddr
pub fn Port::relays(&self) -> usize                   // QUIC sources relayed now
pub fn Port::data_channels(&self) -> usize            // data channels held now, opening or open
```

`#[non_exhaustive]`. Defaults: on, 5 s for an attempt, a path of 1280 bytes, no public address, a candidate only where the peer is, `OnChannel`, 256 data channels, 512 relays, 64 of either for one IP address, 120 s for a relay's silence on the listener's side. Settings with a `path_mtu` of 116 or less, or a zero time or count, are `Failure::Unsupported` from `Port::bind` and from a `webrtc` dialer's `dial`.

A `Port` reads the first byte of each packet (RFC 9443): QUIC to a loopback relay in front of a `webtransport::Listener` built on a `Binding::Port`, STUN and DTLS to a data channel, anything else dropped. One worker thread serves it and sleeps while nothing is due; at rest it wakes when `str0m` asks, every few seconds per data channel. It ends with its last clone, listener or channel: the socket and relays close and the thread is joined.

A WebSocket whose dialer sets `webrtc` asks for `coqui-web-ladder.1` and `coqui-web-datagrams.1`, and a listener built with `webrtc(&port)` prefers the first, which adds tag 2, a signal: one byte, 1 offer, 2 answer or 3 refused, then the session description. A listener with no port never agrees to it, and a dialer without `webrtc` never asks. The attempt starts at each end when `datagrams()` is first called there, once per channel. The channel is unordered with no retransmits, created by the dialer. Until it opens, and after it dies, datagrams stay in the WebSocket; each switch is reported by `path_changes`. An attempt that fails changes nothing and reports nothing.

## Gotchas

- A dialled channel, from `connect` or a `Connector`, is open and unauthenticated. `connect` returns it as `Unverified`.

- `Unverified` proves nothing about the peer. Run the identity proof before `into_verified`.
- `connect` never retries after returning, and an endpoint with pins never falls back, even on a path failure.
- A pin needs a certificate valid for at most 14 days, ECDSA P-256, in browsers and in `ClientTrust::Pinned` alike. Otherwise it is refused as `Failure::Certificate`.
- A WebTransport dialer given a host name tries every address it resolves to, the families taking turns from the resolver's first, a new attempt every 250 ms beside those still opening (RFC 8305); the first to open wins. A failure that is not about the path, such as a rejected certificate, ends the dial at once, whichever address gave it. The name is resolved by the system before the dial's timeout starts, as a WebSocket dialer's is. An address literal is dialled as it is.
- WebSocket `Text` frames: `Channel::send` refuses bytes that are not UTF-8 before they reach the wire.
- `DialerBuilder::local_addr` (both drivers) binds before connecting, so a listener's admission and `Pending::peer_addr` see that
  address. Give port 0. Only endpoint addresses of its family are tried. An address this host cannot bind, or an endpoint with
  none of its family, fails the dial with `Failure::Unsupported` before anything is sent (`Failure::Permission` when the address
  is taken or not allowed). A second loopback address such as `127.0.0.2` works only where the system binds it and routes it to
  loopback; where it cannot be bound, the dial is that `Failure::Unsupported`.
- A WebSocket or WebTransport channel reads ahead of its reader, up to `pending` messages (or what `set_pending` set) and `pending_bytes`, and judges
  each by the receive bound in force when it reads it. A bound raised just before `receive` does not
  reach a message already being read: raise it before the peer can send larger, or that message ends the channel with
  `Failure::Protocol` at both ends. To read the next message under a small bound and the rest under a larger one, as with a peer
  that still owes a proof, stage it with `set_max_receive_after(1, larger)` before the peer can send either.
- `set_pending` after a handshake reaches only what the driver has not read yet, and a driver starts reading as soon as the channel
  opens: up to `Limits::pending` messages (64 by default) may already be held by then. To hold a peer that still owes a proof to one
  message from its first, give the listener `Limits { pending: 1, .. }` and call `set_pending` with a larger value on each channel once
  its peer is proved. Besides those messages, a channel holds only bytes below them, none of which `max_message` multiplies: what
  its last read brought in beyond the message (under tungstenite's 128 KiB read buffer on a WebSocket, under 16 KiB on WebTransport),
  what TLS has decrypted, and the transport's own window: the system's TCP receive buffer, or QUIC's connection window (1,500,000
  bytes over all streams, below).
- A WebTransport session's streams together hold at most 1,500,000 bytes the peer sent and nobody has read, on a listener and on a
  dialer: QUIC's connection window. The channel's stream has a window of 1,250,000 of them (quinn's default, 100 Mbit/s over 100 ms).
  Datagrams not yet read are held up to 256 KiB, the oldest going first. None of these is a setting.
- A session has one stream for its channel, and the peer's others are bounded. A client may have two bidirectional streams open, its
  CONNECT request and the channel's, so a further one a page asks for stays unopened (`createBidirectionalStream()` does not resolve)
  while the channel lives; a server may open none towards a dialer. Either end may have eight unidirectional streams open, of which
  HTTP/3 uses up to three. One opened in the session is refused with STOP_SENDING and what arrived on it is discarded, so its writer
  meets an error and the channel goes on; it counts until its opener ends it. A peer whose streams stop before they say what they are
  keeps their part of the window, and can hold up its own channel.
- A data channel's `max_size` is at most 1100 bytes, and less for a smaller `path_mtu`: a fragmented unreliable message is lost when any fragment is. The peer's own limit is not read.
- An empty datagram sent from Rust on a data channel is refused with `Failure::Protocol`: `str0m` writes nothing for one. One arriving from a browser is delivered.
- A datagram sent from a data channel's end before the other end has switched still arrives: each end listens on both paths.
- `Port`'s candidate names the address the WebSocket connection arrived at, with the UDP port's number. Behind a proxy or NAT set `Settings::public_address`: the default is wrong there, and tells the peer an address it had no other way to learn. A peer always learns the address it is given. On a host with several addresses, bind one: a reply leaves by whichever the system picks, on a wildcard socket.
- A peer can name any candidate in an answer. the dialer's `webrtc` setting refuses one not at the WebSocket's peer unless `Settings::any_candidate`; candidates in an offer are discarded. A browser has no such check for a server named by host name.
- A listening data channel answers checks only from its WebSocket peer's IP address, and once its peer nominates a source it hears from that one alone, so a client holding the credentials cannot point the port's traffic elsewhere or take another session's path. A check is routed by the fragment it names, anything else by its source. Behind a proxy the WebSocket peer is the proxy: set `any_candidate` on the `Port`, and each session is then held to the first source its peer nominated, which that peer could have forged.
- One IPv4 address, or one IPv6 /64 (all of which one host can use), holds at most `max_per_address` relays and as many data channels. Behind a proxy every client has the proxy's address.
- Through a reverse proxy a UDP path needs a stream block for the port, or the host's own port with `public_address`. Without one the attempt fails and the ladder ends at the WebSocket.
- A relay is a socket per QUIC source, so a flood of forged sources is a real cost, which the caps bound. Past either cap a new source replaces the oldest of the same kind with no finished handshake and at least half a second old, or is dropped, and takes at least a 1200-byte first packet. A relay whose WebTransport handshake finished is never replaced and ends when its connection does, after which only a first packet of 1200 bytes from that source starts another for 10 s; one is kept alive only by what the listener sends, never by the source. A flood of more than the cap per half second still holds back new WebTransport sessions, which fall back like any failed WebTransport. It shares the port's one thread with the data channels, so it can slow them too.
- A relay's address is a loopback port the system hands out, so it can come back for another source. A Retry token names that address and lasts seconds, and went only to the source it was minted for. No address-validation token is handed out on a port: one is bound to an IP address, and every relay is 127.0.0.1.
- a `webtransport::Listener` on a `Binding::Port` sees the relay's address, not the client's, inside `wtransport`; admission and `Debug` read through to the real one. A local process reaching its loopback socket directly is refused when admission is set. QUIC's ECN does not cross the relay.
- `Datagrams::path_changes` before `datagrams()` is not possible, and an event between the two calls is missed: read `delivery()` after subscribing. A climbing channel tells only its 16 most recent subscriptions.
- Signals on the channel have what TLS gives them. For datagrams bound to a peer proof use `Signaling::ByCaller` and carry them inside the proven link. Then, while the data channel is open, a datagram tagged inside the WebSocket is discarded and counted, so everything received is inside the proof; before it opens, and after it dies, they are what TLS gives them.
