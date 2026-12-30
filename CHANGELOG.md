# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `ListenError` (`fault`, `failure`) and `ListenFault`, re-exported from `coqui-transport`: whether a listener's failure is one connection's (go on), a lack of descriptors or memory (wait, then go on) or the listener's own (end).
- `websocket::Dialer::dial_detailed` says why a server refused the opening: `DialError::Refused` holds the HTTP status, `Retry-After` and up to 4 KiB of the body, as far as it came with the headers. It converts to `Failure::Permission`, which the other dials still answer.
- `websocket::Channel` and `webtransport::Channel` implement `Channel::wake`, `unwake` and `can_wake`: a `receive` that waits without limit is ended from another thread without closing the channel, so a reader needs no timeout to come back and look.
- `Limits::pending_bytes` (64 MiB): a WebSocket or WebTransport driver stops reading from its peer once that many bytes of messages wait for a slow reader, as it does at `pending` messages.
- `websocket::Answer` and `websocket::Taken`: a channel on the port of an HTTP server. The server answers the request with `Answer`'s headers and gives up the connection (the socket, its rustls session, what it had read), and `Answer::channel` runs the listener's driver on it, datagrams included. No web framework is a dependency.
- `websocket::Channel::send_completed_until(message, deadline)`, which returns once the socket has taken the message whole (where `send` returns once it is queued) or `Failure::Timeout` at the deadline; `websocket::Channel::abort_without_drain()`, which ends the channel at once, dropping what is queued and sending no close frame; and `websocket::Pending::handshake_until(deadline)`, a handshake bounded by the caller's deadline as well as `Limits::handshake`. `send`, `send_timeout` and `close` are unchanged.

- `webtransport::Mtu` (`initial`, `min`, `discovery`, `upper_bound`; `MIN_MTU`, `Mtu::check`, `MtuError`), a setting `mtu` of both `webtransport::DialerSettings` and `ListenerSettings` with the builders' `mtu` setter: the UDP payload size a connection starts from, the size it is known to carry, whether it searches for a larger one (DPLPMTUD) and how far. The defaults are quinn's (1200, 1200, on, 1452), so nothing changes unless set. A path with a smaller MTU than 1452, such as a tunnel, loses every probe above it, which a host may log as a send error: set `upper_bound` to the path's size or turn `discovery` off. `initial` or `min` below 1200 is refused by `build()` as `Failure::Unsupported` (`Mtu::check` names the value). Dart and JS have no such setting: their stacks own the connection.
- Dart: `LimitedWebChannel` (`maxMessage`, a getter and a setter), implemented by the WebSocket and WebTransport channels and by `StagedChannel` (which passes it to its source). The longest message either way is a setting of each connection, default `defaultMaxMessage` (1 MiB), with no floor or ceiling, as `Limits::max_message` and `Channel::set_max_message` are in Rust. `FrameDecoder.maxBytes` is no longer final.
- `EndpointsBuilder::allow_plain_websocket`, `require_same_host` and `fallback_with_pins`, and the matching `Endpoints` accessors. Each loosens a strict default the caller can now choose against: `ws://` on any host (default `wss://` only), a WebSocket URL on another host than the WebTransport one (default same host), and a fall back to WebSocket on a path failure while certificate pins are held (default no fallback). Dart: `WebEndpoints(allowPlainWebSocket:, requireSameHost:)`.
- Dart: `openWebSocketChannel(..., connector:)` opens the socket itself, in place of `WebSocketChannel.connect`, so a caller on the Dart VM can give it an `HttpClient` that reaches the server by a route of its own (a proxy its platform's library knows nothing of). Passed through `connectWebChannel`'s `webSocketDialer`; the default is unchanged.
- **Builders and settings.** `websocket::Dialer::builder()`, `websocket::Listener::builder(address, ServerTls)`, `webtransport::Dialer::builder(ClientTrust)` and `webtransport::Listener::builder(Binding, ServerTls)` (`ServerTls::{Config, PerConnection}`: the per-connection hook is a required argument, never a setter that overrides the configuration) set a dialer or listener up by the setting's name (`limits`, `frames`, `datagrams`, `origins`, `admission`, `local_addr`, `plain_beyond_loopback`, `webrtc`, ...), then `build()`; there are no `new`, `bind`, `bind_plain`, `pinned`, `with_tls`, `on_port` or `with_` setters. `DialerSettings` and `ListenerSettings` (per driver), `Limits` and `webrtc::Settings` are `coqui_builder::Describe` types a file fills (a `Partial` of one, with coqui-builder's `serde` feature), and `fill(Partial::from(settings))` takes one whole; `Limits` and `Settings` are assigned field by field. `non_defaults()` is generated from the settings' schema and names every difference by key path (`limits.max_message`).
- `coqui_transport::Connector` and `Listener` for both drivers (`websocket::Connector`, `webtransport::Connector`, and the
  listeners), and `capabilities()` and `is_closed()` on both channels. `capabilities()` never starts datagram reading or a
  data-channel attempt.
- `NonDefault` and `websocket::{Dialer, Listener}::non_defaults()`: the settings that differ from their default, as data. The crate
  neither logs nor warns about them.
- `frame::WEBTRANSPORT`, the stream framing as a `coqui_transport::frame::LengthPrefix`, and the held wire vectors
  (`tests/vectors/webtransport_frame.json`) it is checked against.

### Changed

- **Breaking:** `websocket::Listener::next` and `webtransport::Listener::next` return `Result<Option<Pending>, ListenError>`. `Ok(None)` when no connection came within the time, where it was `Failure::Timeout`. A source admission refuses is now answered, as `ListenFault::Connection` with `Failure::Permission`, where `next` went on waiting. `accept` and `coqui_transport::Listener` answer as before; with no descriptor or memory, `accept` now pauses up to 100 ms before it says so.
- **Breaking:** `origins` of both listeners' settings is `Option<Vec<String>>`, and the builders' `origins` takes `impl Into<Option<Vec<String>>>` (a `Vec`, or `None`; an array no longer converts). `None`, the default, allows any origin. A list allows the origins in it and requests that name none, so an empty list refuses every request that names an origin, where it allowed all before: a host that passed an empty list to allow all now leaves `origins` out.
- A WebTransport session holds at most 1,500,000 bytes its peer sent on streams and nobody has read, over all its streams, and 256 KiB of datagrams; it was 1,250,000 bytes for each of up to 200 streams, and as much of datagrams. Listeners and dialers alike. The channel's own stream keeps its window of 1,250,000. A listener holds 64 KiB of packets of a connection whose handshake has not started rather than 10 MiB.
- A WebTransport peer has fewer streams beside the channel's: a client no further bidirectional one, a server none, and either end eight unidirectional ones, HTTP/3's own included. A unidirectional stream opened in the session is refused with STOP_SENDING rather than left unread.
- rustls 0.23.48 is accepted; 0.23.49 is not, whose servers cost an older client's first connection one more round trip.
- A `webtransport::Dialer` with no `local_addr` reaches a server on this machine from a loopback socket, not one open to every interface, so a firewall has nothing to ask about.
- `coqui-transport` and `coqui-builder` are at revisions 294c378 and c51fa94; `allow_plain_websocket`, `require_same_host` and `fallback_with_pins` are described as the options they are, with their defaults (off, on, off).
- `EndpointsBuilder::allow_plain_loopback` is replaced by `allow_plain_websocket`, which is not limited to loopback; Dart's `allowLocalPlainWebSocket` is `allowPlainWebSocket`.
- **The settings and builders are coqui-builder's.** `Limits`, `webrtc::Settings` and each driver's `DialerSettings` and `ListenerSettings` derive `coqui_builder::Describe` (`Frames` and `Signaling` derive `Leaf`), and `guatiao` and `guatiao-serde` are no longer dependencies. A file's text is read as `Partial<T>` and `build()`; a duration is a number with an optional unit (`30`, `250ms`, `1.5h`) and `[secs, nanos]` and `{secs, nanos}` are no longer read. Each builder is derived from a `*Parts` struct (`websocket::{DialerParts, ListenerParts}`, `webtransport::{DialerParts, ListenerParts}`) by `coqui_builder::Builder`: every setting has a setter taking `impl Into<..>` (a `bool` takes a `bool`), `fill(Partial<..>)` and `fill_from(source)` layer a file or the environment, the last write of a key wins, and `parts()` gives what `build()` converts. The entries keep their call shape (`Listener::builder(address, tls)`, `webtransport::Dialer::builder(trust)`); `ListenerBuilder::new()`, `.address(..)`, `.binding(..)`, `.tls(..)` and `.trust(..)` are the same inputs set by name.
- The WebSocket listener's `address` is an input of its builder, not a key of `ListenerSettings`; `tls`, `binding`, `trust`, `admission`, the data-channel `webrtc` port and the dialer's `tls` and `headers` are inputs too.
- `build()` answers `Result<X, BuildError<Failure>>` for the WebSocket and WebTransport listeners and the WebTransport dialer (`Missing(..)` for an input not given, `Failed(failure)` for what it answered before), and `Result<Dialer, Missing>` for the WebSocket dialer.
- `NonDefault` is `coqui_builder::NonDefault`: `value` and `default` are `Shown`, printed `Type(text)` (`bool(true)`, `Duration(30s)`, `unset`), and `NonDefault::new` takes `Shown`s.
- `websocket::DialerBuilder::webrtc(settings)` sets the `webrtc` key only; `build()` still asks for datagrams when it is set. A listener builder's `webrtc` takes `impl Into<Port>` (`&Port` converts).
- Setters are no longer `const`.

- `NonDefault` is `coqui_transport::NonDefault` (`setting` is a `String`, and the order is setting, value, default), and a `Capabilities` is set by `carrier`, `limits` and `datagrams`.
- The crate is `coqui-transport-web` (it was `coqui-web-channel`), in the `coqui-transport` family: the repository is
  `Boriken-Dev/coqui-transport-web` with the history of the old one, the library `coqui_transport_web`, the Dart package
  `coqui_transport_web`. `coqui-web-channel` is a deprecated crate that re-exports this one.
- `Channel`, `Datagrams`, `Delivery` and `Failure` are `coqui-transport`'s, unchanged in meaning and re-exported at this crate's
  root, so one trait is shared by every transport. The module `endpoints` is `endpoint`; `Dialer`, `Preflight`, `Kind`, `Phase`,
  `Recovery`, `Unverified` and `connect` live in `fallback` and are exported at the root.
- `Failure::recovery` is the method of the `FailureExt` trait (an inherent method cannot be added to a type of another crate).
- `frame::encode` and `frame::Decoder` delegate to `coqui-transport`'s length-prefix codec. The bytes are unchanged.
- Renamed (as `coqui-web-channel`): the crate is `coqui-web-channel` (`coqui_web_channel::`) and the Dart package `coqui_web_channel`, at <https://github.com/Boriken-Dev/coqui-web-channel>; modules, types and wire identifiers keep their names.
- A server's WebSocket handshake waits on the socket's readiness rather than in blocking reads, and starts no watchdog thread. Its
  limit still bounds it in total.
- A WebTransport dialer refused by the server, as a listener's admission refuses a source, fails with `Failure::Permission` rather
  than `Failure::PathLost`. `connect` therefore no longer falls back to WebSocket after such a refusal. The refusal is QUIC's
  CONNECTION_REFUSED, which any QUIC server may send and anyone who saw the client's first packet can forge.
- Breaking for a Dart class that implements these: `WebDatagrams.changes` and `DatagramWebChannel.carriedSignals` are new abstract members.
- `Limits::pending` is exact: a driver holds at most that many messages its reader has not taken. A WebSocket held one more, in its
  worker, and WebTransport one more, in its read loop.

### Removed

- `guatiao` and `guatiao-serde` as dependencies, and the writers they gave the settings types (`ToValue`, `Schema`): nothing writes a settings value out.
- The builders' `settings(s)`: use `fill(Partial::from(s))`.
- `websocket::DialerBuilder::header(name, value)`: set the whole list with `headers(vec)`, which replaces any earlier one.
- `Clone` on `websocket::DialerBuilder`, `webtransport::DialerBuilder` and the listener builders: keep the inputs and build twice from them.
- `NonDefault::of_settings` and `NonDefault::new(&str, &str, &str)`: `coqui_builder::non_defaults(&settings)` lists a settings type's differences.

### Fixed

- `webrtc::Settings::max_per_address` counts an IPv6 source by its /64, not by the exact address: a holder of one /64 could take every data channel and relay of a `Port`.
- A WebSocket dial no longer fails with `Failure::PathLost` when a signal reaches the dialing thread while it waits for the server: a blocking read or write that a signal interrupts is run again, since a receive with a timeout is never restarted by the system.
- A busy WebSocket on Windows no longer dies with `Failure::PathLost` or loses bytes. A worker polled its socket with a read timeout, which Windows says leaves a connection in an indeterminate state, and a read could fail with OS error 997. It now waits on the socket's readiness, with `mio` under the `websocket` feature: an idle channel takes no CPU and a message no longer waits for a poll to be sent.
- `close` no longer hangs when a channel's failure cannot reach a reader who is behind.
- A WebSocket dialer refuses `ws://` beyond loopback before connecting, so the refusal is always `Failure::Permission` and the server
  sees no connection. It used to connect first, and an unreachable address gave `Failure::Timeout` instead.
- A WebTransport dialer given a host name that resolves to both address families reaches a listener on either. It dialled only the
  first address, so `localhost` resolving to `::1` first timed out against a listener on `127.0.0.1`. It now tries each address, the
  families taking turns, a new attempt every 250 ms beside those still opening, and takes the first to open; a failure that is not
  about the path ends the dial at once.
- A WebSocket `send` after its worker ended answers `Failure::PathLost`. It answered `Failure::NoProgress` when what the worker left
  queued still filled `Limits::queued_bytes`, which read the same as a full queue.
- A WebSocket peer sending a message over the reader's bound no longer kills the worker in a debug build (tungstenite's
  `assertion failed: self.in_buffer.capacity() > len`), and in a release build no longer reads its own full buffer as the peer
  resetting. Either way the socket closed with bytes unread, and the reset made the peer's sends `Failure::PathLost`. The worker
  read through tungstenite again after a read had failed, while closing. It now never does: it closes with code 1009 (1002, 1003
  or 1007 for a broken wire), discards what the peer still sends until the peer closes, and the peer reports `Failure::Protocol`
  to its reader and to its senders.
- A WebSocket whose reader stops for longer than twice `Limits::idle` is no longer taken for gone by either end. The end not
  reading counted the silence it could not hear and ended with `Failure::NoProgress`; it now pings the peer every `idle` instead.
  Its worker sleeps until the reader takes a message rather than waking every 10 ms.
- A busy WebSocket sender reads between every 256 KiB it writes, rather than after as many as 256 queued messages, so a peer's
  close or ping is heard while large messages keep coming.
- A WebTransport client whose certificate the server refuses, or which presented none to a server requiring one, fails with
  `Failure::Certificate` rather than `Failure::PathLost`, so `connect` does not fall back to WebSocket after it. The refusal arrives
  as the server's close of the connection, carrying the TLS alert, which was read only when this side raised it.
- A WebTransport channel whose reader is behind no longer wakes every 5 ms to look for room: its read loop sleeps until the reader
  takes a message.

### Added

- `Channel::set_pending(messages)` changes how far one channel reads ahead of its reader: the driver holds at most `messages` that
  `receive` has not yet returned and reads nothing more from the peer until the reader takes one, so the peer's sends wait. A channel
  starts at its driver's `Limits::pending`, so a listener can start every channel at 1 and a link can raise one once its peer is
  proved, holding a stranger to a single message rather than 64. A new limit governs only reading not yet done: a lower one drops
  nothing, and a higher one lets the driver read on at once. Each message is still judged by the bound for its position, staged or
  not. 0 is 1. The WebSocket and WebTransport drivers return `Ok`; the default changes nothing and returns `Failure::Unsupported`, and
  `Box<dyn Channel>` forwards it.
- `websocket::Dialer::with_local_addr` and `webtransport::Dialer::with_local_addr` bind the dialer's socket to a chosen local
  address before it connects, so a listener's admission sees the connection come from there, as a test of per-source rules from a
  second loopback address needs. Only endpoint addresses of its family are tried. An address this host cannot bind, or an endpoint
  with none of its family, fails the dial with `Failure::Unsupported` (`Failure::Permission` when it is taken or not allowed). The
  `websocket` feature now depends on `socket2`, which `webtransport` already pulled in.
- `Channel::set_max_receive_after(messages, bytes)` stages a change to the read bound by position: the next `messages` that `receive`
  has not yet returned are held to the bound in force, and every one after them to `bytes`. The WebSocket and WebTransport drivers
  judge each message by its position as they read it, so a link can read a peer's proof under the handshake's bound and a large call
  right behind it under the full one, with no race against the driver's read-ahead. A message over its own bound is refused as before.
  The default changes nothing and returns `Failure::Unsupported`, unless `messages` is 0, which is `set_max_receive`; `Box<dyn Channel>`
  forwards it.
- `Channel::peer_certificates`: the DER chain the peer presented and this side's rustls configuration accepted, on a TLS WebSocket and on
  WebTransport, the server's on a client and the client's on a server that asked for one. `None` by default, on a plain WebSocket, and
  when the peer presented none.
- `websocket::Pending::peer_addr` and `webtransport::Pending::peer_addr`: the source address `Listener::next` admitted, which on a
  `webrtc::Port` is the client's rather than its relay's.
- `Channel::set_max_receive` and `Channel::set_max_send` bound what a channel reads and what it sends apart, so a side reading under
  a small limit can still answer up to its peer's. `set_max_message` still sets both. The defaults ignore them, as it does.
- `Channel::send_timeout` waits up to a caller's timeout for room rather than refusing, and answers `Failure::Timeout`, with nothing
  sent and the channel usable, when there was none. On a WebSocket it waits behind `Limits::queued_bytes` with no polling: the worker
  wakes a waiting sender as it takes a message or ends. On WebTransport it replaces `Limits::send` for that call, and a wait that
  ends after part of the message went ends the stream with `Failure::NoProgress`. The default sends at once.
- `Cancel`, from `websocket::Pending::canceller` and `webtransport::Pending::canceller`: abandons a server's handshake from another
  thread, before or while `Pending::handshake` runs, which then returns `Failure::Cancelled` and closes the connection. A cancel after
  the handshake finished does nothing.
- Plain WebSocket beyond loopback by a deliberate choice: `websocket::Listener::bind_plain`, which binds any address with no TLS, and
  `websocket::Dialer::with_plain_beyond_loopback`. Each reports the choice in `plain_beyond_loopback()` and in its `Debug`.
  `Listener::bind` with no TLS, a dialer without the choice and `Endpoints` still refuse it.
- Dart: `StagedChannel.nextSetupBytes` gives a setup message as its bytes, so a peer proof with a binary handshake, such as Noise's, runs on a staged channel. `nextSetupMessage` still decodes text, and the wire is unchanged.
- A ladder of datagrams: WebTransport's own, a WebRTC data channel on the same UDP port, then inside the WebSocket, behind the new `webrtc` feature in Rust and `DataChannelSettings` in Dart, both off by default. `webrtc::Port` shares one UDP port between an unmodified `wtransport` listener and data channels, by the first byte of each packet. A WebSocket with `Dialer::with_webrtc` and `Listener::with_webrtc` starts with its datagrams in the stream, offers over the channel it already has, and switches when the data channel opens. `Datagrams::delivery` and `max_size` follow the path, `path_changes` (Dart: `changes`) reports each switch, one over the limit is refused rather than moved, and if UDP is blocked only the attempt is lost. `Signaling::ByCaller` (Dart: `carriedSignals`) leaves the offer and answer to a caller, to carry inside a proven link, and then nothing tagged inside the WebSocket is taken while the data channel is open. A data channel answers checks only from its WebSocket peer's address and holds to the source its peer nominated; one IP address holds a share of relays and data channels; a relay is kept by a finished WebTransport handshake and ends with its connection.
- Raw datagrams beside a channel's messages: `Channel::datagrams` and `Datagrams` in Rust, `datagramsOf` and `WebDatagrams` in Dart. WebTransport's are the session's own. A WebSocket carries them as tagged binary messages when the client asks with `with_datagrams` and the server agrees, and `delivery` says which a caller has. Nobody is sent a tag they did not ask for.
- `webtransport::Listener::with_tls_per_connection` builds each connection's TLS configuration from the client's source and the
  local address it reached, so a client certificate verifier can judge a client by both. The handshake runs on the listener's own
  threads, where a scope the caller enters around `Pending::handshake` does not reach. `webtransport::Pending::local_addr` gives
  that local address: on a wildcard bind, the one the client sent to.

### Added

- Reliable message channels over WebTransport and WebSocket, in Rust and Dart, with explicit endpoints,
  a fallback policy that never downgrades after a security failure, and shared wire vectors.
