//! What the drivers share: the bounds, and the one place a received message waits.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Instant;

use crate::frame::DEFAULT_MAX_MESSAGE;
use coqui_transport::{Failure, ListenFault};

/// The bounds a peer cannot exceed. Every value has a finite default.
///
/// A [`coqui_builder::Describe`] type a file fills: every key is optional (an absent one is its default), an unknown key is
/// refused, and a duration is a number with an optional unit (`30`, `250ms`, `1.5h`). It is `#[non_exhaustive]`: start from
/// [`Default`] and assign the fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq, coqui_builder::Describe)]
#[map(deny_unknown_fields)]
#[non_exhaustive]
pub struct Limits {
    /// The largest message accepted or sent, in bytes. Larger ends the channel.
    #[map(default = Limits::default().max_message)]
    pub max_message: usize,
    /// Messages read and held for a slow reader, after which the driver stops reading from the peer. Each channel starts here,
    /// and [`Channel::set_pending`](crate::Channel::set_pending) changes it for one. 0 is 1.
    #[map(default = Limits::default().pending)]
    pub pending: usize,
    /// Bytes of messages read and held for a slow reader, from which on the driver stops reading from the peer: it holds fewer than
    /// this and one more message. 0 is 1.
    #[map(default = Limits::default().pending_bytes)]
    pub pending_bytes: usize,
    /// How long opening may take in total: TCP or QUIC, TLS, and the HTTP upgrade.
    #[map(default = Limits::default().handshake)]
    pub handshake: Duration,
    /// Bytes queued to send, past which `send` answers `Failure::NoProgress` rather than growing.
    #[map(default = Limits::default().queued_bytes)]
    pub queued_bytes: usize,
    /// How long a peer may take nothing while there is something to send, where a driver waits at all. It ends the channel
    /// with `Failure::NoProgress`.
    #[map(default = Limits::default().send)]
    pub send: Duration,
    /// Silence after which a WebSocket peer is pinged, and twice this after which it is gone: `Failure::NoProgress`.
    #[map(default = Limits::default().idle)]
    pub idle: Duration,
    /// Datagrams held for a slow reader, past which new ones are discarded and counted. Unlike a message, a datagram slows nobody.
    /// Over a WebSocket it also bounds those waiting to be sent.
    #[map(default = Limits::default().pending_datagrams)]
    pub pending_datagrams: usize,
    /// The largest datagram over a WebSocket, in bytes, whichever way it goes. There is no packet to fit there, so it is a choice,
    /// and one over it is refused here and discarded from a peer. WebTransport's comes from the path.
    #[map(default = Limits::default().websocket_datagram)]
    pub websocket_datagram: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_message: DEFAULT_MAX_MESSAGE,
            pending: 64,
            pending_bytes: 64 * 1024 * 1024,
            handshake: Duration::from_secs(10),
            queued_bytes: 64 * 1024 * 1024,
            send: Duration::from_secs(30),
            idle: Duration::from_secs(60),
            pending_datagrams: 256,
            websocket_datagram: 64 * 1024,
        }
    }
}

/// Whether a listener whose setting is `origins` takes a request that names `origin`.
pub(crate) fn origin_allowed(origins: Option<&[alloc::string::String]>, origin: &str) -> bool {
    origins.is_none_or(|allowed| allowed.iter().any(|allowed| allowed == origin))
}

/// Abandons one pending handshake from another thread, from [`websocket::Pending::canceller`](crate::websocket::Pending::canceller)
/// or [`webtransport::Pending::canceller`](crate::webtransport::Pending::canceller). Cloning it gives another handle on the same one.
#[derive(Clone)]
pub struct Cancel(alloc::sync::Arc<Abandon>);

impl Cancel {
    /// Stops the handshake if it has not finished: it returns [`Failure::Cancelled`] and its connection closes. Returns whether
    /// this call stopped it; once a handshake has finished, or was already stopped, it does nothing.
    pub fn cancel(&self) -> bool {
        let mut stage = self.0.stage.lock().unwrap_or_else(PoisonError::into_inner);
        let Stage::Waiting(interrupt) = core::mem::replace(&mut *stage, Stage::Cancelled) else {
            return false;
        };
        drop(stage);
        if let Some(interrupt) = interrupt {
            interrupt();
        }
        true
    }
}

impl core::fmt::Debug for Cancel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let stage = self.0.stage.lock().unwrap_or_else(PoisonError::into_inner);
        f.write_str(match *stage {
            Stage::Waiting(_) => "Cancel(waiting)",
            Stage::Cancelled => "Cancel(cancelled)",
            Stage::Finished => "Cancel(finished)",
        })
    }
}

/// What a [`Cancel`] acts on: one handshake, and how to stop it while it waits on the network.
#[derive(Default)]
pub(crate) struct Abandon {
    stage: Mutex<Stage>,
}

enum Stage {
    Waiting(Option<alloc::boxed::Box<dyn FnOnce() + Send>>),
    Cancelled,
    Finished,
}

impl Default for Stage {
    fn default() -> Self {
        Self::Waiting(None)
    }
}

impl Abandon {
    pub(crate) fn handle(self: &alloc::sync::Arc<Self>) -> Cancel {
        Cancel(alloc::sync::Arc::clone(self))
    }

    /// Sets how a cancel interrupts the wait, made only the first time and only while the handshake waits.
    pub(crate) fn interrupt_with(
        &self,
        make: impl FnOnce() -> Option<alloc::boxed::Box<dyn FnOnce() + Send>>,
    ) {
        let mut stage = self.stage.lock().unwrap_or_else(PoisonError::into_inner);
        if let Stage::Waiting(interrupt @ None) = &mut *stage {
            *interrupt = make();
        }
    }

    pub(crate) fn cancelled(&self) -> bool {
        matches!(
            *self.stage.lock().unwrap_or_else(PoisonError::into_inner),
            Stage::Cancelled
        )
    }

    /// Ends the wait: a cancel that came first wins, and one that comes later does nothing.
    pub(crate) fn finish(&self) -> Result<(), Failure> {
        let mut stage = self.stage.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(*stage, Stage::Cancelled) {
            return Err(Failure::Cancelled);
        }
        *stage = Stage::Finished;
        Ok(())
    }

    /// Finishes the wait when dropped, so a handshake that returns early releases what the interrupt holds.
    pub(crate) const fn finishing(&self) -> Finishing<'_> {
        Finishing(self)
    }
}

pub(crate) struct Finishing<'a>(&'a Abandon);

impl Drop for Finishing<'_> {
    fn drop(&mut self) {
        let _ = self.0.finish();
    }
}

/// What a channel's reader lets its driver read: the largest message, by the message's position in the stream, and how many
/// messages and bytes ahead of the reader. A staged bound takes effect at a position fixed when it is staged, however far the driver has
/// read ahead.
#[derive(Debug)]
pub(crate) struct Reading {
    bounds: Mutex<Bounds>,
    // Messages the reader has taken: the position the next `receive` returns.
    taken: core::sync::atomic::AtomicU64,
    // Messages read that the reader has not taken, past which the driver reads nothing more. At least 1.
    ahead: core::sync::atomic::AtomicUsize,
    // Bytes of those messages, and how many stop the driver. At least 1.
    held: core::sync::atomic::AtomicUsize,
    ahead_bytes: usize,
}

#[derive(Debug)]
struct Bounds {
    now: usize,
    // From this position on, this bound.
    staged: Option<(u64, usize)>,
}

impl Reading {
    pub(crate) const fn new(bytes: usize, ahead: usize, ahead_bytes: usize) -> Self {
        Self {
            bounds: Mutex::new(Bounds {
                now: bytes,
                staged: None,
            }),
            taken: core::sync::atomic::AtomicU64::new(0),
            ahead: core::sync::atomic::AtomicUsize::new(at_least_one(ahead)),
            held: core::sync::atomic::AtomicUsize::new(0),
            ahead_bytes: at_least_one(ahead_bytes),
        }
    }

    /// Sets how many messages the driver may hold for the reader. 0 is 1: a message is read before `receive` returns it.
    pub(crate) fn set_ahead(&self, messages: usize) {
        self.ahead
            .store(at_least_one(messages), core::sync::atomic::Ordering::SeqCst);
    }

    /// Whether the driver may read the message at `position`, counted from the first it read: whether it holds fewer messages and
    /// fewer bytes than the limits for the reader.
    pub(crate) fn may_read(&self, position: u64) -> bool {
        let held = position.saturating_sub(self.taken.load(core::sync::atomic::Ordering::SeqCst));
        let ahead = self.ahead.load(core::sync::atomic::Ordering::SeqCst);
        held < u64::try_from(ahead).unwrap_or(u64::MAX)
            && self.held.load(core::sync::atomic::Ordering::SeqCst) < self.ahead_bytes
    }

    /// Replaces the bound for every message not yet read, and any staged change.
    pub(crate) fn set(&self, bytes: usize) {
        let mut bounds = self.bounds.lock().unwrap_or_else(PoisonError::into_inner);
        bounds.now = bytes;
        bounds.staged = None;
    }

    /// The next `messages` the reader has not taken keep the bound in force; those after them are held to `bytes`.
    pub(crate) fn stage(&self, messages: usize, bytes: usize) {
        let from = self
            .taken
            .load(core::sync::atomic::Ordering::SeqCst)
            .saturating_add(u64::try_from(messages).unwrap_or(u64::MAX));
        let mut bounds = self.bounds.lock().unwrap_or_else(PoisonError::into_inner);
        bounds.staged = Some((from, bytes));
    }

    /// Called by the driver for each message, before the reader can take it.
    pub(crate) fn hold(&self, bytes: usize) {
        self.held
            .fetch_add(bytes, core::sync::atomic::Ordering::SeqCst);
    }

    /// Called by the reader for each message `receive` returns, with its length.
    pub(crate) fn taken(&self, bytes: usize) {
        self.held
            .fetch_sub(bytes, core::sync::atomic::Ordering::SeqCst);
        self.taken
            .fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    }

    /// The bound for the message at `position`, counted from the first the channel read. Positions only grow, so a staged change
    /// is made the bound in force once reached.
    pub(crate) fn at(&self, position: u64) -> usize {
        let mut bounds = self.bounds.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((from, bytes)) = bounds.staged
            && position >= from
        {
            bounds.now = bytes;
            bounds.staged = None;
        }
        bounds.now
    }

    /// The bound in force now, for `Debug`.
    pub(crate) fn current(&self) -> usize {
        self.bounds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .now
    }
}

const fn at_least_one(messages: usize) -> usize {
    if messages == 0 { 1 } else { messages }
}

/// Why a listener's `next` gave no connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ListenError {
    /// Whose failure it is, which says what a host does: go on, wait and go on, or end.
    pub fault: ListenFault,
    /// What failed.
    pub failure: Failure,
}

impl ListenError {
    /// A source the listener's admission refused.
    pub(crate) const REFUSED: Self = Self {
        fault: ListenFault::Connection,
        failure: Failure::Permission,
    };
}

impl fmt::Display for ListenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whose = match self.fault {
            ListenFault::Connection => "a connection was not taken",
            ListenFault::Resources => "no descriptor or memory for another connection",
            ListenFault::Listener => "the listener ended",
        };
        write!(f, "{whose}: {}", self.failure)
    }
}

impl core::error::Error for ListenError {}

impl From<ListenError> for Failure {
    fn from(error: ListenError) -> Self {
        error.failure
    }
}

/// How long an `accept` that found no descriptor or memory waits before it says so: the connection stays queued, so a caller
/// that asks again at once would otherwise spin.
const RESOURCES_PAUSE: Duration = Duration::from_millis(100);

/// What a listener's `accept` waits for: the next connection of `next`, within `timeout`. A refused source is not its answer,
/// and no other failure is waited past.
pub(crate) fn first_pending<P>(
    timeout: Option<Duration>,
    mut next: impl FnMut(Option<Duration>) -> Result<Option<P>, ListenError>,
) -> Result<P, Failure> {
    let deadline = timeout.map(|limit| Instant::now() + limit);
    let left = || deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
    loop {
        match next(left()) {
            Ok(Some(pending)) => return Ok(pending),
            Ok(None) => return Err(Failure::Timeout),
            Err(ListenError::REFUSED) => {}
            Err(error) => {
                if error.fault == ListenFault::Resources {
                    thread::sleep(left().map_or(RESOURCES_PAUSE, |left| left.min(RESOURCES_PAUSE)));
                }
                return Err(error.failure);
            }
        }
    }
}

/// Why a local address could not be bound: taken or not allowed, or not this host's to bind.
pub(crate) fn bind_failure(error: &std::io::Error) -> Failure {
    match error.kind() {
        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied => Failure::Permission,
        _ => Failure::Unsupported,
    }
}

/// Decides whether a source address may start a handshake, before any handshake work: a listener's `admission` input.
///
/// Any `Fn(SocketAddr) -> bool + Send + Sync + 'static` converts into one, so a closure is passed as it is. It is called on each
/// connection.
#[cfg(any(feature = "websocket", feature = "webtransport"))]
#[derive(Clone)]
pub struct Admission(alloc::sync::Arc<dyn Fn(core::net::SocketAddr) -> bool + Send + Sync>);

#[cfg(any(feature = "websocket", feature = "webtransport"))]
impl Admission {
    /// Whether `source` may start a handshake.
    pub(crate) fn admits(&self, source: core::net::SocketAddr) -> bool {
        (self.0)(source)
    }
}

#[cfg(any(feature = "websocket", feature = "webtransport"))]
impl<F> From<F> for Admission
where
    F: Fn(core::net::SocketAddr) -> bool + Send + Sync + 'static,
{
    fn from(admit: F) -> Self {
        Self(alloc::sync::Arc::new(admit))
    }
}

#[cfg(any(feature = "websocket", feature = "webtransport"))]
impl core::fmt::Debug for Admission {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Admission(..)")
    }
}

/// What a driver's worker leaves for the channel's reader, and what ends the reader's wait.
#[derive(Debug, Default)]
struct Queue {
    messages: VecDeque<Vec<u8>>,
    /// How many [`Feed`]s are left. With none and no message, the channel has ended.
    feeds: usize,
    /// Why it ended, when not in order. Met after the messages before it.
    failure: Option<Failure>,
    /// A `wake` no `receive` has spent.
    woken: bool,
    /// The reader is gone: what arrives is no one's.
    abandoned: bool,
}

#[derive(Debug, Default)]
struct Waiting {
    queue: Mutex<Queue>,
    arrived: Condvar,
}

impl Waiting {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The queue between a driver and its channel's reader.
pub(crate) fn inbox() -> (Feed, Inbox) {
    let waiting = Arc::new(Waiting::default());
    waiting.lock().feeds = 1;
    (Feed(Arc::clone(&waiting)), Inbox(waiting))
}

/// Why a [`Feed`] did not take a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// As many are held as the caller allows.
    Full,
    /// Nobody will read it.
    Ended,
}

/// The driver's half: the channel ends in order when the last clone of it is dropped.
#[derive(Debug)]
pub(crate) struct Feed(Arc<Waiting>);

impl Feed {
    /// Adds a message.
    pub(crate) fn push(&self, message: Vec<u8>) -> Result<(), Refused> {
        self.push_within(message, usize::MAX)
    }

    /// Adds a message unless `most` are held already.
    pub(crate) fn push_within(&self, message: Vec<u8>, most: usize) -> Result<(), Refused> {
        let mut queue = self.0.lock();
        if queue.abandoned || queue.failure.is_some() {
            return Err(Refused::Ended);
        }
        if queue.messages.len() >= most {
            return Err(Refused::Full);
        }
        queue.messages.push_back(message);
        drop(queue);
        self.0.arrived.notify_one();
        Ok(())
    }

    /// Ends the channel with `failure`, which the reader meets after what is already held. The first one stays.
    pub(crate) fn fail(&self, failure: Failure) {
        self.0.lock().failure.get_or_insert(failure);
        self.0.arrived.notify_all();
    }
}

impl Clone for Feed {
    fn clone(&self) -> Self {
        self.0.lock().feeds += 1;
        Self(Arc::clone(&self.0))
    }
}

impl Drop for Feed {
    fn drop(&mut self) {
        self.0.lock().feeds -= 1;
        self.0.arrived.notify_all();
    }
}

/// The receiving half of a channel. An end stays: every later read reports it again.
#[derive(Debug)]
pub(crate) struct Inbox(Arc<Waiting>);

impl Inbox {
    /// The next message; `Ok(None)` when the worker ended in order, which it does by dropping its [`Feed`], or the failure that
    /// ended it. A message or the end spends a [`wake`](Self::wake).
    pub(crate) fn receive(&self, timeout: Option<Duration>) -> Result<Option<Vec<u8>>, Failure> {
        // A timeout past what the clock holds is none.
        let until = timeout.and_then(|limit| Instant::now().checked_add(limit));
        let mut queue = self.0.lock();
        loop {
            let ended = queue.failure.is_some() || queue.feeds == 0;
            if ended || !queue.messages.is_empty() {
                queue.woken = false;
                return match (queue.messages.pop_front(), queue.failure) {
                    (Some(message), _) => Ok(Some(message)),
                    (None, Some(failure)) => Err(failure),
                    (None, None) => Ok(None),
                };
            }
            if core::mem::take(&mut queue.woken) {
                return Err(Failure::Timeout);
            }
            queue = match until {
                None => self
                    .0
                    .arrived
                    .wait(queue)
                    .unwrap_or_else(PoisonError::into_inner),
                Some(until) => {
                    let left = until.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(Failure::Timeout);
                    }
                    self.0
                        .arrived
                        .wait_timeout(queue, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
            };
        }
    }

    /// Ends one blocked `receive`, or the next, with [`Failure::Timeout`].
    pub(crate) fn wake(&self) {
        self.0.lock().woken = true;
        self.0.arrived.notify_all();
    }

    /// Cancels a wake no `receive` has spent.
    pub(crate) fn unwake(&self) {
        self.0.lock().woken = false;
    }
}

impl Drop for Inbox {
    fn drop(&mut self) {
        let mut queue = self.0.lock();
        queue.abandoned = true;
        queue.messages.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::{Failure, ListenError, ListenFault, RESOURCES_PAUSE, Reading, first_pending};
    use alloc::vec;
    use alloc::vec::Vec;
    use core::time::Duration;
    use std::time::Instant;

    /// Runs `first_pending` over `answers`, and says what it answered and how many it left.
    fn waited(mut answers: Vec<Result<Option<u8>, ListenError>>) -> (Result<u8, Failure>, usize) {
        answers.reverse();
        let answer = first_pending(Some(Duration::from_secs(5)), |_| {
            answers.pop().expect("no more was to be asked")
        });
        (answer, answers.len())
    }

    #[test]
    fn accept_passes_over_a_refused_source_and_over_nothing_else() {
        let fault = |fault| ListenError {
            fault,
            failure: Failure::PathLost,
        };
        assert_eq!(
            waited(vec![Err(ListenError::REFUSED), Ok(Some(1))]),
            (Ok(1), 0)
        );
        assert_eq!(
            waited(vec![Ok(None), Ok(Some(1))]),
            (Err(Failure::Timeout), 1)
        );
        for whose in [ListenFault::Connection, ListenFault::Listener] {
            assert_eq!(
                waited(vec![Err(fault(whose)), Ok(Some(1))]),
                (Err(Failure::PathLost), 1),
                "{whose:?}"
            );
        }
        let begun = Instant::now();
        assert_eq!(
            waited(vec![Err(fault(ListenFault::Resources)), Ok(Some(1))]),
            (Err(Failure::PathLost), 1)
        );
        assert!(begun.elapsed() >= RESOURCES_PAUSE);
    }

    #[test]
    fn a_staged_bound_starts_at_its_position_counted_from_what_the_reader_took() {
        let bound = Reading::new(10, 64, 1000);
        bound.taken(0);
        bound.stage(1, 99);
        // The driver may ask in any order of time, but only ever for a later position.
        assert_eq!(bound.at(1), 10);
        assert_eq!(bound.at(1), 10);
        assert_eq!(bound.at(2), 99);
        assert_eq!(bound.at(3), 99);
        assert_eq!(bound.current(), 99);
    }

    #[test]
    fn setting_a_bound_replaces_a_staged_one() {
        let bound = Reading::new(10, 64, 1000);
        bound.stage(2, 99);
        bound.set(20);
        assert_eq!(bound.at(5), 20);
        bound.stage(0, 30);
        assert_eq!(bound.at(5), 30);
    }

    #[test]
    fn a_driver_reads_ahead_only_as_far_as_the_reader_allows() {
        let reading = Reading::new(10, 1, 1000);
        assert!(reading.may_read(0));
        assert!(!reading.may_read(1));
        reading.taken(0);
        assert!(reading.may_read(1));
        reading.set_ahead(3);
        assert!(reading.may_read(3));
        assert!(!reading.may_read(4));
        // Lowered below what is held: nothing more is read until the reader has taken enough.
        reading.set_ahead(1);
        assert!(!reading.may_read(3));
        reading.taken(0);
        assert!(!reading.may_read(3));
        reading.taken(0);
        assert!(reading.may_read(3));
    }

    #[test]
    fn a_driver_reads_ahead_only_as_many_bytes_as_the_reader_allows() {
        let reading = Reading::new(10, 64, 15);
        reading.hold(10);
        assert!(reading.may_read(1));
        reading.hold(5);
        assert!(!reading.may_read(2));
        reading.taken(10);
        assert!(reading.may_read(2));
        // 0 is 1: one message at a time, whatever its size.
        let reading = Reading::new(10, 64, 0);
        assert!(reading.may_read(0));
        reading.hold(1);
        assert!(!reading.may_read(1));
    }

    #[test]
    fn a_read_ahead_of_0_is_1() {
        let reading = Reading::new(10, 0, 1000);
        assert!(reading.may_read(0));
        assert!(!reading.may_read(1));
        reading.set_ahead(0);
        assert!(reading.may_read(0));
        assert!(!reading.may_read(1));
    }
}
