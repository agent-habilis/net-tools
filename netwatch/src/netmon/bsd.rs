use std::ops::ControlFlow;

#[cfg(any(target_os = "macos", target_os = "ios"))]
use libc::{RTAX_DST, RTAX_IFP};
use n0_error::stack_error;
use n0_future::{
    task::AbortOnDropHandle,
    time::{self, Duration},
};
use tokio::sync::mpsc;
use tracing::{trace, warn};

use super::actor::NetworkMessage;
#[cfg(any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))]
use crate::interfaces::bsd::{RTAX_DST, RTAX_IFP};
use crate::{
    interfaces::bsd::{WireMessage, parse_rib},
    ip::is_link_local,
};

#[derive(Debug)]
pub(super) struct RouteMonitor {
    _handle: AbortOnDropHandle<()>,
}

#[stack_error(derive, add_meta, from_sources, std_sources)]
#[non_exhaustive]
pub enum Error {
    #[error("IO")]
    Io { source: std::io::Error },
}

/// Maximum backoff between socket recreation attempts.
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Initial backoff, doubled toward [`MAX_BACKOFF`]. A socket that lived longer than that starts it again.
const INITIAL_BACKOFF: Duration = Duration::from_millis(50);

fn create_socket() -> std::io::Result<tokio::net::UnixStream> {
    let socket = socket2::Socket::new(libc::AF_ROUTE.into(), socket2::Type::RAW, None)?;
    socket.set_nonblocking(true)?;
    let socket_std: std::os::unix::net::UnixStream = socket.into();
    let socket: tokio::net::UnixStream = socket_std.try_into()?;

    trace!("AF_ROUTE socket bound");

    Ok(socket)
}

impl RouteMonitor {
    pub(super) fn new(sender: mpsc::Sender<NetworkMessage>) -> Result<Self, Error> {
        let socket = create_socket()?;
        let handle = tokio::task::spawn(run(socket, create_socket, sender));

        Ok(RouteMonitor {
            _handle: AbortOnDropHandle::new(handle),
        })
    }
}

/// Reads routing messages and forwards interesting changes.
///
/// Recreates the socket with `create` and with backoff on error. Returns when
/// the receiver is gone.
///
/// Each new socket counts as a change. The caller reads the state after it
/// created the first one.
async fn run(
    mut socket: tokio::net::UnixStream,
    mut create: impl FnMut() -> std::io::Result<tokio::net::UnixStream>,
    sender: mpsc::Sender<NetworkMessage>,
) {
    trace!("AF_ROUTE monitor started");

    let mut buffer = vec![0u8; 2048];
    let mut backoff = INITIAL_BACKOFF;
    let mut opened = time::Instant::now();

    loop {
        let read = match socket.readable().await {
            Ok(()) => read_available(&socket, &mut buffer, &sender).await,
            Err(err) => ControlFlow::Continue(Err(err)),
        };
        match read {
            ControlFlow::Break(()) => break,
            ControlFlow::Continue(Ok(_read)) => {}
            ControlFlow::Continue(Err(err)) => {
                warn!("AF_ROUTE: error reading: {:?}", err);
                if opened.elapsed() > MAX_BACKOFF {
                    backoff = INITIAL_BACKOFF;
                }
                socket = recreate_socket(&mut create, &mut backoff).await;
                opened = time::Instant::now();
                // A change from before this socket gives no message.
                if sender.send(NetworkMessage::Change).await.is_err() {
                    break;
                }
            }
        }
    }
}

/// Drains all currently queued routing messages.
///
/// Sends a [`NetworkMessage::Change`] for each batch with an interesting message,
/// or that does not parse, and returns the number of messages read, or [`ControlFlow::Break`] once the
/// receiver is gone.
///
/// Drains with `try_read` until `WouldBlock`. Do not read via `AsyncRead::read`
/// one message per await: the fd is registered edge-triggered, so leaving data
/// queued can lose the next readiness notification and permanently stall the
/// monitor. See mio's `Poll` docs on draining edge-triggered readiness.
async fn read_available(
    socket: &tokio::net::UnixStream,
    buffer: &mut Vec<u8>,
    sender: &mpsc::Sender<NetworkMessage>,
) -> ControlFlow<(), std::io::Result<usize>> {
    let mut read_count = 0;
    loop {
        match socket.try_read(buffer) {
            Ok(0) => return ControlFlow::Continue(Ok(read_count)),
            Ok(read) => {
                read_count += 1;
                // Grow buffer if the read filled it, up to 64KiB.
                if read == buffer.len() && buffer.len() < 65536 {
                    buffer.resize(buffer.len() * 2, 0);
                }
                trace!("AF_ROUTE: read {} bytes", read);
                let counts = match parse_rib(libc::NET_RT_DUMP, &buffer[..read]) {
                    Ok(msgs) => contains_interesting_message(&msgs),
                    Err(err) => {
                        warn!("AF_ROUTE: failed to parse rib: {:?}", err);
                        // A message that nobody can read can be a change.
                        true
                    }
                };
                if counts && sender.send(NetworkMessage::Change).await.is_err() {
                    return ControlFlow::Break(());
                }
            }
            // Fully drained; readiness is re-armed for the next message.
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                return ControlFlow::Continue(Ok(read_count));
            }
            Err(err) => return ControlFlow::Continue(Err(err)),
        }
    }
}

/// Recreates the socket, retrying with exponential backoff until it succeeds.
async fn recreate_socket(
    create: &mut impl FnMut() -> std::io::Result<tokio::net::UnixStream>,
    backoff: &mut Duration,
) -> tokio::net::UnixStream {
    loop {
        time::sleep(*backoff).await;
        *backoff = (*backoff * 2).min(MAX_BACKOFF);
        match create() {
            Ok(socket) => return socket,
            Err(err) => warn!("AF_ROUTE: unable to recreate socket: {:?}", err),
        }
    }
}

fn contains_interesting_message(msgs: &[WireMessage]) -> bool {
    msgs.iter().any(is_interesting_message)
}

pub(super) fn is_interesting_message(msg: &WireMessage) -> bool {
    match msg {
        WireMessage::InterfaceMulticastAddr(_) => true,
        WireMessage::Interface(_) => false,
        WireMessage::InterfaceAddr(msg) => {
            if let Some(addr) = msg.addrs.get(RTAX_IFP as usize)
                && let Some(name) = addr.name()
                && !is_interesting_interface(name)
            {
                return false;
            }
            true
        }
        WireMessage::Route(msg) => {
            // RTM_MISS reports the fate of a packet, not a change to the
            // routing table: a lookup found no route for a destination. The
            // table is identical before and after, so rebuilding the interface
            // state can only conclude that nothing changed — and on macOS that
            // rebuild is a full `getifaddrs` sweep (once per address, since
            // `if_nametoindex` calls it again) plus a synchronous CoreWLAN XPC
            // round-trip per Wi-Fi interface.
            //
            // A host with no working IPv6 route emits these continuously: every
            // application's failed v6 connect produces one, and they are
            // broadcast to every AF_ROUTE listener on the machine, so processes
            // pay for traffic they had no part in. Measured on a laptop whose v6
            // default sat behind a VPN tunnel, 1138 of 1142 route messages over
            // two minutes were RTM_MISS, driving ~1.15 interface enumerations
            // per second in each idle process — every one of which then logged
            // "no changes detected".
            //
            // Real topology changes still arrive as RTM_ADD/RTM_DELETE/
            // RTM_CHANGE, or as the RTM_NEWADDR/RTM_DELADDR/RTM_IFINFO handled
            // above, so dropping this loses no signal.
            if msg.r#type as libc::c_int == libc::RTM_MISS {
                return false;
            }

            // Ignore local unicast
            if let Some(addr) = msg.addrs.get(RTAX_DST as usize)
                && let Some(ip) = addr.ip()
                && is_link_local(ip)
            {
                return false;
            }

            true
        }
        WireMessage::InterfaceAnnounce(_) => false,
    }
}

pub(crate) fn is_interesting_interface(name: &str) -> bool {
    let base_name = name.trim_end_matches("0123456789");
    if base_name == "llw" || base_name == "awdl" || base_name == "ipsec" {
        return false;
    }

    true
}

#[cfg(test)]
mod tests {
    use n0_watcher::Watcher;

    use super::{super::actor::Actor, *};
    use crate::interfaces::State;

    /// A socket with a message in it, and its other end.
    fn socket_with_a_message() -> (socket2::Socket, tokio::net::UnixStream) {
        let (other_end, socket) =
            socket2::Socket::pair(socket2::Domain::UNIX, socket2::Type::DGRAM, None)
                .expect("socketpair");
        other_end.send(&skipped_message()).expect("a place");
        socket.set_nonblocking(true).expect("nonblocking");
        let socket: std::os::unix::net::UnixStream = socket.into();
        let socket = tokio::net::UnixStream::from_std(socket).expect("unixstream");
        (other_end, socket)
    }

    /// Sockets that fail at once do not hold back the read of the state: the waits between them
    /// grow past the debounce of the actor.
    #[tokio::test]
    async fn the_state_is_read_while_each_socket_fails() {
        let (created, mut creations) = mpsc::unbounded_channel();
        let monitor = |sender| {
            let create = move || {
                created.send(()).ok();
                Ok(socket_that_fails())
            };
            let sockets = run(socket_that_fails(), create, sender);
            Ok(RouteMonitor {
                _handle: AbortOnDropHandle::new(tokio::task::spawn(sockets)),
            })
        };
        let actor = Actor::start(monitor, async { State::fake() }).await;
        let actor = actor.expect("the monitor starts");
        let mut state = actor.state().watch();
        let _requests = actor.subscribe();
        let _actor = AbortOnDropHandle::new(tokio::task::spawn(actor.run()));

        let sixth_socket = async {
            for _ in 0..6 {
                creations.recv().await.expect("the monitor runs");
            }
        };
        tokio::select! {
            read = state.updated() => assert!(read.is_ok(), "the actor stopped"),
            () = sixth_socket => panic!("six sockets and no read of the state"),
        }
    }

    /// The premise of the tests with [`socket_that_fails`].
    #[tokio::test]
    async fn the_first_read_of_a_socket_that_fails_is_a_reset() {
        let socket = socket_that_fails();
        let (sender, _receiver) = mpsc::channel(1);
        socket.readable().await.expect("readable");

        let read = read_available(&socket, &mut vec![0; 8], &sender).await;

        let ControlFlow::Continue(Err(error)) = read else {
            panic!("no error: {read:?}");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }

    /// A new socket gives one change, also when it has no message.
    #[tokio::test(start_paused = true)]
    async fn a_new_socket_counts_as_a_change() {
        let (quiet, _open) = tokio::net::UnixStream::pair().expect("socketpair");
        let mut quiet = Some(quiet);
        let create = move || Ok(quiet.take().expect("the second socket stays"));
        let (sender, mut receiver) = mpsc::channel(16);
        let _monitor =
            AbortOnDropHandle::new(tokio::task::spawn(run(socket_that_fails(), create, sender)));

        let limit = Duration::from_secs(60);
        let first = time::timeout(limit, receiver.recv()).await;
        assert!(
            matches!(first, Ok(Some(NetworkMessage::Change))),
            "no change"
        );
        let second = time::timeout(limit, receiver.recv()).await;
        assert!(second.is_err(), "one change for one socket, not {second:?}");
    }

    /// The milliseconds between the first sockets of a monitor. Socket number `n` lives
    /// `lives[n]` seconds: then its other end sends a message and goes.
    async fn millis_between_sockets(lives: &'static [u64]) -> Vec<u128> {
        let (created, mut creations) = mpsc::unbounded_channel();
        let mut left = lives.iter();
        let mut next = move || {
            let (other_end, socket) = socket_with_a_message();
            let life = left.next().copied().unwrap_or_default();
            if life > 0 {
                tokio::task::spawn(async move {
                    time::sleep(Duration::from_secs(life)).await;
                    // Only a message wakes the reader.
                    other_end.send(&skipped_message()).expect("a place");
                });
            }
            socket
        };
        let first = next();
        let create = move || {
            created.send(time::Instant::now()).ok();
            Ok(next())
        };
        let (sender, _receiver) = mpsc::channel(16);
        let mut last = time::Instant::now();
        let _monitor = AbortOnDropHandle::new(tokio::task::spawn(run(first, create, sender)));

        let mut millis = Vec::new();
        for _ in lives {
            let at = creations.recv().await.expect("the monitor runs");
            millis.push((at - last).as_millis());
            last = at;
        }
        millis
    }

    /// The time between two sockets that fail at once doubles, also when they give messages.
    #[tokio::test(start_paused = true)]
    async fn sockets_that_fail_at_once_are_created_with_a_growing_backoff() {
        let millis = millis_between_sockets(&[0; 12]).await;

        let grown = [
            50, 100, 200, 400, 800, 1600, 3200, 6400, 12800, 25600, 30000, 30000,
        ];
        assert_eq!(millis, grown);
    }

    /// A socket that lived longer than the longest backoff starts it again.
    #[tokio::test(start_paused = true)]
    async fn a_socket_that_lived_long_resets_the_backoff() {
        let millis = millis_between_sockets(&[0, 0, 29, 31, 0]).await;

        assert_eq!(millis, [50, 100, 29_000 + 200, 31_000 + 50, 100]);
    }

    /// A socket that gives a message, and then its read fails: its other end is gone.
    fn socket_that_fails() -> tokio::net::UnixStream {
        socket_with_a_message().1
    }

    /// A message that does not parse can be a change, so it counts as one.
    #[tokio::test]
    async fn a_message_that_does_not_parse_counts_as_a_change() {
        let (other_end, socket) =
            socket2::Socket::pair(socket2::Domain::UNIX, socket2::Type::DGRAM, None)
                .expect("socketpair");
        // The message says that its length is 0.
        other_end.send(&[0; 8]).expect("a place");
        socket.set_nonblocking(true).expect("nonblocking");
        let socket: std::os::unix::net::UnixStream = socket.into();
        let socket = tokio::net::UnixStream::from_std(socket).expect("unixstream");
        let (sender, mut receiver) = mpsc::channel(1);
        socket.readable().await.expect("readable");

        let read = read_available(&socket, &mut vec![0; 64], &sender).await;

        assert!(matches!(read, ControlFlow::Continue(Ok(1))), "{read:?}");
        assert!(
            matches!(receiver.try_recv(), Ok(NetworkMessage::Change)),
            "no change"
        );
    }

    /// A message [`parse_rib`] skips (wrong `rtm_version`), so it is read but
    /// yields no `Change`.
    fn skipped_message() -> Vec<u8> {
        let mut m = vec![0u8; 8];
        m[..2].copy_from_slice(&8u16.to_ne_bytes()); // rtm_msglen
        m[2] = 0xff; // rtm_version: deliberately not the real one
        m
    }

    /// [`read_available`] must drain every queued message in one readiness
    /// episode, not just one per wakeup. Uses an `AF_UNIX` datagram socketpair
    /// so it is deterministic and independent of the routing subsystem.
    #[tokio::test]
    async fn read_available_drains_all_queued_messages() {
        let (writer, reader) =
            socket2::Socket::pair(socket2::Domain::UNIX, socket2::Type::DGRAM, None)
                .expect("socketpair");
        reader.set_nonblocking(true).expect("nonblocking");

        let msg = skipped_message();
        let mut sent = 0;
        for _ in 0..64 {
            if writer.send(&msg).is_ok() {
                sent += 1;
            } else {
                break;
            }
        }
        assert!(
            sent > 1,
            "expected to queue several datagrams, queued {sent}"
        );

        let reader_std: std::os::unix::net::UnixStream = reader.into();
        let reader = tokio::net::UnixStream::from_std(reader_std).expect("unixstream");
        let (tx, mut rx) = mpsc::channel(8);
        let mut buffer = vec![0u8; 2048];

        reader.readable().await.expect("readable");
        match read_available(&reader, &mut buffer, &tx).await {
            ControlFlow::Continue(Ok(read)) => assert_eq!(
                read, sent,
                "read_available must drain all {sent} queued datagrams in one episode, drained {read}"
            ),
            other => panic!("unexpected control flow: {other:?}"),
        }
        // Skipped messages are not interesting, so no Change is sent.
        assert!(
            rx.try_recv().is_err(),
            "no Change expected for skipped messages"
        );
    }
}
