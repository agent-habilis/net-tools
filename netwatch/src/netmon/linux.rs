use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    pin::pin,
};

use libc::{
    RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV4_ROUTE, RTNLGRP_IPV4_RULE, RTNLGRP_IPV6_IFADDR,
    RTNLGRP_IPV6_ROUTE, RTNLGRP_IPV6_RULE,
};
use n0_error::stack_error;
use n0_future::{
    Stream, StreamExt,
    task::AbortOnDropHandle,
    time::{self, Duration},
};
use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
use netlink_packet_route::{RouteNetlinkMessage, address, route};
use netlink_sys::{AsyncSocket, SocketAddr};
use tokio::sync::mpsc;
use tracing::{trace, warn};

use super::actor::NetworkMessage;
use crate::ip::is_link_local;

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

/// Maximum backoff between two netlink connections.
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Initial backoff, doubled toward [`MAX_BACKOFF`]. A connection that lived longer than that starts it again.
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);

const fn nl_mgrp(group: u32) -> u32 {
    if group > 31 {
        panic!("use netlink_sys::Socket::add_membership() for this group");
    }
    if group == 0 { 0 } else { 1 << (group - 1) }
}
macro_rules! get_nla {
    ($msg:expr, $nla:path) => {
        $msg.attributes.iter().find_map(|nla| match nla {
            $nla(n) => Some(n),
            _ => None,
        })
    };
}

#[allow(clippy::type_complexity)]
fn setup_netlink() -> std::io::Result<(
    impl Future<Output = ()>,
    impl Stream<Item = (NetlinkMessage<RouteNetlinkMessage>, SocketAddr)>,
)> {
    use netlink_sys::protocols::NETLINK_ROUTE;

    let (mut conn, _handle, messages) =
        netlink_proto::new_connection::<RouteNetlinkMessage>(NETLINK_ROUTE)?;

    let groups = nl_mgrp(RTNLGRP_IPV4_IFADDR)
        | nl_mgrp(RTNLGRP_IPV6_IFADDR)
        | nl_mgrp(RTNLGRP_IPV4_ROUTE)
        | nl_mgrp(RTNLGRP_IPV6_ROUTE)
        | nl_mgrp(RTNLGRP_IPV4_RULE)
        | nl_mgrp(RTNLGRP_IPV6_RULE);

    let addr = SocketAddr::new(0, groups);
    conn.socket_mut().socket_mut().bind(&addr)?;

    Ok((conn, messages))
}

/// Forwards the interesting changes of 1 netlink connection after the other, and opens them with `connect`.
///
/// Each connection that opens counts as a change.
/// Returns when the receiver of `sender` is gone.
async fn run<Connection, Messages>(
    mut connect: impl FnMut() -> std::io::Result<(Connection, Messages)>,
    sender: mpsc::Sender<NetworkMessage>,
) where
    Connection: Future<Output = ()>,
    Messages: Stream<Item = (NetlinkMessage<RouteNetlinkMessage>, SocketAddr)> + Unpin,
{
    let mut backoff = INITIAL_BACKOFF;

    loop {
        match connect() {
            Ok((connection, messages)) => {
                let opened = time::Instant::now();
                // A change from before this connection gives no message.
                if sender.send(NetworkMessage::Change).await.is_err() {
                    break;
                }
                let should_reconnect = drive(connection, messages, &sender).await;
                if !should_reconnect {
                    break;
                }
                if opened.elapsed() > MAX_BACKOFF {
                    backoff = INITIAL_BACKOFF;
                }
                warn!("netlink connection lost, reconnecting");
            }
            Err(err) => {
                warn!("failed to setup netlink: {:?}", err);
            }
        }
        time::sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// Drives one connection and forwards its interesting changes.
///
/// The connection has no task of its own. A runtime that stops drops it together with this future, so the end of
/// `messages` is the end of the connection and no other thing. Returns the result of [`process_messages`].
async fn drive(
    connection: impl Future<Output = ()>,
    mut messages: impl Stream<Item = (NetlinkMessage<RouteNetlinkMessage>, SocketAddr)> + Unpin,
    sender: &mpsc::Sender<NetworkMessage>,
) -> bool {
    let mut processed = pin!(process_messages(sender, &mut messages));
    tokio::select! {
        should_reconnect = &mut processed => return should_reconnect,
        () = connection => {}
    }
    // The connection is dropped, so `messages` ends after the last one that it gave.
    processed.await
}

/// Returns `true` if the connection was lost (should reconnect),
/// `false` if the sender is gone (should shut down).
async fn process_messages(
    sender: &mpsc::Sender<NetworkMessage>,
    messages: &mut (impl Stream<Item = (NetlinkMessage<RouteNetlinkMessage>, SocketAddr)> + Unpin),
) -> bool {
    let mut addr_cache: HashMap<u32, HashSet<IpAddr>> = HashMap::new();

    while let Some((message, _)) = messages.next().await {
        match message.payload {
            NetlinkPayload::Error(err) => {
                warn!("error reading netlink payload: {:?}", err);
            }
            // The kernel dropped messages, and one of them can be a change.
            NetlinkPayload::Overrun(_) => {
                trace!("messages lost");
                addr_cache.clear();
                if sender.send(NetworkMessage::Change).await.is_err() {
                    return false;
                }
            }
            NetlinkPayload::Done(_) => {
                trace!("done received, reconnecting");
                return true;
            }
            NetlinkPayload::InnerMessage(msg) => match msg {
                RouteNetlinkMessage::NewAddress(msg) => {
                    trace!("NEWADDR: {:?}", msg);
                    let addrs = addr_cache.entry(msg.header.index).or_default();
                    if let Some(addr) = get_nla!(msg, address::AddressAttribute::Address) {
                        if addrs.contains(addr) {
                            continue;
                        } else {
                            addrs.insert(*addr);
                            if sender.send(NetworkMessage::Change).await.is_err() {
                                return false;
                            }
                        }
                    }
                }
                RouteNetlinkMessage::DelAddress(msg) => {
                    trace!("DELADDR: {:?}", msg);
                    let addrs = addr_cache.entry(msg.header.index).or_default();
                    if let Some(addr) = get_nla!(msg, address::AddressAttribute::Address) {
                        addrs.remove(addr);
                    }
                    if sender.send(NetworkMessage::Change).await.is_err() {
                        return false;
                    }
                }
                RouteNetlinkMessage::NewRoute(msg) | RouteNetlinkMessage::DelRoute(msg) => {
                    trace!("ROUTE:: {:?}", msg);

                    let table = get_nla!(msg, route::RouteAttribute::Table)
                        .copied()
                        .unwrap_or_default();
                    if let Some(dst) = get_nla!(msg, route::RouteAttribute::Destination) {
                        match dst {
                            route::RouteAddress::Inet(addr)
                                if (table == 255 || table == 254)
                                    && (addr.is_multicast()
                                        || is_link_local(IpAddr::V4(*addr))) =>
                            {
                                continue;
                            }
                            route::RouteAddress::Inet6(addr)
                                if (table == 255 || table == 254)
                                    && (addr.is_multicast()
                                        || is_link_local(IpAddr::V6(*addr))) =>
                            {
                                continue;
                            }
                            _ => {}
                        }
                    }
                    if sender.send(NetworkMessage::Change).await.is_err() {
                        return false;
                    }
                }
                RouteNetlinkMessage::NewRule(msg) => {
                    trace!("NEWRULE: {:?}", msg);
                    if sender.send(NetworkMessage::Change).await.is_err() {
                        return false;
                    }
                }
                RouteNetlinkMessage::DelRule(msg) => {
                    trace!("DELRULE: {:?}", msg);
                    if sender.send(NetworkMessage::Change).await.is_err() {
                        return false;
                    }
                }
                RouteNetlinkMessage::NewLink(msg) => {
                    trace!("NEWLINK: {:?}", msg);
                }
                RouteNetlinkMessage::DelLink(msg) => {
                    trace!("DELLINK: {:?}", msg);
                }
                msg => {
                    trace!("unhandled: {:?}", msg);
                }
            },
            _ => {}
        }
    }

    // Stream ended — connection lost
    true
}

impl RouteMonitor {
    pub(super) fn new(sender: mpsc::Sender<NetworkMessage>) -> Result<Self, Error> {
        let handle = tokio::task::spawn(run(setup_netlink, sender));

        Ok(RouteMonitor {
            _handle: AbortOnDropHandle::new(handle),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fmt, future, mem,
        sync::{Arc, Mutex},
    };

    use netlink_packet_core::NetlinkHeader;
    use tokio::runtime;
    use tracing::{Dispatch, Event, Level, Subscriber, dispatcher, field};
    use tracing_subscriber::{Layer, layer::Context, prelude::*, registry};

    use super::*;

    type Message = (NetlinkMessage<RouteNetlinkMessage>, SocketAddr);

    fn a_message() -> Message {
        let link = RouteNetlinkMessage::NewLink(Default::default());
        let payload = NetlinkPayload::InnerMessage(link);
        let message = NetlinkMessage::new(NetlinkHeader::default(), payload);
        (message, SocketAddr::new(0, 0))
    }

    /// A message that the monitor forwards.
    fn a_change() -> Message {
        let address = RouteNetlinkMessage::DelAddress(Default::default());
        let payload = NetlinkPayload::InnerMessage(address);
        let message = NetlinkMessage::new(NetlinkHeader::default(), payload);
        (message, SocketAddr::new(0, 0))
    }

    /// Each connection that opens gives one change, also when it has no message.
    #[tokio::test(start_paused = true)]
    async fn each_connection_counts_as_a_change() {
        let mut ended = Some(n0_future::stream::empty::<Message>().boxed());
        let connect = move || {
            let messages = ended.take();
            Ok((
                future::pending::<()>(),
                messages.unwrap_or_else(|| n0_future::stream::pending().boxed()),
            ))
        };
        let (sender, mut receiver) = mpsc::channel(16);
        let _monitor = AbortOnDropHandle::new(tokio::task::spawn(run(connect, sender)));

        let limit = Duration::from_secs(60);
        for connection in 1..=2 {
            let change = time::timeout(limit, receiver.recv()).await;
            assert!(
                matches!(change, Ok(Some(NetworkMessage::Change))),
                "no change for connection {connection}"
            );
        }
        let third = time::timeout(limit, receiver.recv()).await;
        assert!(
            third.is_err(),
            "one change for one connection, not {third:?}"
        );
    }

    /// A report of lost messages is a change, and the connection stays.
    #[tokio::test(start_paused = true)]
    async fn lost_messages_count_as_a_change() {
        let lost = NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Overrun(vec![]));
        let messages = n0_future::stream::iter([(lost, SocketAddr::new(0, 0))])
            .chain(n0_future::stream::pending());
        let mut messages = messages.boxed();
        let (sender, mut receiver) = mpsc::channel(16);

        let limit = Duration::from_secs(60);
        let end = time::timeout(limit, process_messages(&sender, &mut messages)).await;

        assert!(end.is_err(), "the connection is lost");
        assert!(
            matches!(receiver.try_recv(), Ok(NetworkMessage::Change)),
            "no change"
        );
    }

    /// An address that comes again is a change if messages were lost before it: its removal can be
    /// one of them.
    #[tokio::test(start_paused = true)]
    async fn an_address_that_comes_again_after_lost_messages_is_a_change() {
        let new_address = || {
            let mut message = address::AddressMessage::default();
            let addr = IpAddr::from([192, 0, 2, 1]);
            let attribute = address::AddressAttribute::Address(addr);
            message.attributes.push(attribute);
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewAddress(message))
        };
        let lost = NetlinkPayload::Overrun(vec![]);
        let payloads = [new_address(), new_address(), lost, new_address()];
        let messages = payloads.map(|payload| {
            let message = NetlinkMessage::new(NetlinkHeader::default(), payload);
            (message, SocketAddr::new(0, 0))
        });
        let mut messages = n0_future::stream::iter(messages);
        let (sender, mut receiver) = mpsc::channel(16);

        process_messages(&sender, &mut messages).await;

        drop(sender);
        let mut changes = 0;
        while receiver.recv().await.is_some() {
            changes += 1;
        }
        // The address, the lost messages, and the address again.
        assert_eq!(changes, 3);
    }

    /// A monitor is one task: its connection stops when it stops, never before.
    #[tokio::test]
    async fn the_connection_has_no_task_of_its_own() {
        let (sender, mut receiver) = mpsc::channel(16);
        let _monitor = RouteMonitor::new(sender).expect("the monitor starts");

        let started = time::timeout(Duration::from_secs(10), receiver.recv()).await;

        assert!(
            matches!(started, Ok(Some(NetworkMessage::Change))),
            "no connection: {started:?}"
        );
        let tasks = tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks();
        assert_eq!(tasks, 1, "the monitor is one task");
    }

    /// The connection runs while a change waits for its reader.
    #[tokio::test(start_paused = true)]
    async fn the_connection_runs_while_a_change_waits_for_its_reader() {
        let (sender, _receiver) = mpsc::channel(1);
        sender
            .send(NetworkMessage::Change)
            .await
            .expect("one place");
        let (ran, has_run) = tokio::sync::oneshot::channel();
        let connection = async move {
            time::sleep(Duration::from_secs(1)).await;
            ran.send(()).ok();
            future::pending().await
        };
        let messages = n0_future::stream::iter([a_change()]).chain(n0_future::stream::pending());

        let limit = Duration::from_secs(60);
        let _monitor = AbortOnDropHandle::new(tokio::task::spawn(async move {
            drive(connection, messages.boxed(), &sender).await
        }));

        let run = time::timeout(limit, has_run).await;
        assert!(
            matches!(run, Ok(Ok(()))),
            "the connection waits for the reader"
        );
    }

    /// The messages that a connection gave before its end are forwarded after it.
    #[tokio::test(start_paused = true)]
    async fn the_messages_of_a_connection_that_ended_are_forwarded() {
        let (given, messages) = mpsc::unbounded_channel();
        given.send(a_change()).expect("open");
        let connection = async move { drop(given) };
        let messages = n0_future::stream::unfold(messages, async |mut messages| {
            time::sleep(Duration::from_secs(1)).await;
            messages.recv().await.map(|message| (message, messages))
        });
        let (sender, mut receiver) = mpsc::channel(16);

        let limit = Duration::from_secs(60);
        let ended = time::timeout(limit, drive(connection, messages.boxed(), &sender)).await;

        assert!(matches!(ended, Ok(true)), "the end is a loss: {ended:?}");
        assert!(
            matches!(receiver.try_recv(), Ok(NetworkMessage::Change)),
            "the change is lost"
        );
    }

    /// The seconds between the first connections of a monitor. Connection number `n` lives
    /// `lives[n]` seconds, and it gives a message at its end.
    async fn seconds_between_connections(lives: &'static [u64]) -> Vec<u64> {
        let (connected, mut connections) = mpsc::unbounded_channel();
        let mut left = lives.iter();
        let connect = move || {
            connected.send(time::Instant::now()).ok();
            let life = Duration::from_secs(left.next().copied().unwrap_or_default());
            let last_message = async move {
                time::sleep(life).await;
                a_message()
            };
            Ok((
                future::pending::<()>(),
                n0_future::stream::once_future(last_message).boxed(),
            ))
        };
        let (sender, _receiver) = mpsc::channel(16);
        let _monitor = AbortOnDropHandle::new(tokio::task::spawn(run(connect, sender)));

        let mut last = connections.recv().await.expect("the monitor runs");
        let mut seconds = Vec::new();
        for _ in lives {
            let at = connections.recv().await.expect("the monitor runs");
            seconds.push((at - last).as_secs());
            last = at;
        }
        seconds
    }

    /// The time between two connections that end at once doubles, also when they give messages.
    #[tokio::test(start_paused = true)]
    async fn connections_that_end_at_once_are_opened_with_a_growing_backoff() {
        let seconds = seconds_between_connections(&[0; 7]).await;

        assert_eq!(seconds, [1, 2, 4, 8, 16, 30, 30]);
    }

    /// A connection that lived longer than the longest backoff starts it again.
    #[tokio::test(start_paused = true)]
    async fn a_connection_that_lived_long_resets_the_backoff() {
        let seconds = seconds_between_connections(&[0, 0, 29, 31, 0]).await;

        assert_eq!(seconds, [1, 2, 29 + 4, 31 + 1, 2]);
    }

    /// Keeps the text of each warning.
    #[derive(Clone, Default)]
    struct Warnings(Arc<Mutex<Vec<String>>>);

    impl Warnings {
        fn take(&self) -> Vec<String> {
            mem::take(&mut *self.0.lock().expect("no panic"))
        }
    }

    impl<S: Subscriber> Layer<S> for Warnings {
        fn on_event(&self, event: &Event<'_>, _context: Context<'_, S>) {
            if *event.metadata().level() == Level::WARN {
                let mut text = String::new();
                event.record(&mut |field: &field::Field, value: &dyn fmt::Debug| {
                    if field.name() == "message" {
                        text = format!("{value:?}");
                    }
                });
                self.0.lock().expect("no panic").push(text);
            }
        }
    }

    /// A runtime with 2 workers that write their log into `log`.
    fn two_workers(log: &Dispatch) -> runtime::Runtime {
        let log = log.clone();
        runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            // The log of a worker is set until its thread ends.
            .on_thread_start(move || mem::forget(dispatcher::set_default(&log)))
            .build()
            .expect("a runtime")
    }

    /// The end of a runtime is no lost connection, also when it comes while the monitors start.
    #[test]
    fn a_runtime_that_stops_loses_no_connection() {
        let warnings = Warnings::default();
        let log = Dispatch::new(registry().with(warnings.clone()));
        let _here = dispatcher::set_default(&log);
        let runtime = two_workers(&log);
        let probe = runtime.spawn(async { warn!("a probe") });
        runtime.block_on(probe).expect("the probe runs");
        assert_eq!(
            warnings.take(),
            ["a probe"],
            "a warning of a worker is read"
        );

        for stopped in 0..100 {
            let runtime = two_workers(&log);
            let monitors = runtime.block_on(async {
                let monitor = |_| {
                    let (sender, receiver) = mpsc::channel(16);
                    let monitor = RouteMonitor::new(sender).expect("the monitor starts");
                    (monitor, receiver)
                };
                (0..32).map(monitor).collect::<Vec<_>>()
            });
            drop(runtime);
            drop(monitors);

            let text = warnings.take();
            assert!(text.is_empty(), "runtime {stopped} stopped with {text:?}");
        }
    }
}
