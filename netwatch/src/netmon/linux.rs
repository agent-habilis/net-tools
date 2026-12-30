use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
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
    AbortOnDropHandle<()>,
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

    let conn_handle = AbortOnDropHandle::new(tokio::task::spawn(conn));

    Ok((conn_handle, messages))
}

/// Forwards the interesting changes of 1 netlink connection after the other, and opens them with `connect`.
///
/// Each connection that opens counts as a change.
/// Returns when the receiver of `sender` is gone.
async fn run<Connection, Messages>(
    mut connect: impl FnMut() -> std::io::Result<(Connection, Messages)>,
    sender: mpsc::Sender<NetworkMessage>,
) where
    Messages: Stream<Item = (NetlinkMessage<RouteNetlinkMessage>, SocketAddr)> + Unpin,
{
    let mut backoff = INITIAL_BACKOFF;

    loop {
        match connect() {
            Ok((_connection, mut messages)) => {
                let opened = time::Instant::now();
                // A change from before this connection gives no message.
                if sender.send(NetworkMessage::Change).await.is_err() {
                    break;
                }
                let should_reconnect = process_messages(&sender, &mut messages).await;
                // _connection dropped here, aborting the connection task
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

pub(crate) fn is_interesting_interface(_name: &str) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use std::future;

    use netlink_packet_core::NetlinkHeader;

    use super::*;

    type Message = (NetlinkMessage<RouteNetlinkMessage>, SocketAddr);

    fn a_message() -> Message {
        let link = RouteNetlinkMessage::NewLink(Default::default());
        let payload = NetlinkPayload::InnerMessage(link);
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
}
