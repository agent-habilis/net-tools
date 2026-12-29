use std::{
    future::Future,
    io,
    net::SocketAddr,
    num::NonZeroUsize,
    pin::Pin,
    sync::{Arc, Mutex, RwLock, RwLockReadGuard, TryLockError, atomic::AtomicBool},
    task::{Context, Poll, Wake, Waker},
};

use atomic_waker::AtomicWaker;
use noq_udp::Transmit;
use tokio::io::Interest;
use tracing::{debug, trace, warn};

use super::IpFamily;

/// Wrapper around a tokio UDP socket.
///
/// One task at a time can wait to receive on the socket: as with `poll_recv_ready` of tokio, only the waker of the last
/// poll that waits is woken. Many tasks can wait to send, and each one is woken.
#[derive(Debug)]
pub struct UdpSocket {
    socket: RwLock<SocketState>,
    /// The address of the last [`Self::connect`] that worked.
    peer: Mutex<Option<SocketAddr>>,
    /// The receiver that waits for a datagram.
    recv_waker: AtomicWaker,
    /// The receiver that ended with an error, for the time when the socket is open again.
    reopen_waker: AtomicWaker,
    senders: Arc<WaitingSenders>,
    /// Set to true, when an error occurred, that means we need to rebind the socket.
    is_broken: AtomicBool,
}

/// UDP socket read/write buffer size (7MB). The value of 7MB is chosen as it
/// is the max supported by a default configuration of macOS. Some platforms will silently clamp the value.
const SOCKET_BUFFER_SIZE: usize = 7 << 20;

/// The most datagrams that a new socket drops. A full buffer has less than a tenth of them, and so many reads
/// take about 0.5 s with the lock of the socket.
const MOST_DROPPED: usize = 1 << 19;

/// The tasks that wait to send. A socket can have many senders, but tokio keeps 1 waker for them: this one.
#[derive(Debug, Default)]
struct WaitingSenders(Mutex<Vec<Waker>>);

impl WaitingSenders {
    fn register(&self, waker: &Waker) {
        let mut waiting = self.0.lock().unwrap();
        if !waiting.iter().any(|known| known.will_wake(waker)) {
            waiting.push(waker.clone());
        }
    }

    /// Polls `ready` with the waker that wakes all senders. The task of `cx` is one of them while it waits.
    fn poll<T>(
        self: &Arc<Self>,
        cx: &Context<'_>,
        mut ready: impl FnMut(&mut Context<'_>) -> Poll<T>,
    ) -> Poll<T> {
        let all = Waker::from(self.clone());
        let mut all = Context::from_waker(&all);
        if let Poll::Ready(ready) = ready(&mut all) {
            return Poll::Ready(ready);
        }
        self.register(cx.waker());
        // The write event can come before the register.
        ready(&mut all)
    }
}

impl Wake for WaitingSenders {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let waiting = std::mem::take(&mut *self.0.lock().unwrap());
        waiting.into_iter().for_each(Waker::wake);
    }
}

impl UdpSocket {
    /// Bind only Ipv4 on any interface.
    pub fn bind_v4(port: u16) -> io::Result<Self> {
        Self::bind(IpFamily::V4, port)
    }

    /// Bind only Ipv6 on any interface.
    pub fn bind_v6(port: u16) -> io::Result<Self> {
        Self::bind(IpFamily::V6, port)
    }

    /// Bind only Ipv4 on localhost.
    pub fn bind_local_v4(port: u16) -> io::Result<Self> {
        Self::bind_local(IpFamily::V4, port)
    }

    /// Bind only Ipv6 on localhost.
    pub fn bind_local_v6(port: u16) -> io::Result<Self> {
        Self::bind_local(IpFamily::V6, port)
    }

    /// Bind to the given port only on localhost.
    pub fn bind_local(network: IpFamily, port: u16) -> io::Result<Self> {
        let addr = SocketAddr::new(network.local_addr(), port);
        Self::bind_raw(addr)
    }

    /// Bind to the given port and listen on all interfaces.
    pub fn bind(network: IpFamily, port: u16) -> io::Result<Self> {
        let addr = SocketAddr::new(network.unspecified_addr(), port);
        Self::bind_raw(addr)
    }

    /// Bind to any provided [`SocketAddr`].
    pub fn bind_full(addr: impl Into<SocketAddr>) -> io::Result<Self> {
        Self::bind_raw(addr)
    }

    /// Is the socket broken and needs a rebind?
    pub fn is_broken(&self) -> bool {
        self.is_broken.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Marks this socket as needing a rebind
    fn mark_broken(&self) {
        self.set_broken(true);
    }

    fn set_broken(&self, broken: bool) {
        self.is_broken
            .store(broken, std::sync::atomic::Ordering::Release);
    }

    /// Rebind the underlying socket.
    ///
    /// The new socket has the local address and the peer of the old one, see [`Self::connect`].
    /// When this fails, the next use of the socket tries again.
    pub fn rebind(&self) -> io::Result<()> {
        self.change(|state| self.rebind_state(state, None))
    }

    /// Runs `change` with the lock of the socket. Each change goes through here, but for the one of the drop.
    ///
    /// A sender and a receiver that find the lock taken wait for a wake, whatever the change did. It comes when the
    /// lock is free, so their next poll finds it free. A receiver of a socket that is broken waits for the open one.
    fn change<T>(&self, change: impl FnOnce(&mut SocketState) -> T) -> T {
        let mut state = self.socket.write().unwrap_or_else(|e| e.into_inner());
        let changed = change(&mut state);
        let is_broken = self.is_broken();
        drop(state);
        if is_broken {
            self.senders.wake_by_ref();
        } else {
            self.wake_all();
        }
        changed
    }

    /// Rebinds the socket in `state`, to `new_peer` or else to the peer that it has. The socket is broken after a
    /// rebind that failed, and it keeps its peer.
    ///
    /// Each sender that waits is woken, also after a rebind that failed: its next poll rebinds the socket, or ends
    /// with the error. A receiver waits for the open socket.
    fn rebind_state(
        &self,
        state: &mut SocketState,
        new_peer: Option<SocketAddr>,
    ) -> io::Result<()> {
        let mut peer = self.peer.lock().unwrap();
        let wanted = new_peer.or(*peer);
        let rebound = state.rebind(wanted);
        self.set_broken(rebound.is_err());
        if rebound.is_ok() {
            *peer = wanted;
        }
        rebound
    }

    fn bind_raw(addr: impl Into<SocketAddr>) -> io::Result<Self> {
        let socket = SocketState::bind(addr.into())?;

        Ok(UdpSocket {
            socket: RwLock::new(socket),
            peer: Mutex::new(None),
            recv_waker: AtomicWaker::default(),
            reopen_waker: AtomicWaker::default(),
            senders: Arc::default(),
            is_broken: AtomicBool::new(false),
        })
    }

    /// Receives a single datagram message on the socket from the remote address
    /// to which it is connected. On success, returns the number of bytes read.
    ///
    /// The function must be called with valid byte array `buf` of sufficient
    /// size to hold the message bytes. If a message is too long to fit in the
    /// supplied buffer, excess bytes may be discarded.
    ///
    /// The [`connect`] method will connect this socket to a remote address.
    /// This method will fail if the socket is not connected.
    ///
    /// [`connect`]: method@Self::connect
    pub fn recv<'a, 'b>(&'b self, buffer: &'a mut [u8]) -> RecvFut<'a, 'b> {
        RecvFut {
            socket: self,
            buffer,
        }
    }

    /// Receives a single datagram message on the socket. On success, returns
    /// the number of bytes read and the origin.
    ///
    /// The function must be called with valid byte array `buf` of sufficient
    /// size to hold the message bytes. If a message is too long to fit in the
    /// supplied buffer, excess bytes may be discarded.
    pub fn recv_from<'a, 'b>(&'b self, buffer: &'a mut [u8]) -> RecvFromFut<'a, 'b> {
        RecvFromFut {
            socket: self,
            buffer,
        }
    }

    /// Sends data on the socket to the remote address that the socket is
    /// connected to.
    ///
    /// The [`connect`] method will connect this socket to a remote address.
    /// This method will fail if the socket is not connected.
    ///
    /// [`connect`]: method@Self::connect
    ///
    /// # Return
    ///
    /// On success, the number of bytes sent is returned, otherwise, the
    /// encountered error is returned.
    pub fn send<'a, 'b>(&'b self, buffer: &'a [u8]) -> SendFut<'a, 'b> {
        SendFut {
            socket: self,
            buffer,
        }
    }

    /// Sends data on the socket to the given address. On success, returns the
    /// number of bytes written.
    pub fn send_to<'a, 'b>(&'b self, buffer: &'a [u8], to: SocketAddr) -> SendToFut<'a, 'b> {
        SendToFut {
            socket: self,
            buffer,
            to,
        }
    }

    /// Connects the UDP socket setting the default destination for send() and
    /// limiting packets that are read via `recv` from the address specified in
    /// `addr`.
    ///
    /// A rebind keeps this address. When the new socket cannot connect to it, the
    /// rebind fails. A `connect` that works opens a socket whose rebind failed, also
    /// with another address, but it does not open one that [`Self::close`] closed.
    ///
    /// A `connect` that fails can leave an open socket with no peer: some systems end the
    /// old connection first. The next rebind connects it to the old address again.
    pub fn connect(&self, addr: SocketAddr) -> io::Result<()> {
        trace!(%addr, "connecting");
        if self.rebind_broken(Some(addr))? {
            return Ok(());
        }
        let guard = self.socket.read().unwrap();
        let (socket_tokio, _state) = guard.try_get_connected()?;

        let mut peer = self.peer.lock().unwrap();
        let sock_ref = socket2::SockRef::from(&socket_tokio);
        sock_ref.connect(&socket2::SockAddr::from(addr))?;
        *peer = Some(addr);

        Ok(())
    }

    /// Returns the local address of this socket.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        let guard = self.socket.read().unwrap();
        let (socket, _state) = guard.try_get_connected()?;

        socket.local_addr()
    }

    /// Closes the socket, and waits for the underlying `libc::close` call to be finished.
    ///
    /// No use of the socket opens it again. Only a call of [`Self::rebind`] does.
    pub async fn close(&self) {
        let socket = self.change(|state| {
            self.set_broken(false);
            state.close()
        });
        if let Some((sock, _)) = socket {
            let std_sock = sock.into_std();
            let res = tokio::runtime::Handle::current()
                .spawn_blocking(move || {
                    // Calls libc::close, which can block
                    drop(std_sock);
                })
                .await;
            if let Err(err) = res {
                warn!("failed to close socket: {:?}", err);
            }
        }
    }

    /// Check if this socket is closed.
    pub fn is_closed(&self) -> bool {
        self.socket.read().unwrap().is_closed()
    }

    /// Handle potential read errors, updating internal state.
    ///
    /// Returns `Some(error)` if the error is fatal otherwise `None.
    fn handle_read_error(&self, error: io::Error) -> Option<io::Error> {
        match error.kind() {
            io::ErrorKind::NotConnected => {
                // This indicates the underlying socket is broken, and we should attempt to rebind it
                self.mark_broken();
                None
            }
            // A transient receive error leaves the socket healthy with the next datagram still queued,
            // so we drop the error poll again rather than surface a spurious failure.
            _ if is_transient_read_error(&error) => None,
            _ => Some(error),
        }
    }

    /// Handle potential write errors, updating internal state.
    ///
    /// Returns `Some(error)` if the error is fatal otherwise `None.
    fn handle_write_error(&self, error: io::Error) -> Option<io::Error> {
        match error.kind() {
            io::ErrorKind::BrokenPipe => {
                // This indicates the underlying socket is broken, and we should attempt to rebind it
                self.mark_broken();
                None
            }
            _ => Some(error),
        }
    }

    /// Try to get a read lock for the sockets, but don't block for trying to acquire it.
    fn poll_read_socket(
        &self,
        register: impl Fn(&Waker),
        cx: &mut std::task::Context<'_>,
    ) -> Poll<RwLockReadGuard<'_, SocketState>> {
        let guard = match self.socket.try_read() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(e)) => panic!("socket lock poisoned: {e}"),
            Err(TryLockError::WouldBlock) => {
                register(cx.waker());

                match self.socket.try_read() {
                    Ok(guard) => guard,
                    Err(TryLockError::Poisoned(e)) => panic!("socket lock poisoned: {e}"),
                    Err(TryLockError::WouldBlock) => {
                        // Ok fine, we registered our waker, the lock is really closed,
                        // we can return pending.
                        return Poll::Pending;
                    }
                }
            }
        };
        Poll::Ready(guard)
    }

    fn wake_all(&self) {
        self.recv_waker.wake();
        self.reopen_waker.wake();
        self.senders.wake_by_ref();
    }

    /// Checks if the socket needs a rebind, and if so does it.
    ///
    /// Returns an error if the rebind is needed, but failed.
    fn maybe_rebind(&self) -> io::Result<()> {
        self.rebind_broken(None).map(|_| ())
    }

    /// Rebinds the socket if it is broken, see [`Self::rebind_state`], and returns whether it did.
    fn rebind_broken(&self, new_peer: Option<SocketAddr>) -> io::Result<bool> {
        if !self.is_broken() {
            return Ok(false);
        }

        self.change(|state| self.rebind_if_broken(state, new_peer))
    }

    fn rebind_if_broken(
        &self,
        state: &mut SocketState,
        new_peer: Option<SocketAddr>,
    ) -> io::Result<bool> {
        // Re-check after acquiring the write lock — another caller may have
        // already completed the rebind while we were waiting.
        if !self.is_broken() {
            return Ok(false);
        }

        self.rebind_state(state, new_peer).map(|()| true)
    }

    /// Polls for the open socket, for a receiver, and rebinds a broken one first.
    ///
    /// A receiver that gets an error is woken when the socket is open again.
    fn poll_recv_socket(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<RwLockReadGuard<'_, SocketState>>> {
        if let Err(err) = self.maybe_rebind() {
            self.wake_receiver_when_open(cx);
            return Poll::Ready(Err(err));
        }
        let guard =
            std::task::ready!(self.poll_read_socket(|waker| self.recv_waker.register(waker), cx));
        if let Err(err) = guard.try_get_connected().map(|_| ()) {
            drop(guard);
            self.wake_receiver_when_open(cx);
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(guard))
    }

    /// Wakes the receiver of `cx` as soon as the socket is open, also when it is open now.
    ///
    /// This receiver ended with an error, so it does not take the place of one that waits.
    fn wake_receiver_when_open(&self, cx: &Context<'_>) {
        self.reopen_waker.register(cx.waker());
        // The socket can be open again since the error of this receiver, and that wake did not find its waker.
        if !self.is_broken() && !self.is_closed() {
            cx.waker().wake_by_ref();
        }
    }

    /// Poll for writable
    pub fn poll_writable(&self, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Err(err) = self.maybe_rebind() {
                return Poll::Ready(Err(err));
            }

            let guard =
                std::task::ready!(self.poll_read_socket(|waker| self.senders.register(waker), cx));
            let (socket, _state) = guard.try_get_connected()?;

            match self.senders.poll(cx, |cx| socket.poll_send_ready(cx)) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(err)) => {
                    if let Some(err) = self.handle_write_error(err) {
                        return Poll::Ready(Err(err));
                    }
                    continue;
                }
            }
        }
    }

    /// Send a noq based `Transmit`.
    pub fn try_send_noq(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        loop {
            self.maybe_rebind()?;

            let guard = match self.socket.try_read() {
                Ok(guard) => guard,
                Err(TryLockError::Poisoned(e)) => {
                    panic!("lock poisoned: {e:?}");
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(io::Error::new(io::ErrorKind::WouldBlock, "locked"));
                }
            };
            let (socket, state) = guard.try_get_connected()?;

            let res = socket.try_io(Interest::WRITABLE, || state.send(socket.into(), transmit));

            match res {
                Ok(()) => return Ok(()),
                Err(err) => match self.handle_write_error(err) {
                    Some(err) => return Err(err),
                    None => {
                        continue;
                    }
                },
            }
        }
    }

    /// poll send a noq based `Transmit`.
    pub fn poll_send_noq(&self, cx: &mut Context, transmit: &Transmit<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Err(err) = self.maybe_rebind() {
                return Poll::Ready(Err(err));
            }

            let guard =
                n0_future::ready!(self.poll_read_socket(|waker| self.senders.register(waker), cx));
            let (socket, state) = guard.try_get_connected()?;

            match self.senders.poll(cx, |cx| socket.poll_send_ready(cx)) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    let res =
                        socket.try_io(Interest::WRITABLE, || state.send(socket.into(), transmit));
                    if let Err(err) = res {
                        if err.kind() == io::ErrorKind::WouldBlock {
                            continue;
                        }

                        if let Some(err) = self.handle_write_error(err) {
                            return Poll::Ready(Err(err));
                        }
                        continue;
                    }
                    return Poll::Ready(res);
                }
                Poll::Ready(Err(err)) => {
                    if let Some(err) = self.handle_write_error(err) {
                        return Poll::Ready(Err(err));
                    }
                    continue;
                }
            }
        }
    }

    /// noq based `poll_recv`
    pub fn poll_recv_noq(
        &self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [noq_udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let guard = n0_future::ready!(self.poll_recv_socket(cx))?;
            let (socket, state) = guard.try_get_connected()?;

            match socket.poll_recv_ready(cx) {
                Poll::Pending => {
                    self.recv_waker.register(cx.waker());
                    return Poll::Pending;
                }
                Poll::Ready(Ok(())) => {
                    // We are ready to read, continue
                }
                Poll::Ready(Err(err)) => match self.handle_read_error(err) {
                    Some(err) => return Poll::Ready(Err(err)),
                    None => {
                        continue;
                    }
                },
            }

            let res = socket.try_io(Interest::READABLE, || state.recv(socket.into(), bufs, meta));
            match res {
                Ok(count) => {
                    for meta in meta.iter().take(count) {
                        trace!(
                            src = %meta.addr,
                            len = meta.len,
                            count = meta.len.checked_div(meta.stride).unwrap_or(0),
                            dst = %meta.dst_ip.map(|x| x.to_string()).unwrap_or_default(),
                            "UDP recv"
                        );
                    }
                    return Poll::Ready(Ok(count));
                }
                Err(err) => {
                    // ignore spurious wakeups
                    if err.kind() == io::ErrorKind::WouldBlock {
                        continue;
                    }
                    match self.handle_read_error(err) {
                        Some(err) => return Poll::Ready(Err(err)),
                        None => {
                            continue;
                        }
                    }
                }
            }
        }
    }

    /// Creates a [`UdpSender`] sender.
    pub fn create_sender(self: Arc<Self>) -> UdpSender {
        UdpSender::new(self)
    }

    /// Whether transmitted datagrams might get fragmented by the IP layer
    ///
    /// Returns `false` on targets which employ e.g. the `IPV6_DONTFRAG` socket option.
    pub fn may_fragment(&self) -> bool {
        let guard = self.socket.read().unwrap();
        guard.may_fragment()
    }

    /// The maximum amount of segments which can be transmitted if a platform
    /// supports Generic Send Offload (GSO).
    ///
    /// This is 1 if the platform doesn't support GSO. Subject to change if errors are detected
    /// while using GSO.
    pub fn max_gso_segments(&self) -> NonZeroUsize {
        let guard = self.socket.read().unwrap();
        guard.max_gso_segments()
    }

    /// The number of segments to read when GRO is enabled. Used as a factor to
    /// compute the receive buffer size.
    ///
    /// Returns 1 if the platform doesn't support GRO.
    pub fn gro_segments(&self) -> NonZeroUsize {
        let guard = self.socket.read().unwrap();
        guard.gro_segments()
    }
}

/// `WSAENETRESET` (Winsock error 10052).
///
/// On a UDP socket Windows returns this from a recv when a previously sent datagram
/// could not be delivered because its TTL expired in transit, which the network
/// reports back as an ICMP Time Exceeded message. It describes the fate of that one
/// datagram, not the state of the socket: the socket stays usable and the error is
/// cleared once read, so the next recv proceeds normally. The Rust standard library
/// does not map this code to an [`io::ErrorKind`] (unlike `WSAECONNRESET`), so we match
/// it by its raw OS value.
#[cfg(windows)]
const WSAENETRESET: i32 = 10052;

/// Whether a read error is a transient condition that should be retried rather than
/// surfaced to the caller as a failure.
///
/// On Windows the stack reports the fate of a *previously sent* datagram against the
/// next recv on the same socket, so an ICMP reply surfaces as a recv error even though
/// the socket is healthy. `WSAECONNRESET` reports an ICMP Port Unreachable, meaning the
/// destination had no listener. `WSAENETRESET` reports an ICMP Time Exceeded, meaning a
/// datagram's TTL expired in transit. Both are transient for the same reason: each
/// describes a single datagram and is delivered exactly once, so reading it clears the
/// condition and the following recv returns real data.
///
/// We treat `ConnectionReset` as transient on every platform, not only Windows:
/// ECONNRESET is undefined in QUIC and can be injected by an attacker, so
/// it must never tear down the receive path.
fn is_transient_read_error(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::ConnectionReset {
        return true;
    }
    #[cfg(windows)]
    if error.raw_os_error() == Some(WSAENETRESET) {
        return true;
    }
    false
}

/// Receive future
#[derive(Debug)]
pub struct RecvFut<'a, 'b> {
    socket: &'b UdpSocket,
    buffer: &'a mut [u8],
}

impl Future for RecvFut<'_, '_> {
    type Output = io::Result<usize>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<Self::Output> {
        let Self { socket, buffer } = &mut *self;

        loop {
            let guard = n0_future::ready!(socket.poll_recv_socket(cx))?;
            let (inner_socket, _state) = guard.try_get_connected()?;

            match inner_socket.poll_recv_ready(cx) {
                Poll::Pending => {
                    self.socket.recv_waker.register(cx.waker());
                    return Poll::Pending;
                }
                Poll::Ready(Ok(())) => {
                    let res = inner_socket.try_recv(buffer);
                    if let Err(err) = res {
                        if err.kind() == io::ErrorKind::WouldBlock {
                            continue;
                        }
                        if let Some(err) = socket.handle_read_error(err) {
                            return Poll::Ready(Err(err));
                        }
                        continue;
                    }
                    return Poll::Ready(res);
                }
                Poll::Ready(Err(err)) => {
                    if let Some(err) = socket.handle_read_error(err) {
                        return Poll::Ready(Err(err));
                    }
                    continue;
                }
            }
        }
    }
}

/// Receive future
#[derive(Debug)]
pub struct RecvFromFut<'a, 'b> {
    socket: &'b UdpSocket,
    buffer: &'a mut [u8],
}

impl Future for RecvFromFut<'_, '_> {
    type Output = io::Result<(usize, SocketAddr)>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<Self::Output> {
        let Self { socket, buffer } = &mut *self;

        loop {
            let guard = n0_future::ready!(socket.poll_recv_socket(cx))?;
            let (inner_socket, _state) = guard.try_get_connected()?;

            match inner_socket.poll_recv_ready(cx) {
                Poll::Pending => {
                    self.socket.recv_waker.register(cx.waker());
                    return Poll::Pending;
                }
                Poll::Ready(Ok(())) => {
                    let res = inner_socket.try_recv_from(buffer);
                    if let Err(err) = res {
                        if err.kind() == io::ErrorKind::WouldBlock {
                            continue;
                        }
                        if let Some(err) = socket.handle_read_error(err) {
                            return Poll::Ready(Err(err));
                        }
                        continue;
                    }
                    return Poll::Ready(res);
                }
                Poll::Ready(Err(err)) => {
                    if let Some(err) = socket.handle_read_error(err) {
                        return Poll::Ready(Err(err));
                    }
                    continue;
                }
            }
        }
    }
}

/// Send future
#[derive(Debug)]
pub struct SendFut<'a, 'b> {
    socket: &'b UdpSocket,
    buffer: &'a [u8],
}

impl Future for SendFut<'_, '_> {
    type Output = io::Result<usize>;

    fn poll(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<Self::Output> {
        loop {
            if let Err(err) = self.socket.maybe_rebind() {
                return Poll::Ready(Err(err));
            }

            let guard = n0_future::ready!(
                self.socket
                    .poll_read_socket(|waker| self.socket.senders.register(waker), cx)
            );
            let (socket, _state) = guard.try_get_connected()?;

            match self
                .socket
                .senders
                .poll(cx, |cx| socket.poll_send_ready(cx))
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    let res = socket.try_send(self.buffer);
                    if let Err(err) = res {
                        if err.kind() == io::ErrorKind::WouldBlock {
                            continue;
                        }
                        if let Some(err) = self.socket.handle_write_error(err) {
                            return Poll::Ready(Err(err));
                        }
                        continue;
                    }
                    return Poll::Ready(res);
                }
                Poll::Ready(Err(err)) => {
                    if let Some(err) = self.socket.handle_write_error(err) {
                        return Poll::Ready(Err(err));
                    }
                    continue;
                }
            }
        }
    }
}

/// Send future
#[derive(Debug)]
pub struct SendToFut<'a, 'b> {
    socket: &'b UdpSocket,
    buffer: &'a [u8],
    to: SocketAddr,
}

impl Future for SendToFut<'_, '_> {
    type Output = io::Result<usize>;

    fn poll(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<Self::Output> {
        loop {
            if let Err(err) = self.socket.maybe_rebind() {
                return Poll::Ready(Err(err));
            }

            let guard = n0_future::ready!(
                self.socket
                    .poll_read_socket(|waker| self.socket.senders.register(waker), cx)
            );
            let (socket, _state) = guard.try_get_connected()?;

            match self
                .socket
                .senders
                .poll(cx, |cx| socket.poll_send_ready(cx))
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    let res = socket.try_send_to(self.buffer, self.to);
                    if let Err(err) = res {
                        if err.kind() == io::ErrorKind::WouldBlock {
                            continue;
                        }

                        if let Some(err) = self.socket.handle_write_error(err) {
                            return Poll::Ready(Err(err));
                        }
                        continue;
                    }
                    return Poll::Ready(res);
                }
                Poll::Ready(Err(err)) => {
                    if let Some(err) = self.socket.handle_write_error(err) {
                        return Poll::Ready(Err(err));
                    }
                    continue;
                }
            }
        }
    }
}

#[derive(Debug)]
enum SocketState {
    Connected {
        socket: tokio::net::UdpSocket,
        state: noq_udp::UdpSocketState,
        /// The addr we are binding to.
        addr: SocketAddr,
    },
    Closed {
        /// The addr to rebind to when recovering.
        addr: SocketAddr,
        last_max_gso_segments: NonZeroUsize,
        last_gro_segments: NonZeroUsize,
        last_may_fragment: bool,
    },
}

impl SocketState {
    fn try_get_connected(&self) -> io::Result<(&tokio::net::UdpSocket, &noq_udp::UdpSocketState)> {
        match self {
            Self::Connected {
                socket,
                state,
                addr: _,
            } => Ok((socket, state)),
            Self::Closed { .. } => {
                warn!("socket closed");
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "socket closed"))
            }
        }
    }

    fn bind(addr: SocketAddr) -> io::Result<Self> {
        let network = IpFamily::from(addr.ip());
        let socket = socket2::Socket::new(
            network.into(),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;

        if let Err(err) = socket.set_recv_buffer_size(SOCKET_BUFFER_SIZE) {
            debug!(
                "failed to set recv_buffer_size to {}: {:?}",
                SOCKET_BUFFER_SIZE, err
            );
        }
        if let Err(err) = socket.set_send_buffer_size(SOCKET_BUFFER_SIZE) {
            debug!(
                "failed to set send_buffer_size to {}: {:?}",
                SOCKET_BUFFER_SIZE, err
            );
        }
        if network == IpFamily::V6 {
            // Avoid dualstack
            socket.set_only_v6(true)?;
        }

        // Binding must happen before calling noq, otherwise `local_addr`
        // is not yet available on all OSes.
        socket.bind(&addr.into())?;

        // Ensure nonblocking
        socket.set_nonblocking(true)?;

        let socket: std::net::UdpSocket = socket.into();

        // Convert into tokio UdpSocket
        let socket = tokio::net::UdpSocket::from_std(socket)?;
        let socket_ref = noq_udp::UdpSockRef::from(&socket);
        let socket_state = noq_udp::UdpSocketState::new(socket_ref)?;

        let local_addr = socket.local_addr()?;
        if addr.port() != 0 && local_addr.port() != addr.port() {
            return Err(io::Error::other(format!(
                "wrong port bound: {:?}: wanted: {} got {}",
                network,
                addr.port(),
                local_addr.port(),
            )));
        }

        Ok(Self::Connected {
            socket,
            state: socket_state,
            addr: local_addr,
        })
    }

    /// Binds a new socket to the same local address, and connects it to `peer` before anything can use it.
    fn rebind(&mut self, peer: Option<SocketAddr>) -> io::Result<()> {
        let addr = match self {
            Self::Connected { addr, .. } => *addr,
            Self::Closed { addr, .. } => *addr,
        };
        debug!("rebinding {}", addr);

        // Transition to Closed first to drop the old socket.
        // This is needed so the port is released before we try to bind again.
        if let Self::Connected { state, .. } = self {
            *self = SocketState::Closed {
                addr,
                last_max_gso_segments: state.max_gso_segments(),
                last_gro_segments: state.gro_segments(),
                last_may_fragment: state.may_fragment(),
            };
        }

        let rebound = Self::bind(addr).and_then(|new_state| {
            if let Some(peer) = peer {
                connect_only_to(new_state.try_get_connected()?.0, peer)?;
            }
            Ok(new_state)
        });
        match rebound {
            Ok(new_state) => {
                *self = new_state;
                Ok(())
            }
            Err(err) => {
                // Stay in Closed state but allow future rebind attempts
                debug!("rebind failed, will retry on next attempt: {}", err);
                Err(err)
            }
        }
    }

    fn is_closed(&self) -> bool {
        matches!(self, Self::Closed { .. })
    }

    fn close(&mut self) -> Option<(tokio::net::UdpSocket, noq_udp::UdpSocketState)> {
        match self {
            Self::Connected { state, addr, .. } => {
                let s = SocketState::Closed {
                    addr: *addr,
                    last_max_gso_segments: state.max_gso_segments(),
                    last_gro_segments: state.gro_segments(),
                    last_may_fragment: state.may_fragment(),
                };
                let Self::Connected { socket, state, .. } = std::mem::replace(self, s) else {
                    unreachable!("just checked");
                };
                Some((socket, state))
            }
            Self::Closed { .. } => None,
        }
    }

    fn may_fragment(&self) -> bool {
        match self {
            Self::Connected { state, .. } => state.may_fragment(),
            Self::Closed {
                last_may_fragment, ..
            } => *last_may_fragment,
        }
    }

    fn max_gso_segments(&self) -> NonZeroUsize {
        match self {
            Self::Connected { state, .. } => state.max_gso_segments(),
            Self::Closed {
                last_max_gso_segments,
                ..
            } => *last_max_gso_segments,
        }
    }

    fn gro_segments(&self) -> NonZeroUsize {
        match self {
            Self::Connected { state, .. } => state.gro_segments(),
            Self::Closed {
                last_gro_segments, ..
            } => *last_gro_segments,
        }
    }
}

/// Connects a new socket to `peer`, and drops what it received before: that can come from any address.
///
/// A datagram that comes from the peer before the drop ends is lost too. A full buffer of 7 MB takes 0.03 s.
fn connect_only_to(socket: &tokio::net::UdpSocket, peer: SocketAddr) -> io::Result<()> {
    let socket = socket2::SockRef::from(socket);
    socket.connect(&peer.into())?;
    // Only the peer adds datagrams now. The limit is for a peer that sends faster than this one reads.
    drop_received(&socket, MOST_DROPPED)
}

/// Reads until the socket is empty. It fails after `most` reads, because a datagram that is left can come from any address.
fn drop_received(socket: &socket2::Socket, most: usize) -> io::Result<()> {
    let mut start = [std::mem::MaybeUninit::uninit()];
    for _ in 0..most {
        // Another error can come before the last datagram: Windows gives one for each that is longer than `start`.
        let read = socket.recv(&mut start);
        if read.is_err_and(|err| err.kind() == io::ErrorKind::WouldBlock) {
            return Ok(());
        }
    }
    Err(io::Error::other("the new socket is not empty"))
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        if let Some((socket, _)) = self.socket.write().unwrap().close()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            // No wakeup after dropping write lock here, since we're getting dropped.
            // this will be empty if `close` was called before
            let std_sock = socket.into_std();
            handle.spawn_blocking(move || {
                // Calls libc::close, which can block
                drop(std_sock);
            });
        }
    }
}

pin_project_lite::pin_project! {
    pub struct UdpSender {
        socket: Arc<UdpSocket>,
        #[pin]
        fut: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync + 'static>>>,
    }
}

impl Clone for UdpSender {
    fn clone(&self) -> Self {
        self.socket.clone().create_sender()
    }
}

impl std::fmt::Debug for UdpSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UdpSender")
    }
}

impl UdpSender {
    fn new(socket: Arc<UdpSocket>) -> Self {
        Self { socket, fut: None }
    }

    /// Async sending
    pub fn send<'a, 'b>(&self, transmit: &'a noq_udp::Transmit<'b>) -> SendFutNoq<'a, 'b> {
        SendFutNoq {
            socket: self.socket.clone(),
            transmit,
        }
    }

    /// Poll send
    pub fn poll_send(
        self: Pin<&mut Self>,
        transmit: &noq_udp::Transmit,
        cx: &mut Context,
    ) -> Poll<io::Result<()>> {
        let mut this = self.project();
        loop {
            // The future rebinds a broken socket, so no guard of the socket is held here.
            if this.fut.is_none() {
                let socket = this.socket.clone();
                this.fut.set(Some(Box::pin(async move {
                    n0_future::future::poll_fn(|cx| socket.poll_writable(cx)).await
                })));
            }
            // We're forced to `unwrap` here because `Fut` may be `!Unpin`, which means we can't safely
            // obtain an `&mut Fut` after storing it in `this.fut` when `this` is already behind `Pin`,
            // and if we didn't store it then we wouldn't be able to keep it alive between
            // `poll_writable` calls.
            let result = n0_future::ready!(this.fut.as_mut().as_pin_mut().unwrap().poll(cx));

            // Polling an arbitrary `Future` after it becomes ready is a logic error, so arrange for
            // a new `Future` to be created on the next call.
            this.fut.set(None);

            // If .writable() fails, propagate the error
            result?;

            let guard = n0_future::ready!(
                this.socket
                    .poll_read_socket(|waker| this.socket.senders.register(waker), cx)
            );
            let (socket, state) = guard.try_get_connected()?;
            let result = socket.try_io(Interest::WRITABLE, || state.send(socket.into(), transmit));

            match result {
                // We thought the socket was writable, but it wasn't, then retry so that either another
                // `writable().await` call determines that the socket is indeed not writable and
                // registers us for a wakeup, or the send succeeds if this really was just a
                // transient failure.
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                // In all other cases, either propagate the error or we're Ok
                _ => return Poll::Ready(result),
            }
        }
    }

    /// Best effort sending
    pub fn try_send(&self, transmit: &noq_udp::Transmit) -> io::Result<()> {
        self.socket.maybe_rebind()?;

        match self.socket.socket.try_read() {
            Ok(guard) => {
                let (socket, state) = guard.try_get_connected()?;
                socket.try_io(Interest::WRITABLE, || state.send(socket.into(), transmit))
            }
            Err(TryLockError::Poisoned(e)) => panic!("socket lock poisoned: {e}"),
            Err(TryLockError::WouldBlock) => {
                Err(io::Error::new(io::ErrorKind::WouldBlock, "locked"))
            }
        }
    }
}

/// Send future noq
#[derive(Debug)]
pub struct SendFutNoq<'a, 'b> {
    socket: Arc<UdpSocket>,
    transmit: &'a noq_udp::Transmit<'b>,
}

impl Future for SendFutNoq<'_, '_> {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<Self::Output> {
        loop {
            if let Err(err) = self.socket.maybe_rebind() {
                return Poll::Ready(Err(err));
            }

            let guard = n0_future::ready!(
                self.socket
                    .poll_read_socket(|waker| self.socket.senders.register(waker), cx)
            );
            let (socket, state) = guard.try_get_connected()?;

            match self
                .socket
                .senders
                .poll(cx, |cx| socket.poll_send_ready(cx))
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    let res = socket.try_io(Interest::WRITABLE, || {
                        state.send(socket.into(), self.transmit)
                    });

                    if let Err(err) = res {
                        if err.kind() == io::ErrorKind::WouldBlock {
                            continue;
                        }
                        if let Some(err) = self.socket.handle_write_error(err) {
                            return Poll::Ready(Err(err));
                        }
                        continue;
                    }
                    return Poll::Ready(res);
                }
                Poll::Ready(Err(err)) => {
                    if let Some(err) = self.socket.handle_write_error(err) {
                        return Poll::Ready(Err(err));
                    }
                    continue;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use testresult::TestResult;
    use tokio::time::timeout;

    use super::*;

    #[tokio::test]
    async fn test_reconnect() -> TestResult {
        let (s_b, mut r_b) = tokio::sync::mpsc::channel(16);
        let handle_a = tokio::task::spawn(async move {
            let socket = UdpSocket::bind_local(IpFamily::V4, 0)?;
            let addr = socket.local_addr()?;
            s_b.send(addr).await?;
            println!("socket bound to {addr:?}");

            let mut buffer = [0u8; 16];
            for i in 0..100 {
                println!("-- tick {i}");
                let read = socket.recv_from(&mut buffer).await;
                match read {
                    Ok((count, addr)) => {
                        println!("got {:?}", &buffer[..count]);
                        println!("sending {:?} to {:?}", &buffer[..count], addr);
                        socket.send_to(&buffer[..count], addr).await?;
                    }
                    Err(err) => {
                        eprintln!("error reading: {err:?}");
                    }
                }
            }
            socket.close().await;
            Ok::<_, testresult::TestError>(())
        });

        let socket = UdpSocket::bind_local(IpFamily::V4, 0)?;
        let first_addr = socket.local_addr()?;
        println!("socket2 bound to {:?}", socket.local_addr()?);
        let addr = r_b.recv().await.unwrap();

        let mut buffer = [0u8; 16];
        for i in 0u8..100 {
            println!("round one - {i}");
            socket.send_to(&[i][..], addr).await?;
            let (count, from) = socket.recv_from(&mut buffer).await?;
            assert_eq!(addr, from);
            assert_eq!(count, 1);
            assert_eq!(buffer[0], i);

            // check for errors
            assert!(!socket.is_broken());

            // rebind
            socket.rebind()?;

            // check that the socket has the same address as before
            assert_eq!(socket.local_addr()?, first_addr);
        }

        handle_a.await.ok();

        Ok(())
    }

    /// A send goes on when another user of the socket finds it broken during the send.
    ///
    /// The send rebinds the socket itself then, so it holds no lock of the socket while it waits to be writable.
    #[test]
    fn test_send_rebinds_a_socket_that_breaks_during_the_send() -> TestResult {
        let (done, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let sent = sends_while_the_socket_breaks(2000);
            done.send(sent.map_err(|err| err.to_string())).ok();
        });
        // The thread that waits for its own lock never ends, so this one looks at the clock.
        let sent = ended.recv_timeout(Duration::from_secs(10));
        sent.expect("a send waits for a lock that it holds")?;
        Ok(())
    }

    /// Sends on a [`UdpSender`] while another thread marks the socket as broken `marks` times.
    fn sends_while_the_socket_breaks(marks: usize) -> io::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let socket = Arc::new(UdpSocket::bind_local_v4(0)?);
            let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let breaker = std::thread::spawn({
                let (socket, sent) = (socket.clone(), sent.clone());
                move || {
                    for mark in 0..marks {
                        // A send ends between 2 marks, and each mark comes at another point of a send.
                        let before = sent.load(std::sync::atomic::Ordering::Acquire);
                        while sent.load(std::sync::atomic::Ordering::Acquire) == before {
                            std::thread::yield_now();
                        }
                        for _ in 0..mark % 100 {
                            std::hint::spin_loop();
                        }
                        socket.mark_broken();
                    }
                }
            });
            let mut sender = socket.clone().create_sender();
            let transmit = Transmit {
                destination: socket.local_addr()?,
                ecn: None,
                contents: b"ping",
                segment_size: None,
                src_ip: None,
            };
            while !breaker.is_finished() {
                std::future::poll_fn(|cx| Pin::new(&mut sender).poll_send(&transmit, cx)).await?;
                sent.fetch_add(1, std::sync::atomic::Ordering::Release);
            }
            Ok(())
        })
    }

    #[tokio::test]
    async fn test_udp_mark_broken() -> TestResult {
        let socket_a = UdpSocket::bind_local(IpFamily::V4, 0)?;
        let addr_a = socket_a.local_addr()?;
        println!("socket bound to {addr_a:?}");

        let socket_b = UdpSocket::bind_local(IpFamily::V4, 0)?;
        let addr_b = socket_b.local_addr()?;
        println!("socket bound to {addr_b:?}");

        let handle = tokio::task::spawn(async move {
            let mut buffer = [0u8; 16];
            for _ in 0..2 {
                match socket_b.recv_from(&mut buffer).await {
                    Ok((count, addr)) => {
                        println!("got {:?} from {:?}", &buffer[..count], addr);
                    }
                    Err(err) => {
                        eprintln!("error recv: {err:?}");
                    }
                }
            }
        });
        socket_a.send_to(&[0][..], addr_b).await?;
        socket_a.mark_broken();
        assert!(socket_a.is_broken());
        socket_a.send_to(&[0][..], addr_b).await?;
        assert!(!socket_a.is_broken());

        handle.await?;
        Ok(())
    }

    /// An open socket whose next rebind fails, because the second socket has the port that the rebind asks for.
    fn before_a_failed_rebind() -> TestResult<(UdpSocket, std::net::UdpSocket)> {
        let holder = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let socket = UdpSocket::bind_local(IpFamily::V4, 0)?;
        // The port can go to another socket between the close and the bind of a rebind.
        if let SocketState::Connected { addr, .. } = &mut *socket.socket.write().unwrap() {
            *addr = holder.local_addr()?;
        }
        Ok((socket, holder))
    }

    /// A socket whose rebind failed, because the second socket has its port.
    fn after_a_failed_rebind() -> TestResult<(UdpSocket, std::net::UdpSocket)> {
        let (socket, holder) = before_a_failed_rebind()?;
        let error = socket.rebind().expect_err("the port is taken");
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse, "{error}");
        Ok((socket, holder))
    }

    const SOON: Duration = Duration::from_secs(5);

    /// A rebind that fails is tried again at the next use of the socket, a send or a receive.
    #[tokio::test]
    async fn test_failed_rebind_is_tried_again_at_the_next_use() -> TestResult {
        let mut buffer = [0u8; 16];
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;

        let (socket, holder) = after_a_failed_rebind()?;
        let addr = holder.local_addr()?;
        drop(holder);
        socket.send_to(b"ping", peer.local_addr()?).await?;
        let (_, from) = timeout(SOON, peer.recv_from(&mut buffer)).await??;
        assert_eq!(from, addr, "the send leaves from the old address");
        peer.send_to(b"pong", addr).await?;
        let (count, _) = timeout(SOON, socket.recv_from(&mut buffer)).await??;
        assert_eq!(
            &buffer[..count],
            b"pong",
            "the socket receives after a send"
        );

        let (socket, holder) = after_a_failed_rebind()?;
        let addr = holder.local_addr()?;
        drop(holder);
        let received = async {
            // The receive opens the socket at its first poll, before the datagram is sent.
            tokio::join!(biased; socket.recv_from(&mut buffer), peer.send_to(b"first", addr)).0
        };
        let (count, _) = timeout(SOON, received).await??;
        assert_eq!(&buffer[..count], b"first", "the first use is a receive");
        Ok(())
    }

    /// While the port is taken each use gives the error of its own try, and nothing opens another port.
    #[tokio::test]
    async fn test_each_use_says_that_the_port_is_taken() -> TestResult {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let (socket, _holder) = after_a_failed_rebind()?;
        for _ in 0..3 {
            let sent = socket.send_to(b"ping", peer.local_addr()?).await;
            let error = sent.expect_err("the port is taken");
            assert_eq!(error.kind(), io::ErrorKind::AddrInUse, "{error}");
        }
        Ok(())
    }

    /// A socket that its owner closed stays closed, also when it waited for a rebind.
    #[tokio::test]
    async fn test_closed_socket_is_not_opened_by_a_use() -> TestResult {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let broken = UdpSocket::bind_local(IpFamily::V4, 0)?;
        broken.mark_broken();
        let (failed, holder) = after_a_failed_rebind()?;
        drop(holder);
        for (socket, why) in [(broken, "a broken socket"), (failed, "a failed rebind")] {
            socket.close().await;
            let sent = socket.send_to(b"ping", peer.local_addr()?).await;
            assert!(sent.is_err(), "{why}: a send opened a closed socket");
            assert!(socket.is_closed(), "{why}");
        }
        Ok(())
    }

    /// A receiver that stops at an error, as a reader of several sockets does: the error of one of them is no reason
    /// to poll again. It runs on a task of its own, so that only the socket can wake it. The channel says when its
    /// first poll is over, with a datagram, with an error or with none of them.
    fn receiver_that_only_the_socket_wakes(
        socket: &Arc<UdpSocket>,
    ) -> (
        tokio::task::JoinHandle<usize>,
        tokio::sync::oneshot::Receiver<Poll<bool>>,
    ) {
        let (first_tx, first) = tokio::sync::oneshot::channel();
        let (socket, mut first_tx) = (socket.clone(), Some(first_tx));
        let receiver = tokio::spawn(std::future::poll_fn(move |cx| {
            let mut data = [0u8; 16];
            let mut bufs = [io::IoSliceMut::new(&mut data)];
            let mut metas = [noq_udp::RecvMeta::default()];
            let polled = socket.poll_recv_noq(cx, &mut bufs, &mut metas);
            let (first, next) = match polled {
                Poll::Ready(Ok(_)) => (Poll::Ready(true), Poll::Ready(metas[0].len)),
                Poll::Ready(Err(_)) => (Poll::Ready(false), Poll::Pending),
                Poll::Pending => (Poll::Pending, Poll::Pending),
            };
            if let Some(first_tx) = first_tx.take() {
                first_tx.send(first).ok();
            }
            next
        }));
        (receiver, first)
    }

    /// A receiver that waits when a rebind fails is woken when a send opens the socket.
    #[tokio::test]
    async fn test_waiting_receiver_is_woken_when_the_socket_is_open_again() -> TestResult {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let (socket, holder) = before_a_failed_rebind()?;
        let (socket, addr) = (Arc::new(socket), holder.local_addr()?);
        let (receiver, first) = receiver_that_only_the_socket_wakes(&socket);
        assert_eq!(
            timeout(SOON, first).await??,
            Poll::Pending,
            "the receiver waits"
        );
        socket.rebind().expect_err("the port is taken");
        drop(holder);
        socket.send_to(b"ping", peer.local_addr()?).await?;
        peer.send_to(b"pong", addr).await?;
        assert_eq!(
            timeout(SOON, receiver).await??,
            4,
            "the receiver has the datagram"
        );
        Ok(())
    }

    /// A receiver that got the error of a failed rebind is woken when a send opens the socket.
    #[tokio::test]
    async fn test_receiver_is_woken_when_the_socket_is_open_again() -> TestResult {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let (socket, holder) = after_a_failed_rebind()?;
        let (socket, addr) = (Arc::new(socket), holder.local_addr()?);
        let (receiver, first) = receiver_that_only_the_socket_wakes(&socket);
        assert_eq!(
            timeout(SOON, first).await??,
            Poll::Ready(false),
            "the receiver has the error"
        );
        drop(holder);
        socket.send_to(b"ping", peer.local_addr()?).await?;
        peer.send_to(b"pong", addr).await?;
        assert_eq!(
            timeout(SOON, receiver).await??,
            4,
            "the receiver has the datagram"
        );
        Ok(())
    }

    /// A receiver that read "socket closed" is woken when the owner opens the socket again.
    #[tokio::test]
    async fn test_receiver_is_woken_when_the_owner_opens_the_socket_again() -> TestResult {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let socket = Arc::new(UdpSocket::bind_local(IpFamily::V4, 0)?);
        socket.close().await;
        let (receiver, first) = receiver_that_only_the_socket_wakes(&socket);
        assert_eq!(
            timeout(SOON, first).await??,
            Poll::Ready(false),
            "the receiver has the error"
        );
        socket.rebind()?;
        peer.send_to(b"pong", socket.local_addr()?).await?;
        assert_eq!(
            timeout(SOON, receiver).await??,
            4,
            "the receiver has the datagram"
        );
        Ok(())
    }

    /// A receive that waits does not end when a rebind fails. It has the next datagram of the open socket.
    #[tokio::test]
    async fn test_a_receive_that_waits_does_not_end_when_a_rebind_fails() -> TestResult {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let (socket, holder) = before_a_failed_rebind()?;
        let (socket, addr) = (Arc::new(socket), holder.local_addr()?);
        let receive = tokio::spawn({
            let socket = socket.clone();
            async move { socket.recv_from(&mut [0u8; 16]).await }
        });
        tokio::task::yield_now().await;
        socket.rebind().expect_err("the port is taken");
        tokio::task::yield_now().await;
        assert!(
            !receive.is_finished(),
            "the receive ended: {:?}",
            receive.await?
        );
        drop(holder);
        socket.send_to(b"ping", peer.local_addr()?).await?;
        peer.send_to(b"pong", addr).await?;
        assert_eq!(timeout(SOON, receive).await???, (4, peer.local_addr()?));
        Ok(())
    }

    /// A receive that ends with an error does not take the wake of a receiver that waits.
    #[tokio::test]
    async fn test_waiting_receiver_is_woken_after_the_error_of_another() -> TestResult {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let (socket, holder) = before_a_failed_rebind()?;
        let (socket, addr) = (Arc::new(socket), holder.local_addr()?);
        let (receiver, first) = receiver_that_only_the_socket_wakes(&socket);
        assert_eq!(
            timeout(SOON, first).await??,
            Poll::Pending,
            "the receiver waits"
        );
        socket.rebind().expect_err("the port is taken");
        let other = timeout(SOON, socket.recv_from(&mut [0u8; 16])).await?;
        other.expect_err("the socket is closed");
        drop(holder);
        socket.rebind()?;
        peer.send_to(b"pong", addr).await?;
        assert_eq!(
            timeout(SOON, receiver).await??,
            4,
            "the receiver has the datagram"
        );
        Ok(())
    }

    /// Sends to `socket` from an address that is not its peer, then from its peer, and says what the socket receives
    /// first.
    async fn first_of_a_stranger_and_the_peer(
        socket: &UdpSocket,
        peer: &tokio::net::UdpSocket,
    ) -> TestResult<Vec<u8>> {
        let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        stranger.send_to(b"stranger", socket.local_addr()?).await?;
        peer.send_to(b"peer", socket.local_addr()?).await?;
        let mut buffer = [0u8; 16];
        let count = timeout(SOON, socket.recv(&mut buffer)).await??;
        Ok(buffer[..count].to_vec())
    }

    /// A rebind keeps the peer of `connect`, also one that opens the socket at its next use.
    #[tokio::test]
    async fn test_rebind_keeps_the_peer() -> TestResult {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let mut buffer = [0u8; 16];

        let rebound = UdpSocket::bind_local(IpFamily::V4, 0)?;
        rebound.connect(peer.local_addr()?)?;
        rebound.rebind()?;

        let (reopened, holder) = before_a_failed_rebind()?;
        reopened.connect(peer.local_addr()?)?;
        reopened.rebind().expect_err("the port is taken");
        drop(holder);
        reopened.maybe_rebind()?;

        for (socket, why) in [(rebound, "a rebind"), (reopened, "the next use")] {
            let first = first_of_a_stranger_and_the_peer(&socket, &peer).await?;
            assert_eq!(first, b"peer", "{why}: only the peer reaches the socket");
            socket.send(b"ping").await?;
            let (count, from) = timeout(SOON, peer.recv_from(&mut buffer)).await??;
            assert_eq!(&buffer[..count], b"ping", "{why}: a send goes to the peer");
            assert_eq!(from, socket.local_addr()?, "{why}");
        }
        Ok(())
    }

    /// A `connect` that fails does not change the peer that a rebind keeps.
    #[tokio::test]
    async fn test_failed_connect_does_not_change_the_peer() -> TestResult {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let socket = UdpSocket::bind_local(IpFamily::V4, 0)?;
        socket.connect(peer.local_addr()?)?;
        let wrong_family = SocketAddr::new(IpFamily::V6.local_addr(), 9);
        socket.connect(wrong_family).expect_err("an IPv4 socket");
        socket.rebind()?;
        let first = first_of_a_stranger_and_the_peer(&socket, &peer).await?;
        assert_eq!(first, b"peer", "only the peer reaches the socket");
        Ok(())
    }

    /// A `connect` opens a socket whose rebind failed, with the new peer. When it fails, the socket keeps the old one.
    #[tokio::test]
    async fn test_connect_opens_a_broken_socket_with_the_new_peer() -> TestResult {
        let old = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let new = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        for (opens, peer) in [(true, &new), (false, &old)] {
            let (socket, holder) = before_a_failed_rebind()?;
            socket.connect(old.local_addr()?)?;
            socket.rebind().expect_err("the port is taken");
            let held = (!opens).then_some(holder);
            let connected = socket.connect(new.local_addr()?);
            assert_eq!(connected.is_ok(), opens, "{connected:?}");
            assert_eq!(socket.is_closed(), !opens, "opens: {opens}");
            drop(held);
            socket.maybe_rebind()?;
            let first = first_of_a_stranger_and_the_peer(&socket, peer).await?;
            assert_eq!(first, b"peer", "opens: {opens}, only the peer reaches it");
        }
        Ok(())
    }

    /// Of 2 `connect` calls that overlap, one is the last: a rebind keeps the peer that the open socket has.
    #[tokio::test]
    async fn test_overlapping_connects_leave_one_peer() -> TestResult {
        let socket = UdpSocket::bind_local_v4(0)?;
        let peers: [SocketAddr; 2] = ["127.0.0.1:9".parse()?, "127.0.0.1:19".parse()?];
        let start = std::sync::Barrier::new(peers.len());
        for round in 0..2000 {
            std::thread::scope(|scope| {
                for peer in peers {
                    let (socket, start) = (&socket, &start);
                    scope.spawn(move || {
                        start.wait();
                        socket.connect(peer).expect("an open socket");
                    });
                }
            });
            let connected = {
                let state = socket.socket.read().unwrap();
                state.try_get_connected()?.0.peer_addr()?
            };
            let kept = *socket.peer.lock().unwrap();
            assert_eq!(kept, Some(connected), "round {round}");
        }
        Ok(())
    }

    /// A `connect` does not open a socket that its owner closed.
    #[tokio::test]
    async fn test_connect_does_not_open_a_closed_socket() -> TestResult {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let socket = UdpSocket::bind_local(IpFamily::V4, 0)?;
        socket.close().await;
        let connected = socket.connect(peer.local_addr()?);
        connected.expect_err("the socket is closed");
        assert!(socket.is_closed(), "a connect opened a closed socket");
        Ok(())
    }

    /// A rebind that cannot connect to the peer fails, and the socket stays closed until a use can connect it.
    #[tokio::test]
    async fn test_rebind_fails_when_it_cannot_connect_to_the_peer() -> TestResult {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let socket = UdpSocket::bind_local(IpFamily::V4, 0)?;
        *socket.peer.lock().unwrap() = Some(SocketAddr::new(IpFamily::V6.local_addr(), 9));
        socket.rebind().expect_err("an IPv4 socket");
        assert!(socket.is_closed(), "no socket without its peer");
        let received = timeout(SOON, socket.recv(&mut [0u8; 16])).await?;
        received.expect_err("the next use cannot connect it either");

        *socket.peer.lock().unwrap() = Some(peer.local_addr()?);
        socket.maybe_rebind()?;
        let first = first_of_a_stranger_and_the_peer(&socket, &peer).await?;
        assert_eq!(first, b"peer", "only the peer reaches the socket");
        Ok(())
    }

    /// Counts the wakes of a task.
    #[derive(Default)]
    struct Wakes(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    impl Wakes {
        fn count(&self) -> usize {
            self.0.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    /// 2 senders of `socket` that wait, because the socket is not writable.
    async fn two_waiting_senders(socket: &Arc<UdpSocket>) -> TestResult<[Arc<Wakes>; 2]> {
        // The first write event of the socket is over when it is writable.
        timeout(SOON, std::future::poll_fn(|cx| socket.poll_writable(cx))).await??;
        {
            let guard = socket.socket.read().unwrap();
            let (socket, _state) = guard.try_get_connected()?;
            let full: io::Result<()> =
                socket.try_io(Interest::WRITABLE, || Err(io::ErrorKind::WouldBlock.into()));
            full.expect_err("the socket is not writable now");
        }
        Ok(two_pending_senders(socket, socket.local_addr()?))
    }

    /// 2 senders of `socket` that wait, because a rebind has its lock.
    fn two_senders_at_the_lock(socket: &Arc<UdpSocket>) -> TestResult<[Arc<Wakes>; 2]> {
        let destination = socket.local_addr()?;
        let _locked = socket.socket.write().unwrap();
        Ok(two_pending_senders(socket, destination))
    }

    fn two_pending_senders(socket: &Arc<UdpSocket>, destination: SocketAddr) -> [Arc<Wakes>; 2] {
        let wakes = [Arc::new(Wakes::default()), Arc::new(Wakes::default())];
        let transmit = Transmit {
            destination,
            ecn: None,
            contents: b"hello",
            segment_size: None,
            src_ip: None,
        };
        for wakes in &wakes {
            let mut sender = Box::pin(socket.clone().create_sender());
            let waker = std::task::Waker::from(wakes.clone());
            let sent = sender
                .as_mut()
                .poll_send(&transmit, &mut Context::from_waker(&waker));
            assert!(sent.is_pending(), "the sender waits");
        }
        wakes
    }

    fn assert_each_is_awake(wakes: &[Arc<Wakes>; 2]) {
        for (index, wakes) in wakes.iter().enumerate() {
            assert!(wakes.count() > 0, "sender {index} sleeps");
        }
    }

    /// A socket has a sender for each connection, and each one that waits can send when the socket is open again.
    #[tokio::test]
    async fn test_each_waiting_sender_is_woken_when_the_socket_is_open_again() -> TestResult {
        let socket = Arc::new(UdpSocket::bind_local(IpFamily::V4, 0)?);
        let wakes = two_waiting_senders(&socket).await?;
        socket.rebind()?;
        assert_each_is_awake(&wakes);
        Ok(())
    }

    /// A sender does not wait for a socket that is broken: its next poll opens the socket, or ends with the error.
    #[tokio::test]
    async fn test_each_waiting_sender_is_woken_when_a_rebind_fails() -> TestResult {
        let (socket, _holder) = before_a_failed_rebind()?;
        let socket = Arc::new(socket);
        let wakes = two_waiting_senders(&socket).await?;
        socket.rebind().expect_err("the port is taken");
        assert_each_is_awake(&wakes);
        Ok(())
    }

    /// The same for a sender that finds the lock taken by the rebind that fails.
    #[tokio::test]
    async fn test_each_sender_at_the_lock_of_a_rebind_that_fails_is_woken() -> TestResult {
        let (socket, _holder) = before_a_failed_rebind()?;
        let socket = Arc::new(socket);
        let wakes = two_senders_at_the_lock(&socket)?;
        socket.rebind().expect_err("the port is taken");
        assert_each_is_awake(&wakes);
        Ok(())
    }

    /// The same for the write event of the system. On Linux a new size of the send buffer gives one.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn test_each_waiting_sender_is_woken_when_the_socket_is_writable() -> TestResult {
        let socket = Arc::new(UdpSocket::bind_local(IpFamily::V4, 0)?);
        let wakes = two_waiting_senders(&socket).await?;
        {
            let guard = socket.socket.read().unwrap();
            let (socket, _state) = guard.try_get_connected()?;
            socket2::SockRef::from(socket).set_send_buffer_size(SOCKET_BUFFER_SIZE)?;
        }
        let all_awake = timeout(SOON, async {
            while wakes.iter().any(|wakes| wakes.count() == 0) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        if all_awake.await.is_err() {
            panic!(
                "wakes of the 2 senders: {:?}",
                [wakes[0].count(), wakes[1].count()]
            );
        }
        Ok(())
    }

    /// A sender that finds the lock of the socket taken goes on when the lock is free.
    #[tokio::test]
    async fn test_each_sender_that_finds_the_lock_taken_is_woken() -> TestResult {
        let socket = Arc::new(UdpSocket::bind_local(IpFamily::V4, 0)?);
        let wakes = two_senders_at_the_lock(&socket)?;
        socket.wake_all();
        assert_each_is_awake(&wakes);
        Ok(())
    }

    /// A task that waits for the socket, and how it finds the lock when it is woken.
    #[derive(Debug)]
    struct AtTheLock {
        socket: Arc<UdpSocket>,
        found_free: Mutex<Vec<bool>>,
    }

    impl std::task::Wake for AtTheLock {
        fn wake(self: Arc<Self>) {
            let is_free = self.socket.socket.try_read().is_ok();
            self.found_free.lock().unwrap().push(is_free);
        }
    }

    impl AtTheLock {
        fn new(socket: &Arc<UdpSocket>) -> Arc<Self> {
            Arc::new(Self {
                socket: socket.clone(),
                found_free: Mutex::default(),
            })
        }
    }

    /// A second caller waits for the lock of a socket that breaks. The first caller has opened the socket when it gets
    /// the lock, so it has nothing to do. A sender and a receiver that found the lock taken by it do not sleep: they are
    /// woken, and the lock is free then.
    #[tokio::test]
    async fn test_a_change_with_nothing_to_do_wakes_who_found_the_lock_taken() -> TestResult {
        let socket = Arc::new(UdpSocket::bind_local(IpFamily::V4, 0)?);
        let (sender, receiver) = (AtTheLock::new(&socket), AtTheLock::new(&socket));
        let mut receive = Box::pin(async { socket.recv_from(&mut [0u8; 16]).await });

        let rebound = socket.change(|state| {
            let waker = Waker::from(sender.clone());
            let writable = socket.poll_writable(&mut Context::from_waker(&waker));
            assert!(writable.is_pending(), "the sender finds the lock free");
            let waker = Waker::from(receiver.clone());
            let received = receive.as_mut().poll(&mut Context::from_waker(&waker));
            assert!(received.is_pending(), "the receiver finds the lock free");
            socket.rebind_if_broken(state, None)
        })?;

        assert!(!rebound, "the socket was not broken");
        for (name, task) in [("sender", sender), ("receiver", receiver)] {
            let found_free = task.found_free.lock().unwrap().clone();
            assert_eq!(found_free, [true], "the {name}: 1 wake, with the lock free");
        }
        Ok(())
    }

    /// A write event that comes before the sender is in the list is not lost.
    #[test]
    fn test_a_write_event_before_the_register_is_seen() {
        let senders = Arc::new(WaitingSenders::default());
        let mut writable = false;
        let polled = senders.poll(&Context::from_waker(Waker::noop()), |cx| {
            if writable {
                return Poll::Ready(());
            }
            writable = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        });
        assert!(
            polled.is_ready(),
            "the sender waits for an event that is over"
        );
    }

    /// A sender that polls again while it waits is in the list 1 time.
    #[test]
    fn test_a_sender_that_polls_again_is_woken_once() {
        let senders = Arc::new(WaitingSenders::default());
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(wakes.clone());
        for _ in 0..3 {
            let polled: Poll<()> = senders.poll(&Context::from_waker(&waker), |_cx| Poll::Pending);
            assert!(polled.is_pending());
        }
        senders.wake_by_ref();
        assert_eq!(wakes.count(), 1);
    }

    /// The last read of a drop shows that the socket is empty.
    #[tokio::test]
    async fn test_drop_received_fails_when_a_datagram_can_be_left() -> TestResult {
        let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        stranger.send_to(b"before", socket.local_addr()?).await?;
        timeout(SOON, socket.peek_from(&mut [0u8; 16])).await??;
        let socket = socket2::SockRef::from(&socket);
        drop_received(&socket, 1).expect_err("1 read does not show that the socket is empty");
        drop_received(&socket, 1)?;
        Ok(())
    }

    /// What a new socket received before it was connected does not reach the receiver.
    #[tokio::test]
    async fn test_connect_only_to_drops_what_came_before() -> TestResult {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        for _ in 0..3 {
            stranger.send_to(b"before", socket.local_addr()?).await?;
        }
        timeout(SOON, socket.peek_from(&mut [0u8; 16])).await??;
        connect_only_to(&socket, peer.local_addr()?)?;
        peer.send_to(b"peer", socket.local_addr()?).await?;
        let mut buffer = [0u8; 16];
        let count = timeout(SOON, socket.recv(&mut buffer)).await??;
        assert_eq!(&buffer[..count], b"peer");
        Ok(())
    }

    /// An error that waits at the socket does not end the drop before the socket is empty.
    ///
    /// Only Linux keeps such an error through a `connect`: macOS returns it from the `connect`.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn test_connect_only_to_drops_what_is_behind_an_error() -> TestResult {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        stranger.send_to(b"before", socket.local_addr()?).await?;
        timeout(SOON, socket.peek_from(&mut [0u8; 16])).await??;
        // A port with no listener: the answer of the send is the error of the next receive.
        let closed = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
        socket.connect(closed).await?;
        socket.send(b"void").await?;
        timeout(SOON, socket.ready(tokio::io::Interest::ERROR)).await??;
        connect_only_to(&socket, peer.local_addr()?)?;
        peer.send_to(b"peer", socket.local_addr()?).await?;
        let mut buffer = [0u8; 16];
        let count = timeout(SOON, socket.recv(&mut buffer)).await??;
        assert_eq!(&buffer[..count], b"peer");
        Ok(())
    }

    /// A rebind of a connected socket binds the address of the first bind again, not the one that `connect` chose.
    #[tokio::test]
    async fn test_rebind_of_a_connected_socket_keeps_the_bound_address() -> TestResult {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let socket = UdpSocket::bind_v4(0)?;
        let bound = socket.local_addr()?;
        socket.connect(peer.local_addr()?)?;
        for _ in 0..2 {
            socket.rebind()?;
            let state = socket.socket.read().unwrap();
            let SocketState::Connected { addr, .. } = &*state else {
                panic!("the socket is closed");
            };
            assert_eq!(*addr, bound, "the address that the next rebind binds");
        }
        Ok(())
    }

    /// The socket can open between the error of a receiver and its waker: that receiver is woken at once.
    #[tokio::test]
    async fn test_receiver_with_an_old_error_is_woken_at_once() -> TestResult {
        struct Count(std::sync::atomic::AtomicUsize);
        impl std::task::Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let open = UdpSocket::bind_local(IpFamily::V4, 0)?;
        let closed = UdpSocket::bind_local(IpFamily::V4, 0)?;
        closed.close().await;
        let (failed, _holder) = after_a_failed_rebind()?;
        for (socket, wakes, why) in [
            (open, 1, "open"),
            (closed, 0, "closed"),
            (failed, 0, "broken"),
        ] {
            let count = Arc::new(Count(Default::default()));
            socket.wake_receiver_when_open(&Context::from_waker(&count.clone().into()));
            let woken = || count.0.load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(woken(), wakes, "the socket is {why}");
            socket.wake_all();
            assert_eq!(woken(), wakes + 1, "{why}: the next open finds the waker");
        }
        Ok(())
    }

    /// Regression test for the Windows behavior handled by [`is_transient_read_error`].
    ///
    /// A recv call must survive an ICMP error caused by an earlier send on the same socket.
    ///
    /// On Windows, sending a UDP datagram to a port with no listener draws an ICMP
    /// port-unreachable, and the OS reports it against the *next* recv on that socket as
    /// WSAECONNRESET. Before the fix our recv loop surfaced that error, so a perfectly
    /// good datagram waiting behind it was lost and the recv failed. After the fix the
    /// error is ignored and the real datagram is delivered.
    ///
    /// This only exercises the bug on Windows. Other platforms do not deliver the ICMP
    /// error to an unconnected recv, so the recv just returns the datagram and the test
    /// passes whether or not the fix is present.
    #[tokio::test]
    async fn test_recv_survives_icmp_unreachable_from_prior_send() -> TestResult {
        // The socket under test, plus a legitimate peer to deliver a real datagram.
        let receiver = UdpSocket::bind_local(IpFamily::V4, 0)?;
        let receiver_addr = receiver.local_addr()?;
        let sender = UdpSocket::bind_local(IpFamily::V4, 0)?;
        let sender_addr = sender.local_addr()?;

        // A definitely-closed port: bind a socket, take its address, then close it.
        let closed_addr = {
            let tmp = UdpSocket::bind_local(IpFamily::V4, 0)?;
            let addr = tmp.local_addr()?;
            tmp.close().await;
            addr
        };

        // The receiver pokes the closed port. On Windows the ICMP port-unreachable that
        // comes back arms WSAECONNRESET against the receiver's next recv.
        receiver.send_to(b"void", closed_addr).await?;

        // Give the ICMP reply time to arrive, so the error is pending before the real
        // datagram and the recv.
        tokio::time::sleep(Duration::from_millis(100)).await;

        // The peer sends a real datagram that the receiver must deliver.
        sender.send_to(b"hello", receiver_addr).await?;

        // Before the fix this recv returns WSAECONNRESET on Windows instead of "hello".
        let mut buf = [0u8; 16];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), receiver.recv_from(&mut buf))
            .await
            .expect("recv must not hang")?;

        assert_eq!(&buf[..n], b"hello");
        assert_eq!(from, sender_addr);

        Ok(())
    }
}
