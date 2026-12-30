use n0_future::time::{self, Duration, Instant, MissedTickBehavior};
use n0_watcher::Watchable;
pub(super) use os::Error;
use os::RouteMonitor;
#[cfg(not(any(posix_minimal, wasm_browser)))]
pub(crate) use os::is_interesting_interface;
use tokio::sync::mpsc;
use tracing::{debug, trace};

#[cfg(target_os = "android")]
use super::android as os;
#[cfg(any(
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "macos",
    target_os = "ios"
))]
use super::bsd as os;
#[cfg(target_os = "linux")]
use super::linux as os;
#[cfg(posix_minimal)]
use super::posix_minimal as os;
#[cfg(wasm_browser)]
use super::wasm_browser as os;
#[cfg(target_os = "windows")]
use super::windows as os;
use crate::interfaces::State;

/// The message sent by the OS specific monitors.
#[derive(Debug, Copy, Clone)]
pub(super) enum NetworkMessage {
    /// A change was detected.
    #[allow(dead_code)]
    Change,
}

/// How often the state is read with no message, and a check for big jumps in wall time runs.
///
/// It is the most time that a published state stays behind the system.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
const POLL_INTERVAL: Duration = Duration::from_secs(15);
/// Set background polling time to 1h to effectively disable it on mobile,
/// to avoid increased battery usage. Sleep detection won't work this way there.
#[cfg(any(target_os = "ios", target_os = "android"))]
const POLL_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// How long no message comes before the state is read for the ones that came.
const DEBOUNCE: Duration = Duration::from_millis(250);
const MON_CHAN_CAPACITY: usize = 16;
const ACTOR_CHAN_CAPACITY: usize = 16;

pub(super) struct Actor {
    /// Latest known interface state.
    interface_state: Watchable<State>,
    /// Latest observed wall time.
    wall_time: Instant,
    /// OS specific monitor.
    #[allow(dead_code)]
    route_monitor: RouteMonitor,
    mon_receiver: mpsc::Receiver<NetworkMessage>,
    actor_receiver: mpsc::Receiver<ActorMessage>,
    actor_sender: mpsc::Sender<ActorMessage>,
}

pub(super) enum ActorMessage {
    NetworkChange,
}

impl Actor {
    pub(super) async fn new() -> Result<Self, os::Error> {
        Self::start(RouteMonitor::new, State::new()).await
    }

    /// Starts the OS specific monitor with `monitor` and then reads the state with `read`.
    ///
    /// In this order a change between the two gives a message. On BSD the monitor listens when
    /// `monitor` returns. On Linux it opens its connection later, in its own task, and the opening
    /// counts as a change.
    pub(super) async fn start(
        monitor: impl FnOnce(mpsc::Sender<NetworkMessage>) -> Result<RouteMonitor, os::Error>,
        read: impl Future<Output = State>,
    ) -> Result<Self, os::Error> {
        let (mon_sender, mon_receiver) = mpsc::channel(MON_CHAN_CAPACITY);
        let route_monitor = monitor(mon_sender)?;
        let interface_state = read.await;
        let wall_time = Instant::now();

        let (actor_sender, actor_receiver) = mpsc::channel(ACTOR_CHAN_CAPACITY);

        Ok(Actor {
            interface_state: Watchable::new(interface_state),
            wall_time,
            route_monitor,
            mon_receiver,
            actor_receiver,
            actor_sender,
        })
    }

    pub(super) fn state(&self) -> &Watchable<State> {
        &self.interface_state
    }

    pub(super) fn subscribe(&self) -> mpsc::Sender<ActorMessage> {
        self.actor_sender.clone()
    }

    pub(super) async fn run(self) {
        self.run_with(State::new).await
    }

    /// Runs the actor. It reads the state with `read`.
    async fn run_with<Read: Future<Output = State>>(mut self, read: impl Fn() -> Read) {
        let mut pending_change = false;
        let debounce = time::sleep(DEBOUNCE);
        tokio::pin!(debounce);
        let mut poll = time::interval_at(Instant::now() + POLL_INTERVAL, POLL_INTERVAL);
        poll.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = &mut debounce, if pending_change => {
                    self.handle_potential_change(read().await, false);
                    pending_change = false;
                }
                _ = poll.tick() => {
                    trace!("tick: poll");
                    let time_jumped = self.check_wall_time_advance();
                    // The system can drop a message with no error, and messages with no pause move
                    // the debounce each time. A change that waits for the debounce keeps waiting:
                    // the state can show it later than its message comes.
                    self.handle_potential_change(read().await, time_jumped);
                }
                event = self.mon_receiver.recv() => {
                    match event {
                        Some(NetworkMessage::Change) => {
                            trace!("network activity detected");
                            pending_change = true;
                            debounce.as_mut().reset(Instant::now() + DEBOUNCE);
                        }
                        None => {
                            debug!("shutting down, network monitor receiver gone");
                            break;
                        }
                    }
                }
                msg = self.actor_receiver.recv() => {
                    match msg {
                        Some(ActorMessage::NetworkChange) => {
                            trace!("external network activity detected");
                            pending_change = true;
                            debounce.as_mut().reset(Instant::now() + DEBOUNCE);
                        }
                        None => {
                            debug!("shutting down, actor receiver gone");
                            break;
                        }
                    }
                }
            }
        }
    }

    fn handle_potential_change(&mut self, mut new_state: State, time_jumped: bool) {
        trace!("potential change");

        let old_state = &self.interface_state.get();

        // A read knows nothing of a sleep: the note of the last one stays until the next one.
        new_state.last_unsuspend = if time_jumped {
            Some(Instant::now())
        } else {
            old_state.last_unsuspend
        };
        if old_state == &new_state {
            // No major changes, continue on
            trace!("no changes detected");
            return;
        }

        self.interface_state.set(new_state).ok();
    }

    /// Reports whether wall time jumped more than 150%
    /// of `POLL_INTERVAL`, indicating we probably just came out of sleep.
    fn check_wall_time_advance(&mut self) -> bool {
        let now = Instant::now();
        let jumped = if let Some(elapsed) = now.checked_duration_since(self.wall_time) {
            elapsed > POLL_INTERVAL * 3 / 2
        } else {
            false
        };

        self.wall_time = now;
        jumped
    }
}

#[cfg(all(test, not(any(posix_minimal, wasm_browser))))]
mod tests {
    use std::{
        cell::Cell,
        future::{Ready, ready},
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use n0_future::task::{self, AbortOnDropHandle};
    use n0_watcher::Watcher as _;

    use super::*;

    /// A system that has the state that the test gives it.
    #[derive(Clone)]
    struct System {
        state: Arc<Mutex<State>>,
        reads: Arc<AtomicUsize>,
    }

    impl System {
        fn new() -> Self {
            System {
                state: Arc::new(Mutex::new(State::fake())),
                reads: Arc::default(),
            }
        }

        fn read(&self) -> Ready<State> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            ready(self.state.lock().expect("poisoned").clone())
        }

        fn reads(&self) -> usize {
            self.reads.load(Ordering::Relaxed)
        }

        fn lose_v6(&self) {
            self.state.lock().expect("poisoned").have_v6 = false;
        }
    }

    /// An actor that runs and watches a [`System`]. Its messages come from the test only.
    struct Running {
        published: n0_watcher::Direct<State>,
        messages: mpsc::Sender<NetworkMessage>,
        start: Instant,
        _actor: AbortOnDropHandle<()>,
    }

    impl Running {
        async fn on(system: &System) -> Self {
            let mut messages = None;
            let monitor = |sender| {
                messages = Some(sender);
                let (unread, _) = mpsc::channel(1);
                RouteMonitor::new(unread)
            };
            let actor = Actor::start(monitor, ready(State::fake()))
                .await
                .expect("the monitor starts");
            let system = system.clone();
            Running {
                published: actor.state().watch(),
                messages: messages.expect("the monitor got its channel"),
                start: Instant::now(),
                _actor: AbortOnDropHandle::new(task::spawn(actor.run_with(move || system.read()))),
            }
        }

        async fn message(&self) {
            let sent = self.messages.send(NetworkMessage::Change).await;
            assert!(sent.is_ok(), "the actor runs");
        }

        /// The next state that the actor publishes, and when, from the start of the actor.
        async fn next(&mut self) -> (State, Duration) {
            let state = time::timeout(POLL_INTERVAL * 5, self.published.updated())
                .await
                .expect("no state in 5 ticks")
                .expect("the actor runs");
            (state, self.start.elapsed())
        }
    }

    /// The monitor starts before the state is read. A test of each system shows what it tells.
    #[tokio::test]
    async fn the_monitor_starts_before_the_state_is_read() {
        let listens = Cell::new(false);
        let monitor = |sender| {
            listens.set(true);
            RouteMonitor::new(sender)
        };
        let read = async {
            assert!(
                listens.get(),
                "the state is read before the monitor listens"
            );
            State::fake()
        };

        let actor = Actor::start(monitor, read).await;

        assert!(actor.is_ok(), "the monitor starts");
    }

    #[tokio::test(start_paused = true)]
    async fn a_change_with_no_message_is_published_at_the_next_tick() {
        let system = System::new();
        let mut actor = Running::on(&system).await;
        system.lose_v6();

        let (state, at) = actor.next().await;

        assert!(!state.have_v6, "the state of the system");
        assert_eq!(at, POLL_INTERVAL, "when the state is published");
    }

    #[tokio::test(start_paused = true)]
    async fn an_equal_state_at_a_tick_is_not_published() {
        let system = System::new();
        let mut actor = Running::on(&system).await;

        let ticks = POLL_INTERVAL * 3 + DEBOUNCE;
        let published = time::timeout(ticks, actor.published.updated()).await;

        assert!(published.is_err(), "an equal state is published");
        assert_eq!(system.reads(), 3, "reads in 3 ticks");
    }

    /// The state shows the change 100 ms after its message, and the tick comes between the two.
    #[tokio::test(start_paused = true)]
    async fn a_tick_leaves_the_change_that_waits_to_the_debounce() {
        let system = System::new();
        let mut actor = Running::on(&system).await;
        let step = Duration::from_millis(50);
        time::sleep(POLL_INTERVAL - step).await;
        actor.message().await;
        time::sleep(step * 2).await;
        assert_eq!(system.reads(), 1, "the tick reads the state");
        system.lose_v6();

        let (state, at) = actor.next().await;

        assert!(!state.have_v6, "the state of the system");
        assert_eq!(
            at,
            POLL_INTERVAL - step + DEBOUNCE,
            "when the state is published"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn messages_with_no_pause_hold_the_state_back_one_tick_at_most() {
        let system = System::new();
        let mut actor = Running::on(&system).await;
        system.lose_v6();
        let messages = actor.messages.clone();
        let _sends = AbortOnDropHandle::new(task::spawn(async move {
            while messages.send(NetworkMessage::Change).await.is_ok() {
                time::sleep(DEBOUNCE / 2).await;
            }
        }));

        let (state, at) = actor.next().await;

        assert!(!state.have_v6, "the state of the system");
        assert_eq!(at, POLL_INTERVAL, "when the state is published");
    }

    /// The process stands still for almost 4 ticks, and the tick after the next one comes 100 ms later.
    #[tokio::test(start_paused = true)]
    async fn a_time_jump_is_noted_at_the_next_tick_and_the_note_stays() {
        let system = System::new();
        let mut actor = Running::on(&system).await;
        tokio::task::yield_now().await;
        let stop = POLL_INTERVAL * 4 - Duration::from_millis(100);
        tokio::time::advance(stop).await;

        let (state, at) = actor.next().await;
        let more = time::timeout(POLL_INTERVAL * 2, actor.published.updated()).await;

        assert!(state.last_unsuspend.is_some(), "the jump is noted");
        assert_eq!(at, stop, "when the state is published");
        assert!(more.is_err(), "a tick with no change publishes a state");
        assert_eq!(
            actor.published.get().last_unsuspend,
            state.last_unsuspend,
            "the note after 2 more ticks"
        );
        assert_eq!(
            system.reads(),
            3,
            "1 read for each tick, none for a missed one"
        );
    }
}
