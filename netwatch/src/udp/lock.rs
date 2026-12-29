//! The lock of a socket, for polls that do not block.

use std::{
    sync::{
        RwLock, RwLockReadGuard, TryLockError,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

/// A value that polls read, and that only [`Self::change`] writes.
///
/// A poll that finds the lock taken gets its wake from the change that is under way, and from nothing else. So it
/// waits only while there is one.
#[derive(Debug)]
pub(super) struct ChangeLock<T> {
    value: RwLock<T>,
    /// The changes that are under way: each one counts from before it waits for the lock until the lock is free.
    changes: AtomicUsize,
}

impl<T> ChangeLock<T> {
    pub(super) fn new(value: T) -> Self {
        Self {
            value: RwLock::new(value),
            changes: AtomicUsize::new(0),
        }
    }

    /// Runs `change` with the lock, and then `wake` with its result when the lock is free.
    ///
    /// `wake` wakes the tasks that [`Self::poll_read`] registered, whatever the change did.
    pub(super) fn change<R>(&self, change: impl FnOnce(&mut T) -> R, wake: impl FnOnce(&R)) -> R {
        self.changes.fetch_add(1, Ordering::SeqCst);
        let mut value = self.value.write().unwrap_or_else(|e| e.into_inner());
        let changed = change(&mut value);
        drop(value);
        // Before the wake: a task that counts this change after it would wait for a wake that does not come.
        self.changes.fetch_sub(1, Ordering::SeqCst);
        wake(&changed);
        changed
    }

    /// The value, for a caller that can block until a change is over.
    pub(super) fn read(&self) -> RwLockReadGuard<'_, T> {
        self.value.read().unwrap()
    }

    /// The value, if the lock is free now.
    pub(super) fn try_read(&self) -> Option<RwLockReadGuard<'_, T>> {
        match self.value.try_read() {
            Ok(value) => Some(value),
            Err(TryLockError::WouldBlock) => None,
            Err(TryLockError::Poisoned(e)) => panic!("socket lock poisoned: {e}"),
        }
    }

    /// Polls for the value. A task that waits is registered with `register`, for the wake of the change.
    ///
    /// With no change under way, a poll that finds the lock taken does not wait for a wake. It keeps its thread, with a
    /// yield in each turn, until the readers that are at the lock have run.
    pub(super) fn poll_read(
        &self,
        register: impl Fn(&Waker),
        cx: &Context<'_>,
    ) -> Poll<RwLockReadGuard<'_, T>> {
        loop {
            if let Some(value) = self.try_read() {
                return Poll::Ready(value);
            }
            register(cx.waker());
            if self.changes.load(Ordering::SeqCst) > 0 {
                return Poll::Pending;
            }
            // No wake comes, and none is needed. The change ended before the register, or readers queue for the lock:
            // on some systems it looks taken until the queue is served, and the threads of the queue do that alone.
            std::thread::yield_now();
        }
    }

    pub(super) fn get_mut(&mut self) -> &mut T {
        self.value.get_mut().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::mpsc, thread, time::Duration};

    use super::*;

    fn poll(lock: &ChangeLock<()>) -> Poll<()> {
        lock.poll_read(|_| {}, &Context::from_waker(Waker::noop()))
            .map(drop)
    }

    /// The lock looks taken, and no change is under way. A poll that waits then gets no wake, so it looks again until
    /// the lock is free.
    #[test]
    fn test_a_poll_waits_only_for_a_change() {
        let lock = &ChangeLock::new(());
        let (taken, is_taken) = mpsc::channel();
        thread::scope(|scope| {
            scope.spawn(move || {
                let value = lock.value.write().unwrap();
                taken.send(()).unwrap();
                thread::sleep(Duration::from_millis(50));
                drop(value);
            });
            is_taken.recv().unwrap();
            assert!(poll(lock).is_ready(), "the poll waits for no change");
        });
    }

    /// A change counts from the time when it waits for the lock. So a poll does not look again and again until the
    /// readers before that change are done.
    #[test]
    fn test_a_poll_ends_while_a_change_waits_for_the_lock() {
        let lock = &ChangeLock::new(());
        let (held, is_held) = mpsc::channel();
        let (polled, is_polled) = mpsc::channel();
        thread::scope(|scope| {
            let reader = scope.spawn(move || {
                let value = lock.value.read().unwrap();
                held.send(()).unwrap();
                let has_ended = is_polled.recv_timeout(Duration::from_millis(500)).is_ok();
                drop(value);
                has_ended
            });
            is_held.recv().unwrap();
            scope.spawn(|| lock.change(|()| (), |()| ()));
            while lock.try_read().is_some() && !reader.is_finished() {
                thread::yield_now();
            }

            let _ = poll(lock);
            let _ = polled.send(());

            assert!(reader.join().unwrap(), "the poll ends after the reader");
        });
    }

    /// A task that is woken by a change polls at once. It does not count that change, and it finds the lock free.
    #[test]
    fn test_a_change_is_over_at_its_wake() {
        let lock = ChangeLock::new(());
        lock.change(
            |()| assert!(poll(&lock).is_pending(), "a change is under way"),
            |()| {
                assert!(lock.try_read().is_some(), "the lock is free");
                assert_eq!(lock.changes.load(Ordering::SeqCst), 0, "changes under way");
            },
        );
    }
}
