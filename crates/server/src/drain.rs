//! A listener's graceful stop, like miekg/dns's `ShutdownContext` under
//! CoreDNS's `Server.Stop`: the receive and accept loops stop taking new
//! work, connections stop reading further queries, and what is in flight
//! (a UDP request waiting on an upstream, a TCP or DoT query being
//! answered, an HTTP request) finishes, up to a time limit.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};

use futures_util::task::AtomicWaker;
use tokio_util::task::TaskTracker;

/// Shared by a listener's loops and the tasks they start.
#[derive(Clone, Default)]
pub struct Drain {
    inner: Arc<Inner>,
    tracker: TaskTracker,
}

#[derive(Default)]
struct Inner {
    stopped: AtomicBool,
    /// The [`Stopping`] futures to wake on [`Drain::stop`].
    wakers: Mutex<Vec<Weak<AtomicWaker>>>,
}

impl Drain {
    /// Run `f` as a task of its own that a graceful stop waits for.
    pub fn spawn<F>(&self, f: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.tracker.spawn(f);
    }

    /// A future that resolves once the listener is stopping: take no more
    /// work. Polling it again is cheap (a receive loop polls it per packet).
    pub fn stopping(&self) -> Stopping {
        let waker = Arc::new(AtomicWaker::new());
        let mut all = self.inner.wakers.lock().unwrap();
        if all.len() == all.capacity() {
            // forget those of connections that ended
            all.retain(|w| w.strong_count() > 0);
        }
        all.push(Arc::downgrade(&waker));
        Stopping {
            inner: self.inner.clone(),
            waker,
        }
    }

    /// Whether the listener is stopping.
    pub fn is_stopping(&self) -> bool {
        self.inner.stopped.load(Ordering::SeqCst)
    }

    /// Stop taking new work.
    pub fn stop(&self) {
        self.inner.stopped.store(true, Ordering::SeqCst);
        let all = std::mem::take(&mut *self.inner.wakers.lock().unwrap());
        for w in all.iter().filter_map(Weak::upgrade) {
            w.wake();
        }
        self.tracker.close();
    }

    /// After [`Self::stop`]: wait until `deadline` for the work in flight;
    /// false if some was still running then.
    pub async fn wait_until(&self, deadline: tokio::time::Instant) -> bool {
        tokio::time::timeout_at(deadline, self.tracker.wait()).await.is_ok()
    }
}

/// See [`Drain::stopping`].
pub struct Stopping {
    inner: Arc<Inner>,
    waker: Arc<AtomicWaker>,
}

impl Future for Stopping {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.inner.stopped.load(Ordering::SeqCst) {
            return Poll::Ready(());
        }
        self.waker.register(cx.waker());
        if self.inner.stopped.load(Ordering::SeqCst) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    async fn drain(d: &Drain, limit: Duration) -> bool {
        d.stop();
        d.wait_until(tokio::time::Instant::now() + limit).await
    }

    #[tokio::test]
    async fn waits_for_work_in_flight_up_to_the_limit() {
        let d = Drain::default();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        d.spawn(async move {
            let _ = rx.await;
        });
        let watcher = tokio::spawn(d.stopping());
        let waiting = {
            let d = d.clone();
            tokio::spawn(async move { drain(&d, Duration::from_secs(30)).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        watcher.await.unwrap();
        assert!(d.is_stopping());
        assert!(!waiting.is_finished());
        tx.send(()).unwrap();
        assert!(waiting.await.unwrap());
        // after the stop, at once
        d.stopping().await;

        // work that doesn't finish: the limit
        let d = Drain::default();
        d.spawn(std::future::pending());
        let start = tokio::time::Instant::now();
        assert!(!drain(&d, Duration::from_millis(100)).await);
        assert!(start.elapsed() >= Duration::from_millis(100));
    }

    #[test]
    fn forgets_wakers_of_dropped_futures() {
        let d = Drain::default();
        for _ in 0..1000 {
            drop(d.stopping());
        }
        let _kept = d.stopping();
        assert!(d.inner.wakers.lock().unwrap().len() < 100);
    }
}
