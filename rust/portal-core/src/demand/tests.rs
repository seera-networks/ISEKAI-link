//! The keeper, against a dial that does what it is told. Time is virtual, so
//! the waits are exact and cost nothing.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use super::*;

const IDLE_FOR: Duration = Duration::from_secs(300);

/// How the next dials go; one that is not listed succeeds at once.
#[derive(Clone, Default)]
struct World {
    dials: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
    script: Arc<Mutex<VecDeque<Result<(), Failure>>>>,
    /// How long a dial takes, and how long a close does.
    dial_takes: Duration,
    close_takes: Duration,
    /// Cancelled to lose the connection that is up.
    lost: Arc<Mutex<CancellationToken>>,
}

impl World {
    fn failing(failures: impl IntoIterator<Item = Failure>) -> Self {
        let world = Self::default();
        world
            .script
            .lock()
            .unwrap()
            .extend(failures.into_iter().map(Err));
        world
    }

    fn start(&self) -> (OnDemand<usize>, CancellationToken) {
        let shutdown = CancellationToken::new();
        let demand = OnDemand::start(Dialer(self.clone()), IDLE_FOR, shutdown.clone());
        (demand, shutdown)
    }

    fn dials(&self) -> usize {
        self.dials.load(SeqCst)
    }

    fn closed(&self) -> usize {
        self.closed.load(SeqCst)
    }

    fn lose_the_connection(&self) {
        self.lost.lock().unwrap().cancel();
    }
}

struct Dialer(World);

/// Its handle is which dial made it.
struct Up {
    world: World,
    nth: usize,
    lost: CancellationToken,
}

impl Dial for Dialer {
    type Link = Up;

    async fn dial(&mut self) -> Result<Up, Failure> {
        let nth = self.0.dials.fetch_add(1, SeqCst) + 1;
        tokio::time::sleep(self.0.dial_takes).await;
        let next = self.0.script.lock().unwrap().pop_front();
        next.unwrap_or(Ok(()))?;
        let lost = CancellationToken::new();
        *self.0.lost.lock().unwrap() = lost.clone();
        Ok(Up {
            world: self.0.clone(),
            nth,
            lost,
        })
    }
}

impl Link for Up {
    type Handle = usize;

    fn handle(&self) -> usize {
        self.nth
    }

    async fn ended(&mut self) -> String {
        self.lost.cancelled().await;
        "gone".to_owned()
    }

    async fn close(self) {
        tokio::time::sleep(self.world.close_takes).await;
        self.world.closed.fetch_add(1, SeqCst);
    }
}

fn transient() -> Failure {
    Failure::Transient("not running".to_owned())
}

async fn after(wait: Duration) {
    tokio::time::sleep(wait).await;
}

#[tokio::test(start_paused = true)]
async fn nothing_is_dialed_until_something_asks() {
    let world = World::default();
    let (demand, _shutdown) = world.start();
    after(IDLE_FOR * 2).await;
    assert_eq!(world.dials(), 0);
    assert_eq!(*demand.state().borrow(), State::Idle);

    let lease = demand.lease().await.unwrap();
    assert_eq!((*lease, world.dials()), (1, 1));
    assert_eq!(*demand.state().borrow(), State::Connected);
}

#[tokio::test(start_paused = true)]
async fn everyone_who_asks_shares_one_connection() {
    let world = World {
        dial_takes: Duration::from_secs(2),
        ..World::default()
    };
    let (demand, _shutdown) = world.start();
    // Two while it is being made, and one after.
    let (a, b) = tokio::join!(demand.lease(), demand.lease());
    let c = demand.lease().await;
    assert_eq!((*a.unwrap(), *b.unwrap(), *c.unwrap()), (1, 1, 1));
    assert_eq!(world.dials(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_connection_nothing_uses_is_closed() {
    let world = World::default();
    let (demand, _shutdown) = world.start();
    let first = demand.lease().await.unwrap();
    let second = demand.lease().await.unwrap();

    // One still held keeps it, however long.
    drop(first);
    after(IDLE_FOR * 3).await;
    assert_eq!(world.closed(), 0);

    // Counted from when the last one went.
    drop(second);
    after(IDLE_FOR - Duration::from_secs(1)).await;
    assert_eq!(world.closed(), 0);
    after(Duration::from_secs(2)).await;
    assert_eq!(world.closed(), 1);
    assert_eq!(*demand.state().borrow(), State::Idle);

    // And the next one asking gets a new one at once: this was no failure.
    assert_eq!(*demand.lease().await.unwrap(), 2);
}

#[tokio::test(start_paused = true)]
async fn using_it_again_starts_the_wait_over() {
    let world = World::default();
    let (demand, _shutdown) = world.start();
    for _ in 0..5 {
        drop(demand.lease().await.unwrap());
        after(IDLE_FOR - Duration::from_secs(1)).await;
    }
    assert_eq!((world.dials(), world.closed()), (1, 0));
}

/// "Never" is said with a number too large for a clock.
#[tokio::test(start_paused = true)]
async fn an_idle_time_past_the_end_of_the_clock_is_never() {
    let world = World::default();
    let shutdown = CancellationToken::new();
    let demand = OnDemand::start(Dialer(world.clone()), Duration::MAX, shutdown.clone());
    drop(demand.lease().await.unwrap());
    after(IDLE_FOR * 100).await;
    assert_eq!(*demand.lease().await.unwrap(), 1);
    assert_eq!(world.closed(), 0);
}

/// An application that gave up before the connection was made is not using it.
#[tokio::test(start_paused = true)]
async fn whoever_stopped_waiting_does_not_hold_it() {
    let world = World {
        dial_takes: Duration::from_secs(10),
        ..World::default()
    };
    let (demand, _shutdown) = world.start();
    let gave_up = tokio::time::timeout(Duration::from_secs(1), demand.lease()).await;
    assert!(gave_up.is_err());
    after(Duration::from_secs(10) + IDLE_FOR).await;
    assert_eq!((world.dials(), world.closed()), (1, 1));
}

#[tokio::test(start_paused = true)]
async fn a_failure_is_waited_out_and_asking_meanwhile_is_refused_at_once() {
    let world = World::failing([(); 6].map(|()| transient()));
    let (demand, _shutdown) = world.start();
    for (failures, wait) in [1, 2, 4, 8, 15, 15].into_iter().enumerate() {
        let refused = demand.lease().await.err().unwrap();
        assert_eq!(refused.to_string(), "not running");
        assert_eq!(world.dials(), failures + 1);

        // Just before the wait is over, no dial and no delay.
        after(Duration::from_secs(wait) - Duration::from_millis(10)).await;
        let asked = Instant::now();
        assert!(demand.lease().await.is_err());
        assert_eq!(asked.elapsed(), Duration::ZERO);
        assert_eq!(world.dials(), failures + 1);
        assert!(matches!(*demand.state().borrow(), State::Waiting { .. }));
        after(Duration::from_millis(20)).await;
    }
    // It works in the end, and that ends the count.
    let lease = demand.lease().await.unwrap();
    after(SETTLED).await;
    world.lose_the_connection();
    drop(lease);
    world.script.lock().unwrap().push_back(Err(transient()));
    after(Duration::from_millis(1)).await;
    assert!(demand.lease().await.is_err());
    after(Duration::from_millis(1_001)).await;
    assert!(demand.lease().await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn everyone_waiting_for_a_dial_hears_that_it_failed() {
    let world = World {
        dial_takes: Duration::from_secs(1),
        ..World::failing([transient()])
    };
    let (demand, _shutdown) = world.start();
    let (a, b) = tokio::join!(demand.lease(), demand.lease());
    assert!(a.is_err() && b.is_err());
    assert_eq!(world.dials(), 1);
}

#[tokio::test(start_paused = true)]
async fn what_needs_a_person_is_said_and_asked_again_a_minute_later() {
    let world = World::failing([Failure::NeedsAction("sign in again".to_owned())]);
    let (demand, _shutdown) = world.start();
    assert!(demand.lease().await.is_err());
    assert!(matches!(
        &*demand.state().borrow(),
        State::NeedsAction { why, .. } if why == "sign in again"
    ));
    after(ACTION_RETRY - Duration::from_secs(1)).await;
    assert!(demand.lease().await.is_err());
    assert_eq!(world.dials(), 1);
    after(Duration::from_secs(2)).await;
    assert!(demand.lease().await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_lost_connection_is_replaced_when_something_asks() {
    let world = World::default();
    let (demand, _shutdown) = world.start();
    let old = demand.lease().await.unwrap();
    after(SETTLED).await;
    world.lose_the_connection();
    after(Duration::from_millis(1)).await;
    // Closed though a lease is still out, and nobody dials for no reason.
    assert_eq!((world.dials(), world.closed()), (1, 1));
    assert_eq!(*demand.lease().await.unwrap(), 2);
    drop(old);
}

/// A server that takes a connection and drops it is not dialed as fast as an
/// application can retry.
#[tokio::test(start_paused = true)]
async fn a_connection_lost_at_once_counts_as_a_failure() {
    let world = World::default();
    let (demand, _shutdown) = world.start();
    for (dials, wait) in [(1, 1), (2, 2), (3, 4)] {
        let _lease = demand.lease().await.unwrap();
        world.lose_the_connection();
        after(Duration::from_millis(1)).await;
        assert!(demand.lease().await.is_err());
        assert_eq!(world.dials(), dials);
        after(Duration::from_secs(wait)).await;
    }
    assert!(demand.lease().await.is_ok());
}

/// A close can take seconds, and the next connection does not wait for it.
#[tokio::test(start_paused = true)]
async fn the_next_connection_does_not_wait_for_the_last_ones_close() {
    let world = World {
        close_takes: Duration::from_secs(5),
        ..World::default()
    };
    let (demand, shutdown) = world.start();
    drop(demand.lease().await.unwrap());
    after(IDLE_FOR + Duration::from_millis(1)).await;
    let asked = Instant::now();
    assert_eq!(*demand.lease().await.unwrap(), 2);
    assert_eq!(asked.elapsed(), Duration::ZERO);
    assert_eq!(world.closed(), 0);

    // Stopping waits for both.
    shutdown.cancel();
    demand.stopped().await;
    assert_eq!(world.closed(), 2);
}

#[tokio::test(start_paused = true)]
async fn stopping_refuses_whoever_asks_and_closes_what_a_dial_brings() {
    let world = World {
        dial_takes: Duration::from_secs(2),
        ..World::default()
    };
    let (demand, shutdown) = world.start();
    let waiting = tokio::spawn({
        let demand = demand.clone();
        async move { demand.lease().await.err() }
    });
    after(Duration::from_secs(1)).await;
    shutdown.cancel();
    demand.stopped().await;
    assert!(waiting.await.unwrap().is_some());
    assert!(demand.lease().await.is_err());
    assert_eq!((world.dials(), world.closed()), (1, 1));
}
