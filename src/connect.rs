//! Bounded, cancellation-safe address racing shared by client carriers.
use anyhow::{ensure, Result};
use std::{
    collections::{HashSet, VecDeque},
    future::{poll_fn, Future},
    net::SocketAddr,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::Poll,
    time::Duration,
};
use tokio::time::{sleep_until, Instant};

const MAX_CONNECT_ATTEMPTS: usize = 4;
const CONNECT_STAGGER: Duration = Duration::from_millis(250);
const CONNECT_DEADLINE: Duration = Duration::from_secs(10);
// A hung address must release a slot before the overall race expires. This
// covers the full TCP/TLS attempt as well as a QUIC handshake.
const CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(4);

fn interleave(addresses: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let (mut v4, mut v6) = (VecDeque::new(), VecDeque::new());
    for &address in addresses {
        if seen.insert(address) {
            if address.is_ipv6() {
                v6.push_back(address);
            } else {
                v4.push_back(address);
            }
        }
    }
    let mut v6_first = addresses.first().is_some_and(SocketAddr::is_ipv6);
    let mut ordered = Vec::with_capacity(seen.len());
    while !v4.is_empty() || !v6.is_empty() {
        let address = if v6_first {
            v6.pop_front().or_else(|| v4.pop_front())
        } else {
            v4.pop_front().or_else(|| v6.pop_front())
        };
        ordered.extend(address);
        v6_first = !v6_first;
    }
    ordered
}

/// Cumulative address-race diagnostics. Fields are read by the transport
/// status snapshot; none of them affect race behaviour.
#[derive(Default)]
pub(crate) struct RaceCounters {
    pub(crate) races: AtomicU64,
    pub(crate) races_timed_out: AtomicU64,
    pub(crate) attempts: AtomicU64,
    pub(crate) attempt_timeouts: AtomicU64,
    pub(crate) attempts_evicted: AtomicU64,
}

impl RaceCounters {
    fn add(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
pub(crate) async fn race<T, F, Fut>(addresses: &[SocketAddr], dial: F) -> Result<T>
where
    T: Send,
    F: Fn(SocketAddr) -> Fut + Send,
    Fut: Future<Output = Result<T>> + Send,
{
    race_with_timing(addresses, CONNECT_STAGGER, CONNECT_DEADLINE, None, dial).await
}

pub(crate) async fn race_counted<T, F, Fut>(
    addresses: &[SocketAddr],
    counters: &RaceCounters,
    dial: F,
) -> Result<T>
where
    T: Send,
    F: Fn(SocketAddr) -> Fut + Send,
    Fut: Future<Output = Result<T>> + Send,
{
    race_with_timing(
        addresses,
        CONNECT_STAGGER,
        CONNECT_DEADLINE,
        Some(counters),
        dial,
    )
    .await
}

async fn race_with_timing<T, F, Fut>(
    addresses: &[SocketAddr],
    stagger: Duration,
    timeout: Duration,
    counters: Option<&RaceCounters>,
    dial: F,
) -> Result<T>
where
    T: Send,
    F: Fn(SocketAddr) -> Fut + Send,
    Fut: Future<Output = Result<T>> + Send,
{
    if let Some(counters) = counters {
        RaceCounters::add(&counters.races);
    }
    if let [address] = addresses {
        // Bare IPs and single DNS answers need only the overall deadline.
        // Keep the dial boxed so a large handshake future stays off the stack.
        if let Some(counters) = counters {
            RaceCounters::add(&counters.attempts);
        }
        let deadline = Instant::now() + timeout;
        return tokio::time::timeout_at(deadline, Box::pin(dial(*address)))
            .await
            .map_err(|_| {
                if let Some(counters) = counters {
                    RaceCounters::add(&counters.attempt_timeouts);
                    RaceCounters::add(&counters.races_timed_out);
                }
                anyhow::anyhow!("server connect timeout")
            })?;
    }
    let addresses = interleave(addresses);
    ensure!(!addresses.is_empty(), "no server addresses available");
    let deadline = Instant::now() + timeout;
    let mut next_at = Instant::now();
    let mut next = 0;
    // Futures borrow the transport directly: no detached dial tasks, and dropping
    // the race drops every losing TCP socket / in-progress QUIC handshake.
    let mut attempts: VecDeque<(SocketAddr, Pin<Box<tokio::time::Timeout<Fut>>>)> = VecDeque::new();
    let mut last_error = None;
    let mut last_timed_out = false;
    loop {
        // Start a due attempt synchronously instead of waking through a
        // zero-delay sleep_until(now) branch: on Windows that timer can wait
        // for the next system tick (~15 ms), delaying the first dial.
        if next < addresses.len() && Instant::now() >= next_at {
            let address = addresses[next];
            let attempt_deadline = (Instant::now() + CONNECT_ATTEMPT_TIMEOUT).min(deadline);
            // A full set of stalled dials must not starve later addresses.
            // Only retire the oldest when a replacement is ready to start.
            // The final set keeps the entire remaining deadline.
            if attempts.len() == MAX_CONNECT_ATTEMPTS {
                // Dropping the popped entry cancels the oldest stalled dial.
                attempts.pop_front();
                if let Some(counters) = counters {
                    RaceCounters::add(&counters.attempts_evicted);
                }
            }
            if let Some(counters) = counters {
                RaceCounters::add(&counters.attempts);
            }
            attempts.push_back((
                address,
                Box::pin(tokio::time::timeout_at(attempt_deadline, dial(address))),
            ));
            next += 1;
            next_at = Instant::now() + stagger;
            continue;
        }
        tokio::select! {
            biased;
            result = poll_fn(|cx| {
                for (i, (_, attempt)) in attempts.iter_mut().enumerate() {
                    if let Poll::Ready(result) = attempt.as_mut().poll(cx) {
                        let (address, attempt) =
                            attempts.remove(i).expect("polled attempt index");
                        drop(attempt);
                        return Poll::Ready(match result {
                            Ok(connection) => {
                                last_timed_out = false;
                                connection
                            }
                            Err(_elapsed) => {
                                last_timed_out = true;
                                if let Some(counters) = counters {
                                    RaceCounters::add(&counters.attempt_timeouts);
                                }
                                Err(anyhow::anyhow!(
                                    "server connect attempt timeout at {address}"
                                ))
                            }
                        });
                    }
                }
                Poll::Pending
            }), if !attempts.is_empty() => {
                match result {
                    Ok(connection) => return Ok(connection),
                    Err(error) => last_error = Some(error),
                }
                if attempts.is_empty() && next == addresses.len() {
                    if last_timed_out {
                        if let Some(counters) = counters {
                            RaceCounters::add(&counters.races_timed_out);
                        }
                    }
                    return Err(last_error.expect("a completed attempt returned an error"));
                }
                // A refused/unavailable address need not delay another attempt.
                next_at = Instant::now();
            }
            _ = sleep_until(deadline) => {
                if let Some(counters) = counters {
                    RaceCounters::add(&counters.races_timed_out);
                }
                return Err(last_error
                    .map(|error| error.context("server connect timeout"))
                    .unwrap_or_else(|| anyhow::anyhow!("server connect timeout")));
            }
            _ = sleep_until(next_at), if next < addresses.len() => {
                let address = addresses[next];
                let attempt_deadline = (Instant::now() + CONNECT_ATTEMPT_TIMEOUT).min(deadline);
                // A full set of stalled dials must not starve later addresses.
                // Only retire the oldest when a replacement is ready to start.
                // The final set keeps the entire remaining deadline.
                if attempts.len() == MAX_CONNECT_ATTEMPTS {
                    // Dropping the popped entry cancels the oldest stalled dial.
                    attempts.pop_front();
                    if let Some(counters) = counters {
                        RaceCounters::add(&counters.attempts_evicted);
                    }
                }
                if let Some(counters) = counters {
                    RaceCounters::add(&counters.attempts);
                }
                attempts.push_back((
                    address,
                    Box::pin(tokio::time::timeout_at(attempt_deadline, dial(address))),
                ));
                next += 1;
                next_at = Instant::now() + stagger;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    struct Active(Arc<AtomicUsize>);
    impl Drop for Active {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn interleaves_families_and_deduplicates_without_reordering_each_family() {
        let parse = |s: &str| s.parse::<SocketAddr>().unwrap();
        let addresses = [
            parse("[::1]:1"),
            parse("[::1]:2"),
            parse("127.0.0.1:3"),
            parse("[::1]:1"),
            parse("127.0.0.1:4"),
        ];
        assert_eq!(
            interleave(&addresses),
            [addresses[0], addresses[2], addresses[1], addresses[4]]
        );
    }

    #[tokio::test]
    async fn single_address_dials_on_first_poll_and_preserves_errors() {
        let addresses = ["[::1]:1".parse().unwrap()];
        tokio::select! {
            biased;
            result = race(&addresses, |addr| std::future::ready(Ok(addr))) => {
                assert_eq!(result.unwrap(), addresses[0]);
            }
            () = std::future::ready(()) => panic!("single dial waited for a scheduling tick"),
        }
        let error = race(&addresses, |_| async {
            Err::<(), _>(anyhow::anyhow!("refused").context("dial failed"))
        })
        .await
        .unwrap_err();
        assert_eq!(format!("{error:#}"), "dial failed: refused");
    }

    #[tokio::test(start_paused = true)]
    async fn single_address_releases_pending_dial_on_cancellation_and_timeout() {
        let addresses = ["127.0.0.1:1".parse().unwrap()];
        let active = Arc::new(AtomicUsize::new(0));
        let dial = |_| async {
            active.fetch_add(1, Ordering::SeqCst);
            let _guard = Active(active.clone());
            std::future::pending::<Result<()>>().await
        };
        {
            let mut pending = std::pin::pin!(race(&addresses, dial));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(pending.as_mut().poll(&mut cx).is_pending());
            assert_eq!(active.load(Ordering::SeqCst), 1);
        }
        assert_eq!(active.load(Ordering::SeqCst), 0);
        let error = race_with_timing(
            &addresses,
            CONNECT_STAGGER,
            Duration::from_millis(5),
            None,
            dial,
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "server connect timeout");
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_first_address_does_not_block_success_and_losers_are_dropped() {
        let addresses = ["[::1]:1".parse().unwrap(), "127.0.0.1:2".parse().unwrap()];
        let active = Arc::new(AtomicUsize::new(0));
        let result = race_with_timing(
            &addresses,
            Duration::from_millis(5),
            Duration::from_secs(1),
            None,
            |address| {
                let active = active.clone();
                async move {
                    active.fetch_add(1, Ordering::SeqCst);
                    let _guard = Active(active);
                    if address.is_ipv6() {
                        std::future::pending::<()>().await;
                    }
                    Ok(address)
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(result, addresses[1]);
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn reachable_fifth_address_replaces_the_oldest_stalled_dial() {
        let addresses: Vec<_> = (1..=5)
            .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
            .collect();
        let active = Arc::new(AtomicUsize::new(0));
        let result = race_with_timing(
            &addresses,
            Duration::from_millis(5),
            Duration::from_secs(1),
            None,
            |address| {
                let active = active.clone();
                async move {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    let _guard = Active(active);
                    if address.port() != 5 {
                        std::future::pending::<()>().await;
                    }
                    assert_eq!(now, MAX_CONNECT_ATTEMPTS);
                    Ok(address)
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(result, addresses[4]);
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_first_dial_can_still_win_when_no_addresses_remain() {
        let addresses: Vec<_> = (1..=4)
            .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
            .collect();
        let result = race_with_timing(
            &addresses,
            Duration::from_millis(2),
            Duration::from_secs(1),
            None,
            |address| async move {
                if address.port() == 1 {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    Ok(address)
                } else {
                    std::future::pending().await
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(result, addresses[0]);
    }

    #[tokio::test(start_paused = true)]
    async fn total_deadline_caps_concurrency_and_reclaims_all_attempts() {
        let addresses: Vec<_> = (1..20)
            .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
            .collect();
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let result = race_with_timing(
            &addresses,
            // Fill all four slots without depending on sub-15 ms Windows
            // timer precision or concurrent tests' scheduler load.
            Duration::ZERO,
            Duration::from_millis(50),
            None,
            |_| {
                let (active, peak) = (active.clone(), peak.clone());
                async move {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    let _guard = Active(active);
                    peak.fetch_max(now, Ordering::SeqCst);
                    std::future::pending::<Result<()>>().await
                }
            },
        )
        .await;
        assert!(result.is_err());
        assert_eq!(peak.load(Ordering::SeqCst), MAX_CONNECT_ATTEMPTS);
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn fifth_address_succeeds_when_first_four_stall() {
        let addresses: Vec<_> = (1..=5)
            .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
            .collect();
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let result = race_with_timing(
            &addresses,
            Duration::from_millis(1),
            Duration::from_secs(6),
            None,
            |address| {
                let (active, peak) = (active.clone(), peak.clone());
                async move {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    let _guard = Active(active);
                    peak.fetch_max(now, Ordering::SeqCst);
                    if address.port() < 5 {
                        std::future::pending::<()>().await;
                    }
                    Ok(address)
                }
            },
        )
        .await
        .expect("a usable fifth address must not be starved by four hung dials");
        assert_eq!(result, addresses[4]);
        assert!(peak.load(Ordering::SeqCst) <= MAX_CONNECT_ATTEMPTS);
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_race_drops_every_inflight_attempt() {
        let active = Arc::new(AtomicUsize::new(0));
        let addresses = [SocketAddr::from(([127, 0, 0, 1], 1))];
        let mut race = Box::pin(race(&addresses, |_| {
            let active = active.clone();
            async move {
                active.fetch_add(1, Ordering::SeqCst);
                let _guard = Active(active);
                std::future::pending::<Result<()>>().await
            }
        }));
        poll_fn(|cx| {
            assert!(race.as_mut().poll(cx).is_pending());
            if active.load(Ordering::SeqCst) > 0 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        assert_eq!(active.load(Ordering::SeqCst), 1);
        drop(race);
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn empty_and_failed_address_lists_return_errors() {
        assert!(race(&[], |_| async { Ok(()) }).await.is_err());
        let addresses = [
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
        ];
        let count = AtomicUsize::new(0);
        assert!(race(&addresses, |_| {
            count.fetch_add(1, Ordering::SeqCst);
            async { Err::<(), _>(anyhow::anyhow!("refused")) }
        })
        .await
        .is_err());
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn race_counters_record_attempts_timeouts_and_evictions() {
        let addresses = [
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
        ];
        let counters = RaceCounters::default();
        let winner = race_counted(&addresses, &counters, |address| async move {
            if address.port() == 1 {
                std::future::pending::<()>().await;
            }
            Ok(address)
        })
        .await
        .unwrap();
        assert_eq!(winner.port(), 2);
        assert_eq!(counters.races.load(Ordering::SeqCst), 1);
        assert_eq!(counters.races_timed_out.load(Ordering::SeqCst), 0);
        assert_eq!(counters.attempts.load(Ordering::SeqCst), 2);
        assert_eq!(counters.attempt_timeouts.load(Ordering::SeqCst), 0);
        assert_eq!(counters.attempts_evicted.load(Ordering::SeqCst), 0);

        let addresses: Vec<_> = (1..=5)
            .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
            .collect();
        let counters = RaceCounters::default();
        let error = race_with_timing(
            &addresses,
            Duration::from_millis(1),
            Duration::from_millis(500),
            Some(&counters),
            |_| async { std::future::pending::<Result<()>>().await },
        )
        .await
        .unwrap_err();
        assert!(error
            .to_string()
            .starts_with("server connect attempt timeout at "));
        assert_eq!(counters.races.load(Ordering::SeqCst), 1);
        assert_eq!(counters.races_timed_out.load(Ordering::SeqCst), 1);
        assert_eq!(counters.attempts.load(Ordering::SeqCst), 5);
        assert_eq!(counters.attempts_evicted.load(Ordering::SeqCst), 1);
        assert_eq!(counters.attempt_timeouts.load(Ordering::SeqCst), 4);
    }
}
