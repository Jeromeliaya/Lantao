//! Bounded, cancellation-safe address racing shared by client carriers.
use anyhow::{ensure, Result};
use std::{
    collections::{HashSet, VecDeque},
    future::{poll_fn, Future},
    net::SocketAddr,
    pin::Pin,
    task::Poll,
    time::Duration,
};
use tokio::time::{sleep_until, Instant};

const MAX_CONNECT_ATTEMPTS: usize = 4;
const CONNECT_STAGGER: Duration = Duration::from_millis(250);
const CONNECT_DEADLINE: Duration = Duration::from_secs(10);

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

pub(crate) async fn race<T, F, Fut>(addresses: &[SocketAddr], dial: F) -> Result<T>
where
    T: Send,
    F: Fn(SocketAddr) -> Fut + Send,
    Fut: Future<Output = Result<T>> + Send,
{
    race_with_timing(addresses, CONNECT_STAGGER, CONNECT_DEADLINE, dial).await
}

async fn race_with_timing<T, F, Fut>(
    addresses: &[SocketAddr],
    stagger: Duration,
    timeout: Duration,
    dial: F,
) -> Result<T>
where
    T: Send,
    F: Fn(SocketAddr) -> Fut + Send,
    Fut: Future<Output = Result<T>> + Send,
{
    let addresses = interleave(addresses);
    ensure!(!addresses.is_empty(), "no server addresses available");
    let deadline = Instant::now() + timeout;
    let mut next_at = Instant::now();
    let mut next = 0;
    // Futures borrow the transport directly: no detached dial tasks, and dropping
    // the race drops every losing TCP socket / in-progress QUIC handshake.
    let mut attempts: Vec<Pin<Box<Fut>>> = Vec::new();
    let mut last_error = None;
    loop {
        tokio::select! {
            biased;
            result = poll_fn(|cx| {
                for i in 0..attempts.len() {
                    if let Poll::Ready(result) = attempts[i].as_mut().poll(cx) {
                        drop(attempts.swap_remove(i));
                        return Poll::Ready(result);
                    }
                }
                Poll::Pending
            }), if !attempts.is_empty() => {
                match result {
                    Ok(connection) => return Ok(connection),
                    Err(error) => last_error = Some(error),
                }
                if attempts.is_empty() && next == addresses.len() {
                    return Err(last_error.expect("a completed attempt returned an error"));
                }
                // A refused/unavailable address need not delay another attempt.
                next_at = Instant::now();
            }
            _ = sleep_until(next_at), if next < addresses.len() && attempts.len() < MAX_CONNECT_ATTEMPTS => {
                attempts.push(Box::pin(dial(addresses[next])));
                next += 1;
                next_at = Instant::now() + stagger;
            }
            _ = sleep_until(deadline) => {
                return Err(last_error
                    .map(|error| error.context("server connect timeout"))
                    .unwrap_or_else(|| anyhow::anyhow!("server connect timeout")));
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
    async fn stalled_first_address_does_not_block_success_and_losers_are_dropped() {
        let addresses = ["[::1]:1".parse().unwrap(), "127.0.0.1:2".parse().unwrap()];
        let active = Arc::new(AtomicUsize::new(0));
        let result = race_with_timing(
            &addresses,
            Duration::from_millis(5),
            Duration::from_secs(1),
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

    #[tokio::test]
    async fn total_deadline_caps_concurrency_and_reclaims_all_attempts() {
        let addresses: Vec<_> = (1..20)
            .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
            .collect();
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let result = race_with_timing(
            &addresses,
            Duration::from_millis(1),
            Duration::from_millis(50),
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

    #[tokio::test]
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
}
