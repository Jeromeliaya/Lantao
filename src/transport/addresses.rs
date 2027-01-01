//! One server per client. Share each in-flight DNS lookup across all carriers.
use super::TransportCounters;
use crate::{connect::race_counted, MutexExt as _};
use anyhow::Result;
use std::{
    future::Future,
    net::SocketAddr,
    sync::{atomic::Ordering, Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::OnceCell;

const SERVER_RESOLVE_TTL: Duration = Duration::from_secs(30);

struct Entry {
    addresses: Arc<[SocketAddr]>,
    expires: Instant,
}

type LookupError = Arc<dyn std::error::Error + Send + Sync>;
type Lookup = OnceCell<Result<Entry, LookupError>>;

pub(super) struct AddressCache {
    current: Mutex<Option<Arc<Lookup>>>,
    counters: Arc<TransportCounters>,
}

impl Default for AddressCache {
    fn default() -> Self {
        Self::new(Arc::new(TransportCounters::default()))
    }
}

impl AddressCache {
    pub(super) fn new(counters: Arc<TransportCounters>) -> Self {
        Self {
            current: Mutex::new(None),
            counters,
        }
    }

    pub(super) async fn connect<T, F, Fut>(&self, server: &str, dial: F) -> Result<T>
    where
        T: Send,
        F: Fn(SocketAddr) -> Fut + Send + Sync,
        Fut: Future<Output = Result<T>> + Send,
    {
        // A literal address cannot change on refresh. Avoid both the cache and
        // a second identical dial when the first attempt fails.
        if let Ok(addr) = server.parse::<SocketAddr>() {
            return race_counted(&[addr], &self.counters.race, &dial).await;
        }
        let (addresses, cached) = self.lookup(None, super::resolve_all(server)).await?;
        match race_counted(&addresses, &self.counters.race, &dial).await {
            Err(error) if cached => {
                self.counters
                    .dns_refresh_after_failure
                    .fetch_add(1, Ordering::Relaxed);
                let (fresh, _) = self
                    .lookup(Some(&addresses), super::resolve_all(server))
                    .await?;
                race_counted(&fresh, &self.counters.race, &dial)
                    .await
                    .map_err(|_| error)
            }
            result => result,
        }
    }

    // A waiter joining a new lookup also receives a fresh answer. Only calls
    // that started with a completed cache entry may try an early refresh.
    async fn lookup(
        &self,
        failed: Option<&Arc<[SocketAddr]>>,
        resolve: impl Future<Output = Result<Vec<SocketAddr>>>,
    ) -> Result<(Arc<[SocketAddr]>, bool)> {
        let lookup = {
            let mut slot = self.current.lock_unpoisoned();
            if let Some(result) = slot.as_ref().and_then(|cell| cell.get()) {
                if let Ok(entry) = result {
                    // A late failure of an older generation must not invalidate
                    // the new one, even if both DNS answers have equal values.
                    if entry.expires > Instant::now()
                        && !failed.is_some_and(|old| Arc::ptr_eq(old, &entry.addresses))
                    {
                        self.counters.dns_cache_hits.fetch_add(1, Ordering::Relaxed);
                        return Ok((entry.addresses.clone(), true));
                    }
                }
                // Share errors with existing waiters only. A new call retries.
                *slot = None;
            }
            slot.get_or_insert_with(Arc::default).clone()
        };
        // Never hold the slot lock across DNS. If the initializer is cancelled,
        // OnceCell allows a waiting caller to take over.
        let result = lookup
            .get_or_init(|| async {
                self.counters.dns_lookups.fetch_add(1, Ordering::Relaxed);
                resolve
                    .await
                    .map(|addresses| Entry {
                        addresses: addresses.into(),
                        expires: Instant::now() + SERVER_RESOLVE_TTL,
                    })
                    .map_err(|error| LookupError::from(error.into_boxed_dyn_error()))
            })
            .await;
        match result {
            Ok(entry) => Ok((entry.addresses.clone(), false)),
            Err(error) => Err(error.clone().into()),
        }
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.current.lock_unpoisoned().is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::{pending, ready},
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Waker},
    };

    fn address(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    #[tokio::test]
    async fn server_addresses_are_cached_until_ttl_and_refreshable() -> Result<()> {
        let cache = AddressCache::default();
        let resolve = || super::super::resolve_all("localhost:443");
        let (first, cached) = cache.lookup(None, resolve()).await?;
        assert!(!first.is_empty() && !cached);
        let (second, cached) = cache.lookup(None, resolve()).await?;
        assert!(cached && Arc::ptr_eq(&first, &second));
        {
            let mut slot = cache.current.lock().unwrap();
            let cell = Arc::get_mut(slot.as_mut().unwrap()).unwrap();
            cell.get_mut().unwrap().as_mut().unwrap().expires = Instant::now();
        }
        let (expired, cached) = cache.lookup(None, resolve()).await?;
        assert!(!cached && !Arc::ptr_eq(&first, &expired));
        let (refreshed, cached) = cache.lookup(Some(&expired), resolve()).await?;
        assert!(!cached && !Arc::ptr_eq(&expired, &refreshed));
        Ok(())
    }

    #[tokio::test]
    async fn cold_lookups_and_failed_cache_refreshes_share_one_answer_per_generation() -> Result<()>
    {
        let cache = AddressCache::default();
        let calls = AtomicUsize::new(0);
        let mut previous = None;
        for expected in 1..=2 {
            // Poll the whole burst before completing the first DNS request.
            let mut waiters: Vec<_> = (0..32)
                .map(|_| {
                    Box::pin(cache.lookup(previous.as_ref(), async {
                        calls.fetch_add(1, Ordering::SeqCst);
                        tokio::task::yield_now().await;
                        Ok(vec![address(443)])
                    }))
                })
                .collect();
            for waiter in &mut waiters {
                assert!(waiter
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending());
            }
            let mut shared = None;
            for waiter in waiters {
                let (answer, cached) = waiter.await?;
                assert!(!cached);
                assert!(Arc::ptr_eq(
                    shared.get_or_insert_with(|| answer.clone()),
                    &answer
                ));
            }
            assert_eq!(calls.load(Ordering::SeqCst), expected);
            if let Some(old) = &previous {
                // Same values, different generations. A late failure sees the
                // refreshed answer without triggering a third lookup.
                let (latest, cached) = cache
                    .lookup(Some(old), async { panic!("stale refresh") })
                    .await?;
                assert!(cached && Arc::ptr_eq(&latest, shared.as_ref().unwrap()));
                assert!(!Arc::ptr_eq(&latest, old));
            }
            previous = shared;
        }
        Ok(())
    }

    #[tokio::test]
    async fn lookup_errors_reach_waiters_but_do_not_poison_next_call() -> Result<()> {
        let cache = AddressCache::default();
        let (first, second) = tokio::join!(
            biased;
            cache.lookup(None, async {
                tokio::task::yield_now().await;
                anyhow::bail!("resolver unavailable")
            }),
            cache.lookup(None, async { panic!("duplicate lookup") })
        );
        for result in [first, second] {
            assert_eq!(result.unwrap_err().to_string(), "resolver unavailable");
        }
        let (answer, cached) = cache.lookup(None, ready(Ok(vec![address(443)]))).await?;
        assert!(!cached);
        assert_eq!(&*answer, &[address(443)]);
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_initializer_hands_lookup_to_existing_waiter() -> Result<()> {
        let cache = AddressCache::default();
        let mut leader = Box::pin(cache.lookup(None, pending()));
        let mut waiter = Box::pin(cache.lookup(None, ready(Ok(vec![address(443)]))));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(leader.as_mut().poll(&mut cx).is_pending());
        assert!(waiter.as_mut().poll(&mut cx).is_pending());
        drop(leader);
        let (answer, cached) = tokio::time::timeout(Duration::from_secs(1), waiter).await??;
        assert!(!cached);
        assert_eq!(&*answer, &[address(443)]);
        Ok(())
    }

    #[tokio::test]
    async fn literal_failures_dial_once_and_cached_hostname_failures_refresh() -> Result<()> {
        let cache = AddressCache::default();
        let calls = AtomicUsize::new(0);
        let dial = |addr: SocketAddr| {
            calls.fetch_add(1, Ordering::SeqCst);
            ready(if addr.port() == 443 {
                Ok(addr)
            } else {
                Err(anyhow::anyhow!("refused"))
            })
        };
        for literal in ["127.0.0.1:1", "127.0.0.1:1", "[::1]:1"] {
            assert_eq!(
                cache.connect(literal, dial).await.unwrap_err().to_string(),
                "refused"
            );
        }
        assert!(cache.is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        cache.lookup(None, ready(Ok(vec![address(1)]))).await?;
        assert_eq!(cache.connect("localhost:443", dial).await?.port(), 443);
        assert_eq!(calls.load(Ordering::SeqCst), 5);
        Ok(())
    }

    #[tokio::test]
    async fn address_cache_counters_distinguish_lookups_hits_and_failure_refreshes() -> Result<()> {
        let cache = AddressCache::default();
        let (first, cached) = cache.lookup(None, ready(Ok(vec![address(443)]))).await?;
        assert!(!cached);
        let (second, cached) = cache.lookup(None, ready(Ok(vec![address(443)]))).await?;
        assert!(cached && Arc::ptr_eq(&first, &second));
        let counters = cache.counters.snapshot();
        assert_eq!(counters.dns_lookups, 1);
        assert_eq!(counters.dns_cache_hits, 1);

        // A cached answer whose dial fails triggers one refresh race; the
        // literal fast path never touches DNS.
        let fail = |_addr: SocketAddr| ready(Err::<SocketAddr, _>(anyhow::anyhow!("refused")));
        assert!(cache.connect("localhost:443", fail).await.is_err());
        let counters = cache.counters.snapshot();
        assert_eq!(counters.dns_lookups, 2);
        assert_eq!(counters.dns_refresh_after_failure, 1);
        // One failed race against the cached answer, then one refreshed race.
        assert_eq!(counters.connect_races, 2);
        assert!(counters.connect_attempts >= 2);
        Ok(())
    }
}
