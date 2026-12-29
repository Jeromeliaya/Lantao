//! Lantao: authenticated dual carriers and resumable byte streams.
pub mod client;
pub mod config;
mod connect;
pub mod core;
mod http_proxy;
pub mod mux;
pub mod resources;
pub mod server;
pub mod socks;
pub mod transport;
pub mod udp;
pub mod wire;
pub fn init_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
pub fn init_logging() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "lantao_proxy=info".into()),
        )
        .with_writer(std::io::stderr)
        .try_init();
}

/// Poison-tolerant locking for the short, simple critical sections guarded by
/// `std::sync::Mutex` in this crate (pool/selection state, mux stream maps and
/// receive queues, peer failure deadline, client session/UDP registries,
/// server session map, replay cache and handshake permit slot, UDP
/// contacted-endpoint set and inbound rate limiter).
///
/// `profile.release` currently sets `panic = "abort"`, so in release binaries a
/// panic terminates the process and poisoning is never observed; this helper
/// does not change that policy. It matters for unwind builds (dev/test,
/// library embedding, or a future profile change): without it, one task
/// panicking while holding a lock would make every later `lock().unwrap()`
/// panic in turn -- including `Drop` impls, where a panic during unwinding
/// aborts -- turning a single failure into a cascade. The guarded state here
/// is plain counters/maps/queues mutated in a few statements, so recovering
/// the guard and continuing is safer than cascading. Locks guarding state
/// with invariants that a mid-update panic could leave inconsistent should
/// not use this.
pub(crate) trait MutexExt<T> {
    fn lock_unpoisoned(&self) -> std::sync::MutexGuard<'_, T>;
}

impl<T> MutexExt<T> for std::sync::Mutex<T> {
    fn lock_unpoisoned(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::MutexExt;
    use std::sync::{Arc, Mutex};

    #[test]
    fn lock_unpoisoned_recovers_after_panic_while_holding() {
        let mutex = Arc::new(Mutex::new(41_u32));
        let holder = Arc::clone(&mutex);
        let panicked = std::thread::spawn(move || {
            let mut guard = holder.lock().unwrap();
            *guard += 1;
            panic!("simulated failure while holding the lock");
        })
        .join();
        assert!(panicked.is_err());
        assert!(mutex.lock().is_err(), "mutex must actually be poisoned");
        // Recovery sees the last written value and stays usable afterwards.
        assert_eq!(*mutex.lock_unpoisoned(), 42);
        *mutex.lock_unpoisoned() += 1;
        assert_eq!(*mutex.lock_unpoisoned(), 43);
    }
}
