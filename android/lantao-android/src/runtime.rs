//! Tokio runtime lifecycle and global handle registry shared by the JNI and C-ABI layers.

use crate::config_json::parse_android_config_json;
use crate::logcat;
use lantao_proxy::client::{self, Hub, RunOptions, StartedClient};
use lantao_proxy::transport::SocketProtector;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_secs(2);
const SHUTDOWN_RUNTIME_TIMEOUT: Duration = Duration::from_secs(2);
const STATUS_QUERY_TIMEOUT: Duration = Duration::from_secs(2);

/// Categorized startup error mapped to `IllegalArgumentException` vs `IllegalStateException` in JNI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartError {
    InvalidConfig(String),
    Runtime(String),
}

impl StartError {
    pub fn message(&self) -> &str {
        match self {
            Self::InvalidConfig(msg) | Self::Runtime(msg) => msg,
        }
    }
}

/// Optional protector handle kept alive until the Tokio runtime has completely shut down.
pub struct ProtectorAttachment {
    pub protector: SocketProtector,
    pub stopped: Arc<AtomicBool>,
    /// Opaque guard dropped strictly AFTER `runtime.shutdown_timeout(...)` returns.
    pub guard: Box<dyn Send + Sync>,
}

struct LiveRuntime {
    runtime: tokio::runtime::Runtime,
    client_task: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
    protector_guard: Option<Box<dyn Send + Sync>>,
}

struct InstanceEntry {
    socks_addr: SocketAddr,
    hub: Hub,
    shutdown: CancellationToken,
    protector_stopped: Option<Arc<AtomicBool>>,
    live_rt: RwLock<Option<LiveRuntime>>,
}

pub(crate) struct InstanceRegistry {
    next_handle: AtomicI64,
    entries: Mutex<HashMap<i64, Arc<InstanceEntry>>>,
}

impl InstanceRegistry {
    pub(crate) fn new() -> Self {
        Self {
            next_handle: AtomicI64::new(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn alloc_handle(&self) -> i64 {
        loop {
            let candidate = self.next_handle.fetch_add(1, Ordering::Relaxed);
            if candidate > 0 {
                return candidate;
            }
            // Wrap-around safety (practically unreachable for i64, but panic-free).
            let _ = self.next_handle.compare_exchange(
                candidate.wrapping_add(1),
                1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
    }

    fn insert(&self, entry: Arc<InstanceEntry>) -> i64 {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let handle = self.alloc_handle();
            if let std::collections::hash_map::Entry::Vacant(slot) = map.entry(handle) {
                slot.insert(entry);
                return handle;
            }
        }
    }

    fn get(&self, handle: i64) -> Option<Arc<InstanceEntry>> {
        if handle <= 0 {
            return None;
        }
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&handle).cloned()
    }

    fn remove(&self, handle: i64) -> Option<Arc<InstanceEntry>> {
        if handle <= 0 {
            return None;
        }
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&handle)
    }

    pub(crate) fn stop(&self, handle: i64) {
        let Some(entry) = self.remove(handle) else {
            return;
        };

        if let Some(stopped) = &entry.protector_stopped {
            stopped.store(true, Ordering::SeqCst);
        }
        entry.shutdown.cancel();

        let live = {
            let mut guard = entry.live_rt.write().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };

        if let Some(mut live) = live {
            if let Some(task) = live.client_task.take() {
                live.runtime.block_on(async {
                    match tokio::time::timeout(SHUTDOWN_JOIN_TIMEOUT, task).await {
                        Ok(Ok(Ok(()))) => {}
                        Ok(Ok(Err(err))) => {
                            warn!(handle, error = %format!("{err:#}"), "lantao client exited with error during stop");
                        }
                        Ok(Err(join_err)) => {
                            warn!(handle, error = %join_err, "lantao client task join error during stop");
                        }
                        Err(_) => {
                            warn!(handle, "lantao client shutdown join timed out");
                        }
                    }
                });
            }
            live.runtime.shutdown_timeout(SHUTDOWN_RUNTIME_TIMEOUT);
            // Drop protector_guard ONLY AFTER runtime shutdown finishes so no worker
            // thread can touch JNI concurrently with DeleteGlobalRef.
            drop(live.protector_guard);
        }
        info!(handle, "lantao android instance stopped");
    }

    pub(crate) fn get_port(&self, handle: i64) -> u16 {
        self.get(handle)
            .map(|entry| entry.socks_addr.port())
            .unwrap_or(0)
    }

    pub(crate) fn status_json(&self, handle: i64) -> String {
        let Some(entry) = self.get(handle) else {
            return "{}".to_owned();
        };
        let guard = entry.live_rt.read().unwrap_or_else(|e| e.into_inner());
        let Some(live) = guard.as_ref() else {
            return "{}".to_owned();
        };
        let hub = entry.hub.clone();
        live.runtime.block_on(async move {
            tokio::time::timeout(STATUS_QUERY_TIMEOUT, hub.status_json())
                .await
                .unwrap_or_else(|_| "{}".to_owned())
        })
    }
}

fn global_registry() -> &'static InstanceRegistry {
    static REGISTRY: OnceLock<InstanceRegistry> = OnceLock::new();
    REGISTRY.get_or_init(InstanceRegistry::new)
}

fn build_tokio_runtime() -> Result<tokio::runtime::Runtime, StartError> {
    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 4))
        .unwrap_or(2);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .thread_name("lantao-worker")
        .on_thread_stop(crate::jni::detach_current_thread_if_attached)
        .enable_all()
        .build()
        .map_err(|e| StartError::Runtime(format!("build tokio runtime: {e}")))
}

/// Parses `config_json`, launches a `lantao-proxy` client on a dedicated Tokio runtime,
/// and registers it under a positive `i64` handle once the local SOCKS5/HTTP listener
/// and any enabled QUIC endpoints are ready. TCP-only startup opens no outbound sockets.
pub fn start_instance(
    config_json: &str,
    attachment: Option<ProtectorAttachment>,
) -> Result<i64, StartError> {
    let parsed = parse_android_config_json(config_json)
        .map_err(|e| StartError::InvalidConfig(format!("{e:#}")))?;

    // Initialize Android logcat (or stderr on host) BEFORE run_with_options calls init_logging().
    logcat::init_logging(parsed.log_level.as_deref());
    lantao_proxy::init_crypto();

    let runtime = build_tokio_runtime()?;

    let (protector, protector_stopped, protector_guard) = match attachment {
        Some(att) => (Some(att.protector), Some(att.stopped), Some(att.guard)),
        None => (None, None, None),
    };

    let shutdown = CancellationToken::new();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<StartedClient>();

    let options = RunOptions {
        protector,
        shutdown: shutdown.clone(),
    };
    let mut client_task = runtime.spawn(client::run_with_options(
        parsed.client_config,
        options,
        Some(ready_tx),
    ));

    let startup_result: Result<StartedClient, String> = runtime.block_on(async {
        match tokio::time::timeout(STARTUP_TIMEOUT, ready_rx).await {
            Ok(Ok(started)) => Ok(started),
            Ok(Err(_closed)) => {
                match tokio::time::timeout(SHUTDOWN_JOIN_TIMEOUT, &mut client_task).await {
                    Ok(Ok(Err(err))) => Err(format!("{err:#}")),
                    Ok(Ok(Ok(()))) => Err("lantao client exited before becoming ready".to_owned()),
                    Ok(Err(join_err)) => Err(format!("lantao client task failed: {join_err}")),
                    Err(_) => Err("lantao client exited before becoming ready".to_owned()),
                }
            }
            Err(_elapsed) => Err(format!(
                "lantao client startup timed out after {}s",
                STARTUP_TIMEOUT.as_secs()
            )),
        }
    });

    match startup_result {
        Ok(started) => {
            let socks_addr = started.socks_addr;
            let entry = Arc::new(InstanceEntry {
                socks_addr,
                hub: started.hub,
                shutdown,
                protector_stopped,
                live_rt: RwLock::new(Some(LiveRuntime {
                    runtime,
                    client_task: Some(client_task),
                    protector_guard,
                })),
            });
            let handle = global_registry().insert(entry);
            info!(handle, %socks_addr, "lantao android instance started");
            Ok(handle)
        }
        Err(err_msg) => {
            if let Some(stopped) = &protector_stopped {
                stopped.store(true, Ordering::SeqCst);
            }
            shutdown.cancel();
            client_task.abort();
            runtime.shutdown_timeout(SHUTDOWN_RUNTIME_TIMEOUT);
            // Drop protector_guard strictly AFTER runtime shutdown.
            drop(protector_guard);
            Err(StartError::Runtime(err_msg))
        }
    }
}

/// Stops and removes the running instance associated with `handle`. Idempotent.
pub fn stop_instance(handle: i64) {
    global_registry().stop(handle);
}

/// Returns the bound local SOCKS5/HTTP port for `handle`, or `0` if not active.
pub fn get_port(handle: i64) -> u16 {
    global_registry().get_port(handle)
}

/// Queries `Hub::status_json()` for `handle`, returning `"{}"` if not active.
pub fn status_json(handle: i64) -> String {
    global_registry().status_json(handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    struct DropOrderGuard {
        stopped_flag: Arc<AtomicBool>,
        saw_stopped_on_drop: Arc<AtomicBool>,
        dropped: Arc<AtomicBool>,
    }

    impl Drop for DropOrderGuard {
        fn drop(&mut self) {
            self.saw_stopped_on_drop
                .store(self.stopped_flag.load(Ordering::SeqCst), Ordering::SeqCst);
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn registry_lifecycle_port_status_and_idempotent_stop() {
        let registry = InstanceRegistry::new();

        // Unknown / non-positive handles behave cleanly without panicking.
        assert_eq!(registry.get_port(0), 0);
        assert_eq!(registry.get_port(-1), 0);
        assert_eq!(registry.get_port(999), 0);
        assert_eq!(registry.status_json(0), "{}");
        assert_eq!(registry.status_json(999), "{}");
        registry.stop(0);
        registry.stop(-5);
        registry.stop(999);

        let runtime = build_tokio_runtime().expect("build test runtime");
        let shutdown = CancellationToken::new();
        let task_shutdown = shutdown.clone();
        let client_task = runtime.spawn(async move {
            task_shutdown.cancelled().await;
            Ok(())
        });

        let stopped_flag = Arc::new(AtomicBool::new(false));
        let saw_stopped_on_drop = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));

        let guard = Box::new(DropOrderGuard {
            stopped_flag: Arc::clone(&stopped_flag),
            saw_stopped_on_drop: Arc::clone(&saw_stopped_on_drop),
            dropped: Arc::clone(&dropped),
        });

        let entry = Arc::new(InstanceEntry {
            socks_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10888),
            hub: Hub::default(),
            shutdown,
            protector_stopped: Some(Arc::clone(&stopped_flag)),
            live_rt: RwLock::new(Some(LiveRuntime {
                runtime,
                client_task: Some(client_task),
                protector_guard: Some(guard),
            })),
        });

        let handle = registry.insert(entry);
        assert!(handle >= 1);
        assert_eq!(registry.get_port(handle), 10888);

        let status = registry.status_json(handle);
        let parsed: serde_json::Value = serde_json::from_str(&status).expect("valid status json");
        assert_eq!(parsed["active_tcp_sessions"], 0);
        assert_eq!(parsed["udp_active"], 0);
        assert_eq!(parsed["udp_degraded"], 0);

        // First stop tears down task, runtime, and protector guard in strict order.
        registry.stop(handle);
        assert!(stopped_flag.load(Ordering::SeqCst));
        assert!(dropped.load(Ordering::SeqCst));
        assert!(saw_stopped_on_drop.load(Ordering::SeqCst));
        assert_eq!(registry.get_port(handle), 0);
        assert_eq!(registry.status_json(handle), "{}");

        // Second stop is a safe idempotent no-op.
        registry.stop(handle);
    }

    #[test]
    fn start_instance_returns_invalid_config_on_bad_json() {
        let err = start_instance("not-json", None).expect_err("must reject invalid json");
        assert!(matches!(err, StartError::InvalidConfig(_)));
    }
}
