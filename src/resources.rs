//! Admission accounting for session buffers, not an RSS or allocator limit.
use anyhow::Result;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, OnceLock,
};

pub const PROCESS_SESSION_BUDGET: usize = 1024 * 1024 * 1024;
pub const DEFAULT_SESSION_BUDGET: usize = 256 * 1024 * 1024;
pub const DIRECT_SESSION_CHARGE: usize = 512 * 1024;
pub const UDP_SESSION_CHARGE: usize = 8 * 1024 * 1024;
static PROCESS_RESERVED: AtomicUsize = AtomicUsize::new(0);
pub const PROCESS_MUX_RECEIVE_BUDGET: usize = 256 * 1024 * 1024;
static MUX_RECEIVE_BUDGET: OnceLock<Arc<MuxReceiveBudget>> = OnceLock::new();

#[derive(Debug)]
pub(crate) struct MuxReceiveExhausted;

impl std::fmt::Display for MuxReceiveExhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("mux receive window budget exhausted")
    }
}

impl std::error::Error for MuxReceiveExhausted {}

/// Credit reserved before advertising a receive window, across all mux pools.
/// This bounds queued payload, not allocator/TLS/kernel memory or total RSS.
#[derive(Debug)]
pub(crate) struct MuxReceiveBudget {
    reserved: AtomicUsize,
    queued: AtomicUsize,
    peak_queued: AtomicUsize,
    rejected: AtomicUsize,
    limit: usize,
}

#[derive(Debug, serde::Serialize)]
pub struct MuxReceiveStatus {
    pub reserved_window_bytes: usize,
    pub queued_payload_bytes: usize,
    pub peak_queued_payload_bytes: usize,
    pub limit_bytes: usize,
    pub rejected_streams: usize,
}

pub(crate) struct MuxReceiveReservation {
    budget: Arc<MuxReceiveBudget>,
    bytes: usize,
}

pub(crate) fn mux_receive_budget() -> Arc<MuxReceiveBudget> {
    MUX_RECEIVE_BUDGET
        .get_or_init(|| MuxReceiveBudget::new(PROCESS_MUX_RECEIVE_BUDGET))
        .clone()
}

impl MuxReceiveBudget {
    pub(crate) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            reserved: AtomicUsize::new(0),
            queued: AtomicUsize::new(0),
            peak_queued: AtomicUsize::new(0),
            rejected: AtomicUsize::new(0),
            limit,
        })
    }

    pub(crate) fn acquire(
        self: &Arc<Self>,
        preferred: usize,
        minimum: usize,
    ) -> Result<MuxReceiveReservation> {
        // Keep half of the credit available for admitting small-window streams
        // instead of letting a few idle streams reserve the whole process cap.
        let bytes = if reserve(&self.reserved, self.limit / 2, preferred) {
            preferred
        } else if reserve(&self.reserved, self.limit, minimum) {
            minimum
        } else {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            anyhow::bail!(MuxReceiveExhausted);
        };
        Ok(MuxReceiveReservation {
            budget: self.clone(),
            bytes,
        })
    }

    pub(crate) fn queue(&self, bytes: usize) {
        let queued = self.queued.fetch_add(bytes, Ordering::AcqRel) + bytes;
        self.peak_queued.fetch_max(queued, Ordering::Relaxed);
    }

    pub(crate) fn dequeue(&self, bytes: usize) {
        self.queued.fetch_sub(bytes, Ordering::AcqRel);
    }

    pub(crate) fn snapshot(&self) -> MuxReceiveStatus {
        MuxReceiveStatus {
            reserved_window_bytes: self.reserved.load(Ordering::Acquire),
            queued_payload_bytes: self.queued.load(Ordering::Acquire),
            peak_queued_payload_bytes: self.peak_queued.load(Ordering::Relaxed),
            limit_bytes: self.limit,
            rejected_streams: self.rejected.load(Ordering::Relaxed),
        }
    }
}

impl MuxReceiveReservation {
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }
    pub(crate) fn budget(&self) -> Arc<MuxReceiveBudget> {
        self.budget.clone()
    }
}

impl Drop for MuxReceiveReservation {
    fn drop(&mut self) {
        self.budget.reserved.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

#[derive(Debug)]
pub struct MemoryBudget {
    used: AtomicUsize,
    limit: usize,
    rejected: AtomicUsize,
}
#[derive(Debug, serde::Serialize)]
pub struct BudgetStatus {
    pub reserved_bytes: usize,
    pub limit_bytes: usize,
    pub rejected: usize,
    pub process_reserved_bytes: usize,
    pub process_limit_bytes: usize,
    pub mux_receive: MuxReceiveStatus,
}
#[derive(Debug)]
pub struct Reservation {
    budget: Arc<MemoryBudget>,
    bytes: usize,
}

fn reserve(counter: &AtomicUsize, limit: usize, bytes: usize) -> bool {
    let mut used = counter.load(Ordering::Acquire);
    loop {
        let Some(next) = used.checked_add(bytes).filter(|next| *next <= limit) else {
            return false;
        };
        match counter.compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => used = actual,
        }
    }
}
impl MemoryBudget {
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            used: AtomicUsize::new(0),
            limit,
            rejected: AtomicUsize::new(0),
        })
    }
    pub fn snapshot(&self) -> BudgetStatus {
        BudgetStatus {
            reserved_bytes: self.used.load(Ordering::Acquire),
            limit_bytes: self.limit,
            rejected: self.rejected.load(Ordering::Relaxed),
            process_reserved_bytes: PROCESS_RESERVED.load(Ordering::Acquire),
            process_limit_bytes: PROCESS_SESSION_BUDGET,
            mux_receive: mux_receive_budget().snapshot(),
        }
    }
    pub fn acquire(self: &Arc<Self>, bytes: usize) -> Result<Reservation> {
        if !reserve(&self.used, self.limit, bytes) {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            anyhow::bail!("session buffer budget exhausted");
        }
        if !reserve(&PROCESS_RESERVED, PROCESS_SESSION_BUDGET, bytes) {
            self.used.fetch_sub(bytes, Ordering::AcqRel);
            self.rejected.fetch_add(1, Ordering::Relaxed);
            anyhow::bail!("process session buffer budget exhausted");
        }
        Ok(Reservation {
            budget: self.clone(),
            bytes,
        })
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
        PROCESS_RESERVED.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}
/// Conservative accounting for two resumable windows plus per-session queues/scratch.
/// Does not include shared transport pools, allocator metadata, TLS or kernel buffers.
pub fn session_charge(window: usize) -> usize {
    window.saturating_mul(2).saturating_add(8 * 1024 * 1024)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn admission_rejects_over_budget_and_drop_restores_capacity() {
        let budget = MemoryBudget::new(100);
        let a = budget.acquire(60).unwrap();
        assert!(budget.acquire(41).is_err());
        let b = budget.acquire(40).unwrap();
        assert!(budget.acquire(1).is_err());
        drop(a);
        let c = budget.acquire(60).unwrap();
        drop((b, c));
        assert_eq!(budget.used.load(Ordering::Acquire), 0);
        assert!(budget.acquire(100).is_ok());
    }
    #[test]
    fn reservation_survives_owner_clone_and_failure_does_not_charge() {
        let budget = MemoryBudget::new(10);
        assert!(budget.acquire(usize::MAX).is_err());
        assert_eq!(budget.used.load(Ordering::Acquire), 0);
        let reservation = budget.clone().acquire(10).unwrap();
        assert!(budget.acquire(1).is_err());
        drop(reservation);
        assert!(budget.acquire(10).is_ok());
    }
    #[test]
    fn concurrent_reservations_never_exceed_local_limit() {
        let budget = MemoryBudget::new(8);
        std::thread::scope(|scope| {
            for _ in 0..16 {
                let budget = budget.clone();
                scope.spawn(move || {
                    for _ in 0..100 {
                        if let Ok(_reservation) = budget.acquire(1) {
                            assert!(budget.used.load(Ordering::Acquire) <= 8);
                            std::thread::yield_now();
                        }
                    }
                });
            }
        });
        assert_eq!(budget.used.load(Ordering::Acquire), 0);
    }
    #[test]
    fn direct_admission_uses_mode_charge_and_exposes_rejection() {
        let budget = MemoryBudget::new(DIRECT_SESSION_CHARGE);
        let direct = budget.acquire(DIRECT_SESSION_CHARGE).unwrap();
        assert!(budget.acquire(DIRECT_SESSION_CHARGE).is_err());
        let snapshot = budget.snapshot();
        assert_eq!(snapshot.reserved_bytes, DIRECT_SESSION_CHARGE);
        assert_eq!(snapshot.limit_bytes, DIRECT_SESSION_CHARGE);
        assert_eq!(snapshot.rejected, 1);
        assert_eq!(snapshot.process_limit_bytes, PROCESS_SESSION_BUDGET);
        drop(direct);
        assert!(budget.acquire(DIRECT_SESSION_CHARGE).is_ok());
        assert!(budget.acquire(session_charge(crate::wire::WINDOW)).is_err());
    }
}
