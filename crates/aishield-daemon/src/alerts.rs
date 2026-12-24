use crate::protocol::PendingAlert;
use aishield_core::ScanReport;
use chrono::Utc;
use std::collections::VecDeque;
use std::sync::Mutex;

/// Maximum number of unresolved alerts retained in memory before oldest eviction.
pub const MAX_PENDING_ALERTS: usize = 200;

struct AlertQueueState {
    next_id: u64,
    items: VecDeque<PendingAlert>,
}

/// Thread-safe bounded FIFO queue of pending security alerts.
pub struct AlertQueue {
    max_pending: usize,
    state: Mutex<AlertQueueState>,
}

impl AlertQueue {
    /// Creates an alert queue with the default capacity (`MAX_PENDING_ALERTS`).
    pub fn new() -> Self {
        Self::with_capacity(MAX_PENDING_ALERTS)
    }

    /// Creates an alert queue with an explicit maximum pending item cap.
    pub fn with_capacity(max_pending: usize) -> Self {
        Self {
            max_pending: max_pending.max(1),
            state: Mutex::new(AlertQueueState {
                next_id: 1,
                items: VecDeque::new(),
            }),
        }
    }

    /// Enqueues a new alert with a monotonic ID, evicting the oldest if at capacity.
    pub fn push(&self, source: impl Into<String>, report: ScanReport) -> PendingAlert {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let id = guard.next_id;
        guard.next_id = guard.next_id.saturating_add(1);
        if guard.items.len() >= self.max_pending {
            guard.items.pop_front();
        }
        let alert = PendingAlert {
            id,
            created_at: Utc::now().to_rfc3339(),
            source: source.into(),
            report,
        };
        guard.items.push_back(alert.clone());
        alert
    }

    /// Returns a snapshot of all pending alerts in FIFO order.
    pub fn list_pending(&self) -> Vec<PendingAlert> {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.items.iter().cloned().collect()
    }

    /// Returns a cloned snapshot of the pending alert matching `alert_id` without removing it.
    pub fn peek(&self, alert_id: u64) -> Option<PendingAlert> {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.items.iter().find(|a| a.id == alert_id).cloned()
    }

    /// Removes and returns the pending alert matching `alert_id`, if present.
    pub fn remove(&self, alert_id: u64) -> Option<PendingAlert> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let pos = guard.items.iter().position(|a| a.id == alert_id)?;
        guard.items.remove(pos)
    }

    /// Removes and returns the pending alert matching `alert_id`, if present.
    pub fn take(&self, alert_id: u64) -> Option<PendingAlert> {
        self.remove(alert_id)
    }
}

impl Default for AlertQueue {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aishield_core::{Decision, ModelStatus, Severity};

    fn dummy_report(target: &str) -> ScanReport {
        ScanReport {
            target: target.to_string(),
            sha256: None,
            trusted_cache_hit: false,
            layer0_severity: Severity::High,
            final_severity: Severity::High,
            decision: Decision::AskUser,
            model_status: ModelStatus::Skipped,
            model_judgment: None,
            findings: Vec::new(),
        }
    }

    #[test]
    fn queue_assigns_monotonic_ids_and_evicts_oldest_at_cap() {
        let queue = AlertQueue::with_capacity(3);
        let a1 = queue.push("s", dummy_report("t1"));
        let a2 = queue.push("s", dummy_report("t2"));
        let a3 = queue.push("s", dummy_report("t3"));
        let a4 = queue.push("s", dummy_report("t4"));

        assert_eq!((a1.id, a2.id, a3.id, a4.id), (1, 2, 3, 4));
        let pending = queue.list_pending();
        let ids: Vec<u64> = pending.iter().map(|a| a.id).collect();
        assert_eq!(ids, vec![2, 3, 4]);

        assert_eq!(queue.peek(3).unwrap().report.target, "t3");
        let taken = queue.remove(3).unwrap();
        assert_eq!(taken.report.target, "t3");
        assert!(queue.peek(3).is_none());
        assert!(queue.remove(3).is_none());

        let remaining_ids: Vec<u64> = queue.list_pending().iter().map(|a| a.id).collect();
        assert_eq!(remaining_ids, vec![2, 4]);
    }
}
