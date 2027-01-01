//! Shared epoch helpers used by AMCP, sync, and fleet status.

use std::time::{SystemTime, UNIX_EPOCH};

/// Accept the current epoch and this many previous epochs.
pub const EPOCH_LAG: u64 = 1;

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn current_epoch(epoch_secs: u64) -> u64 {
    now_unix() / epoch_secs.max(1)
}

pub fn accepted_epochs(epoch_secs: u64, grace_secs: u64) -> Vec<u64> {
    let _ = grace_secs;
    accepted_epochs_at(epoch_secs, now_unix(), EPOCH_LAG)
}

pub fn accepted_epochs_at(epoch_secs: u64, now: u64, lag: u64) -> Vec<u64> {
    let epoch = now / epoch_secs.max(1);
    let mut out = vec![epoch];
    for step in 1..=lag {
        if epoch >= step {
            out.push(epoch - step);
        }
    }
    out
}

pub fn epoch_accepted(epoch_secs: u64, request_epoch: u64, now: u64) -> bool {
    accepted_epochs_at(epoch_secs, now, EPOCH_LAG).contains(&request_epoch)
}
