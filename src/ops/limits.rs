//! Per-token rate limits, payload caps, and a namespace circuit breaker.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::error::{Error, Result};

#[derive(Debug, Default)]
pub struct RateLimiter {
    hits: HashMap<String, Vec<Instant>>,
}

impl RateLimiter {
    pub fn check(&mut self, client_id: &str, limit_per_minute: u32) -> Result<()> {
        if limit_per_minute == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let entry = self.hits.entry(client_id.to_string()).or_default();
        entry.retain(|stamp| now.duration_since(*stamp) < window);
        if entry.len() as u32 >= limit_per_minute {
            return Err(Error::Message("rate limit exceeded".to_string()));
        }
        entry.push(now);
        Ok(())
    }
}

pub fn check_payload(title: &str, body: &str, max_bytes: usize) -> Result<()> {
    let size = title.len().saturating_add(body.len());
    if size > max_bytes {
        return Err(Error::Message("payload too large".to_string()));
    }
    Ok(())
}

const BREAKER_COOLDOWN: Duration = Duration::from_secs(60);

#[derive(Debug, Default)]
pub struct CircuitBreaker {
    rejects: HashMap<String, u32>,
    open: HashMap<String, Instant>,
}

impl CircuitBreaker {
    pub fn record_reject(&mut self, namespace: &str, threshold: u32) {
        self.expire(namespace);
        let count = self.rejects.entry(namespace.to_string()).or_insert(0);
        *count = count.saturating_add(1);
        if threshold > 0 && *count >= threshold {
            self.open.insert(namespace.to_string(), Instant::now());
        }
    }

    pub fn is_open(&mut self, namespace: &str) -> bool {
        self.expire(namespace);
        self.open.contains_key(namespace)
    }

    pub fn reset(&mut self, namespace: &str) {
        self.rejects.remove(namespace);
        self.open.remove(namespace);
    }

    fn expire(&mut self, namespace: &str) {
        if let Some(opened) = self.open.get(namespace).copied() {
            if opened.elapsed() >= BREAKER_COOLDOWN {
                self.reset(namespace);
            }
        }
    }
}
