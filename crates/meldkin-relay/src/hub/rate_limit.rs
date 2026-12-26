//! In-memory sliding-window rate limiter with bounded key capacity.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;

/// Extracts client IP behind Cloudflare Tunnel (`CF-Connecting-IP` -> `X-Forwarded-For` -> `"unknown"`).
pub(crate) fn extract_client_ip(headers: &HeaderMap) -> String {
    if let Some(ip) = headers
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return ip.to_owned();
    }
    if let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return xff.to_owned();
    }
    "unknown".to_owned()
}

const WINDOW_SECS: u64 = 60;
const MAX_TRACKED_KEYS: usize = 10_000;

/// Thread-safe sliding-window rate limiter capped at `10_000` tracked keys.
#[derive(Clone, Default)]
pub struct RateLimiter {
    buckets: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks and records one request for `key` against `limit_per_min`.
    /// Returns `Ok(())` if allowed, or `Err(retry_after_secs)` when exceeded.
    pub fn check_and_record(&self, key: &str, limit_per_min: u32) -> Result<(), u64> {
        if limit_per_min == 0 {
            return Ok(());
        }

        let now = Instant::now();
        let window = Duration::from_secs(WINDOW_SECS);
        let mut guard = self.buckets.lock().unwrap_or_else(|e| e.into_inner());

        if guard.len() >= MAX_TRACKED_KEYS && !guard.contains_key(key) {
            prune_expired(&mut guard, now, window);
            if guard.len() >= MAX_TRACKED_KEYS {
                if let Some(evict_key) = guard.keys().next().cloned() {
                    guard.remove(&evict_key);
                }
            }
        }

        let queue = guard.entry(key.to_owned()).or_default();
        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= window {
                queue.pop_front();
            } else {
                break;
            }
        }

        if queue.len() >= limit_per_min as usize {
            let retry_after = queue
                .front()
                .map(|&oldest| {
                    let elapsed = now.duration_since(oldest);
                    window.saturating_sub(elapsed).as_secs().max(1)
                })
                .unwrap_or(1);
            return Err(retry_after);
        }

        queue.push_back(now);
        Ok(())
    }
}

fn prune_expired(buckets: &mut HashMap<String, VecDeque<Instant>>, now: Instant, window: Duration) {
    buckets.retain(|_, q| {
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= window {
                q.pop_front();
            } else {
                break;
            }
        }
        !q.is_empty()
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_blocks_over_limit_and_returns_retry_after() {
        let limiter = RateLimiter::new();
        for _ in 0..3 {
            assert!(limiter.check_and_record("user-1", 3).is_ok());
        }
        let retry = limiter
            .check_and_record("user-1", 3)
            .expect_err("4th request must be rate limited");
        assert!((1..=60).contains(&retry));

        // Different key is independent.
        assert!(limiter.check_and_record("user-2", 3).is_ok());
        // Zero limit disables rate limiting.
        assert!(limiter.check_and_record("user-1", 0).is_ok());
    }
}
