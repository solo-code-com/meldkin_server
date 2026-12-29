//! In-memory sliding-window rate limiter with bounded key capacity.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;

/// Extracts the client IP from proxy headers, without ever reading `X-Real-IP`.
///
/// Returns the first non-empty `CF-Connecting-IP` header value when present: Cloudflare
/// overwrites that header on every proxied or tunneled request, and this holds both for a
/// Cloudflare Tunnel to loopback and for a local reverse proxy that appends
/// `X-Forwarded-For`. Otherwise falls back to the **last** non-empty comma-separated entry
/// across all `X-Forwarded-For` header values (appended by the nearest proxy), so duplicate
/// headers cannot hide the proxy-appended address. Earlier `X-Forwarded-For` entries are
/// client-controlled and must not be trusted. Returns `"unknown"` when nothing usable is present.
pub(crate) fn extract_client_ip(headers: &HeaderMap) -> String {
    if let Some(cf_ip) = headers
        .get_all("cf-connecting-ip")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::trim)
        .find(|s| !s.is_empty())
    {
        return cf_ip.to_owned();
    }
    if let Some(xff) = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .rfind(|part| !part.is_empty())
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

    #[test]
    fn extract_client_ip_prefers_cf_connecting_ip_and_last_xff() {
        // CF-Connecting-IP wins over a spoofed X-Real-IP and X-Forwarded-For.
        let mut cf_headers = HeaderMap::new();
        cf_headers.insert("cf-connecting-ip", "9.9.9.9".parse().unwrap());
        cf_headers.insert("x-real-ip", "8.8.8.8".parse().unwrap());
        cf_headers.insert("x-forwarded-for", "1.1.1.1, 2.2.2.2".parse().unwrap());
        assert_eq!(extract_client_ip(&cf_headers), "9.9.9.9");

        // Duplicate X-Forwarded-For headers: the later header carries the proxy-appended IP.
        let mut duplicate_xff_headers = HeaderMap::new();
        duplicate_xff_headers.append("x-forwarded-for", "1.1.1.1".parse().unwrap());
        duplicate_xff_headers.append("x-forwarded-for", "2.2.2.2, 4.4.4.4".parse().unwrap());
        assert_eq!(extract_client_ip(&duplicate_xff_headers), "4.4.4.4");

        // Only X-Real-IP set: never trusted.
        let mut x_real_ip_only_headers = HeaderMap::new();
        x_real_ip_only_headers.insert("x-real-ip", " 3.3.3.3 ".parse().unwrap());
        assert_eq!(extract_client_ip(&x_real_ip_only_headers), "unknown");

        // Empty headers.
        let empty_headers = HeaderMap::new();
        assert_eq!(extract_client_ip(&empty_headers), "unknown");
    }
}
