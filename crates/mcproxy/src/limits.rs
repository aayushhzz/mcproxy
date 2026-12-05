//! Rate limits, per-run budgets, loop detection, circuit breakers, and result size caps (FR-LIM-*).

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::Value;
use thiserror::Error;

use crate::config::AgentLimitsConfig;
use crate::pin::{canonical_json, sha256_hex};

/// Returned when a token bucket is empty (FR-LIM-1).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("rate_limited: retry after {retry_after_ms}ms")]
pub struct RateLimitError {
    pub retry_after_ms: u64,
}

struct TokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(rps: u32, burst: u32, now: Instant) -> Self {
        let cap = burst.max(1) as f64;
        Self {
            tokens: cap,
            capacity: cap,
            refill_per_sec: rps.max(1) as f64,
            last_refill: now,
        }
    }

    fn try_acquire(&mut self, now: Instant) -> Result<(), RateLimitError> {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        self.last_refill = now;

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let deficit = 1.0 - self.tokens;
            let retry_ms = ((deficit / self.refill_per_sec) * 1000.0).ceil().max(1.0) as u64;
            Err(RateLimitError {
                retry_after_ms: retry_ms,
            })
        }
    }
}

/// Token-bucket rate limiter keyed by `(agent_id, Option<tool>)` (FR-LIM-1).
#[derive(Default)]
pub struct RateLimiter {
    buckets: Mutex<HashMap<(String, Option<String>), TokenBucket>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check(
        &self,
        agent_id: &str,
        tool: Option<&str>,
        rps: u32,
        burst: u32,
    ) -> Result<(), RateLimitError> {
        self.check_at(agent_id, tool, rps, burst, Instant::now())
    }

    pub fn check_at(
        &self,
        agent_id: &str,
        tool: Option<&str>,
        rps: u32,
        burst: u32,
        now: Instant,
    ) -> Result<(), RateLimitError> {
        let key = (agent_id.to_string(), tool.map(str::to_string));
        let mut buckets = self.buckets.lock().expect("rate limiter lock");
        let bucket = buckets
            .entry(key)
            .or_insert_with(|| TokenBucket::new(rps, burst, now));
        bucket.try_acquire(now)
    }
}

/// Per-run budget violation (FR-LIM-2).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BudgetError {
    #[error("budget_exhausted: max_calls exceeded")]
    MaxCallsExceeded,
    #[error("budget_exhausted: max_output_bytes exceeded")]
    MaxOutputBytesExceeded,
    #[error("budget_exhausted: max_wall_time exceeded")]
    MaxWallTimeExceeded,
}

struct RunBudgetState {
    started_at: Instant,
    calls: u64,
    output_bytes: u64,
}

/// Tracks per-run call count, cumulative output bytes, and wall time (FR-LIM-2).
#[derive(Default)]
pub struct RunBudgetTracker {
    runs: Mutex<HashMap<String, RunBudgetState>>,
}

impl RunBudgetTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_and_record_call(
        &self,
        run_id: &str,
        limits: &AgentLimitsConfig,
    ) -> Result<(), BudgetError> {
        self.check_and_record_call_at(run_id, limits, Instant::now())
    }

    pub fn check_and_record_call_at(
        &self,
        run_id: &str,
        limits: &AgentLimitsConfig,
        now: Instant,
    ) -> Result<(), BudgetError> {
        let mut runs = self.runs.lock().expect("budget lock");
        let entry = runs
            .entry(run_id.to_string())
            .or_insert_with(|| RunBudgetState {
                started_at: now,
                calls: 0,
                output_bytes: 0,
            });

        if let Some(max_wall) = limits.max_wall_time
            && now.saturating_duration_since(entry.started_at) > max_wall
        {
            return Err(BudgetError::MaxWallTimeExceeded);
        }
        if let Some(max_bytes) = limits.max_output_bytes
            && entry.output_bytes >= max_bytes
        {
            return Err(BudgetError::MaxOutputBytesExceeded);
        }
        if let Some(max_calls) = limits.max_calls
            && entry.calls >= max_calls
        {
            return Err(BudgetError::MaxCallsExceeded);
        }

        entry.calls += 1;
        Ok(())
    }

    pub fn record_output_bytes(&self, run_id: &str, bytes: u64) {
        let mut runs = self.runs.lock().expect("budget lock");
        if let Some(entry) = runs.get_mut(run_id) {
            entry.output_bytes = entry.output_bytes.saturating_add(bytes);
        }
    }

    /// Estimated token count (`bytes / 4`) per FR-LIM-2.
    pub fn estimated_tokens(output_bytes: u64) -> u64 {
        output_bytes / 4
    }
}

/// Returned when a run repeats the same `(tool, args_hash)` past `loop_threshold` (FR-LIM-3).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("loop_detected: repeated identical call exceeded threshold ({threshold} in window)")]
pub struct LoopDetectedError {
    pub threshold: u32,
}

type LoopKey = (String, String, String);

/// Sliding-window loop detector keyed by `(run_id, tool, args_hash)` (FR-LIM-3).
pub struct LoopDetector {
    threshold: u32,
    window: Duration,
    history: Mutex<HashMap<LoopKey, VecDeque<Instant>>>,
}

impl LoopDetector {
    pub fn new(threshold: u32, window: Duration) -> Self {
        Self {
            threshold,
            window,
            history: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_and_record(
        &self,
        run_id: &str,
        tool: &str,
        args: &Value,
    ) -> Result<(), LoopDetectedError> {
        self.check_and_record_at(run_id, tool, args, Instant::now())
    }

    pub fn check_and_record_at(
        &self,
        run_id: &str,
        tool: &str,
        args: &Value,
        now: Instant,
    ) -> Result<(), LoopDetectedError> {
        let args_hash = sha256_hex(canonical_json(args).as_bytes());
        let key: LoopKey = (run_id.to_string(), tool.to_string(), args_hash);
        let mut history = self.history.lock().expect("loop detector lock");
        let times = history.entry(key).or_default();

        while let Some(&front) = times.front() {
            if now.saturating_duration_since(front) > self.window {
                times.pop_front();
            } else {
                break;
            }
        }

        if times.len() as u32 >= self.threshold {
            return Err(LoopDetectedError {
                threshold: self.threshold,
            });
        }
        times.push_back(now);
        Ok(())
    }
}
