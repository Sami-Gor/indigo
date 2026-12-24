//! Stage 3 sync backoff policy (pure, deterministic with an injected jitter
//! source).
//!
//! Full jitter:
//!   capped_ms = min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2^attempt)
//!   delay_ms  = uniform_integer(0, capped_ms)
//!
//! A valid server `Retry-After` overrides the computed delay for that attempt,
//! clamped to `BACKOFF_MAX_MS` (15 minutes); subsequent attempts resume local
//! jittered backoff. Backoff resets only on a successful sync response.
#![forbid(unsafe_code)]

/// Base delay before the first retry (1 second).
pub const BACKOFF_BASE_MS: u64 = 1_000;
/// Exponential multiplier per consecutive failure.
pub const BACKOFF_MULTIPLIER: u64 = 2;
/// Hard cap for both local backoff and server `Retry-After` (15 minutes).
pub const BACKOFF_MAX_MS: u64 = 15 * 60 * 1_000;
/// Consecutive failures before surfacing the degraded state.
pub const MAX_CONSECUTIVE_FAILURES: u32 = 8;
/// Minimum scheduler wakeup granularity when a jitter draw is zero.
pub const SCHEDULER_MIN_TICK_MS: u64 = 100;

/// Source of jitter draws; production uses `SplitMix64` seeded once from OS
/// entropy, tests inject deterministic implementations.
pub trait JitterSource {
    /// Return a uniform integer in `[0, max]` inclusive.
    fn uniform_inclusive(&mut self, max: u64) -> u64;
}

/// Deterministic SplitMix64 generator. Jitter is not security-critical, but
/// it must be unpredictable enough not to synchronize retries across clients;
/// production seeds it once from `getrandom`.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Seed from existing OS entropy (fallback constant if getrandom fails;
    /// jitter remains bounded and non-secret either way).
    pub fn from_os_entropy() -> Self {
        let mut bytes = [0u8; 8];
        if getrandom::fill(&mut bytes).is_ok() {
            Self::new(u64::from_le_bytes(bytes))
        } else {
            Self::new(0x9e37_79b9_7f4a_7c15)
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl JitterSource for SplitMix64 {
    fn uniform_inclusive(&mut self, max: u64) -> u64 {
        if max == 0 {
            return 0;
        }
        let range = max.saturating_add(1);
        (self.next_u64() % range).min(max)
    }
}

/// Capped exponential delay for a 0-based retry attempt (attempt 0 = 1 s).
pub fn capped_delay_ms(attempt: u32) -> u64 {
    let mut raw = BACKOFF_BASE_MS;
    for _ in 0..attempt {
        if raw >= BACKOFF_MAX_MS {
            return BACKOFF_MAX_MS;
        }
        raw = raw.saturating_mul(BACKOFF_MULTIPLIER);
    }
    raw.min(BACKOFF_MAX_MS)
}

/// Compute the delay for one attempt: a valid `Retry-After` wins for that
/// attempt (clamped to `BACKOFF_MAX_MS`); otherwise full jitter in
/// `[0, min(cap, base * 2^attempt)]`.
pub fn compute_delay_ms(
    attempt: u32,
    retry_after_ms: Option<u64>,
    jitter: &mut dyn JitterSource,
) -> u64 {
    if let Some(retry_after) = retry_after_ms {
        return retry_after.min(BACKOFF_MAX_MS);
    }
    let cap = capped_delay_ms(attempt);
    jitter.uniform_inclusive(cap).min(cap)
}

/// Sync backoff state. Only a successful sync response resets it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackoffState {
    consecutive_failures: u32,
    last_delay_ms: u64,
    degraded: bool,
}

impl BackoffState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn attempts(&self) -> u32 {
        self.consecutive_failures
    }

    pub fn last_delay_ms(&self) -> u64 {
        self.last_delay_ms
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded
    }

    /// Record a failed sync attempt and return the next delay. `retry_after_ms`
    /// applies only to this attempt; the next call uses local jitter unless the
    /// server supplies another header.
    pub fn on_failure(
        &mut self,
        retry_after_ms: Option<u64>,
        jitter: &mut dyn JitterSource,
    ) -> u64 {
        let delay = compute_delay_ms(self.consecutive_failures, retry_after_ms, jitter);
        self.last_delay_ms = delay;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
            self.degraded = true;
        }
        delay
    }

    /// Reset backoff and leave the degraded state. Call only after a successful
    /// sync response (HTTP 200 with a valid parsed sync body).
    pub fn on_success(&mut self) {
        self.consecutive_failures = 0;
        self.last_delay_ms = 0;
        self.degraded = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(u64);
    impl JitterSource for Fixed {
        fn uniform_inclusive(&mut self, max: u64) -> u64 {
            self.0.min(max)
        }
    }

    struct Sequence(Vec<u64>, usize);
    impl JitterSource for Sequence {
        fn uniform_inclusive(&mut self, max: u64) -> u64 {
            let v = self.0.get(self.1).copied().unwrap_or(0);
            self.1 += 1;
            v.min(max)
        }
    }

    #[test]
    fn capped_delay_grows_and_caps_at_15_minutes() {
        assert_eq!(capped_delay_ms(0), 1_000);
        assert_eq!(capped_delay_ms(1), 2_000);
        assert_eq!(capped_delay_ms(2), 4_000);
        assert_eq!(capped_delay_ms(9), 512_000);
        assert_eq!(capped_delay_ms(10), 900_000);
        assert_eq!(capped_delay_ms(64), BACKOFF_MAX_MS);
        assert_eq!(BACKOFF_MAX_MS, 900_000);
    }

    #[test]
    fn full_jitter_uses_injected_source_and_stays_bounded() {
        let mut zero = Fixed(0);
        assert_eq!(compute_delay_ms(0, None, &mut zero), 0);
        assert_eq!(compute_delay_ms(20, None, &mut zero), 0);

        let mut max = Fixed(u64::MAX);
        assert_eq!(compute_delay_ms(0, None, &mut max), 1_000);
        assert_eq!(compute_delay_ms(3, None, &mut max), 8_000);
        assert_eq!(compute_delay_ms(10, None, &mut max), BACKOFF_MAX_MS);

        let mut seq = Sequence(vec![7, 9_999, 123_456], 0);
        assert_eq!(compute_delay_ms(0, None, &mut seq), 7);
        assert_eq!(compute_delay_ms(2, None, &mut seq), 4_000); // clamped to 2^2 cap
        assert_eq!(compute_delay_ms(9, None, &mut seq), 123_456); // cap 512,000
    }

    #[test]
    fn retry_after_overrides_that_attempt_and_is_capped() {
        let mut jitter = Fixed(u64::MAX);
        let mut state = BackoffState::new();
        // Server value overrides local jitter for this attempt.
        assert_eq!(state.on_failure(Some(120_000), &mut jitter), 120_000);
        // Next attempt has no header -> local jitter resumes at attempt 1 (2 s).
        assert_eq!(state.on_failure(None, &mut jitter), 2_000);
        // Retry-After above the 15 min cap is clamped.
        assert_eq!(state.on_failure(Some(10_000_000), &mut jitter), BACKOFF_MAX_MS);
        // Zero Retry-After is honored (no busy assumption; caller applies tick).
        assert_eq!(state.on_failure(Some(0), &mut jitter), 0);
        assert_eq!(state.attempts(), 4);
    }

    #[test]
    fn reset_only_after_success() {
        let mut jitter = Fixed(u64::MAX);
        let mut state = BackoffState::new();
        for _ in 0..MAX_CONSECUTIVE_FAILURES {
            state.on_failure(None, &mut jitter);
        }
        assert_eq!(state.attempts(), MAX_CONSECUTIVE_FAILURES);
        assert!(state.is_degraded());
        assert_eq!(state.last_delay_ms(), 128_000); // attempt 7 cap: 1s * 2^7
        // A further failure does not reset.
        state.on_failure(None, &mut jitter);
        assert!(state.is_degraded());
        assert!(state.attempts() > MAX_CONSECUTIVE_FAILURES);
        // Only a successful sync response resets count, delay and degraded.
        state.on_success();
        assert_eq!(state.attempts(), 0);
        assert_eq!(state.last_delay_ms(), 0);
        assert!(!state.is_degraded());
        assert_eq!(state.on_failure(None, &mut jitter), 1_000);
    }

    #[test]
    fn splitmix64_is_deterministic_and_bounded() {
        let mut a = SplitMix64::new(42);
        let mut b = SplitMix64::new(42);
        for i in 0..100 {
            let max = if i == 0 { 0 } else { 1_000_000 };
            let x = a.uniform_inclusive(max);
            let y = b.uniform_inclusive(max);
            assert_eq!(x, y);
            assert!(x <= max);
        }
        let mut os = SplitMix64::from_os_entropy();
        assert!(os.uniform_inclusive(BACKOFF_MAX_MS) <= BACKOFF_MAX_MS);
    }
}
