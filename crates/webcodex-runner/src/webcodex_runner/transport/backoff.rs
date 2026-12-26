//! Bounded polling and stream reconnect backoff.

use super::*;

#[derive(Debug, Clone)]
pub(super) struct PollingIdleBackoff {
    pub(super) initial: Duration,
    pub(super) next_step: usize,
    pub(super) first: bool,
}

impl PollingIdleBackoff {
    pub(super) fn new(initial: Duration) -> Self {
        Self {
            initial,
            next_step: 0,
            first: true,
        }
    }

    pub(super) fn reset(&mut self) {
        self.next_step = 0;
        self.first = true;
    }

    pub(super) fn next_delay(&mut self) -> Duration {
        if self.first {
            self.first = false;
            return self.initial;
        }
        while let Some(step) = POLLING_IDLE_BACKOFF_STEPS.get(self.next_step).copied() {
            self.next_step += 1;
            if step > self.initial {
                return step;
            }
        }
        self.initial.max(
            *POLLING_IDLE_BACKOFF_STEPS
                .last()
                .expect("polling idle backoff is non-empty"),
        )
    }
}

pub(super) fn polling_idle_delay(
    backoff: &mut PollingIdleBackoff,
    ran_request: bool,
) -> Option<Duration> {
    if ran_request {
        backoff.reset();
        None
    } else {
        Some(backoff.next_delay())
    }
}

#[derive(Debug, Clone)]
pub(super) struct RetryBackoff {
    pub(super) attempts: usize,
    pub(super) steps: &'static [Duration],
}

impl RetryBackoff {
    pub(super) fn new(steps: &'static [Duration]) -> Self {
        Self { attempts: 0, steps }
    }

    pub(super) fn reset(&mut self) {
        self.attempts = 0;
    }

    pub(super) fn next_delay(&mut self) -> Duration {
        let delay = self
            .steps
            .get(self.attempts)
            .copied()
            .unwrap_or_else(|| *self.steps.last().expect("retry backoff is non-empty"));
        self.attempts = self.attempts.saturating_add(1);
        delay
    }
}

pub(super) fn next_lease_conflict_delay(
    backoff: &mut RetryBackoff,
    elapsed: Duration,
) -> Option<Duration> {
    if elapsed >= POLLING_LEASE_CONFLICT_MAX_WAIT {
        return None;
    }
    Some(
        backoff
            .next_delay()
            .min(POLLING_LEASE_CONFLICT_MAX_WAIT.saturating_sub(elapsed)),
    )
}

pub(super) fn format_delay(delay: Duration) -> String {
    if delay.as_millis().is_multiple_of(1000) {
        format!("{}s", delay.as_secs())
    } else {
        format!("{}ms", delay.as_millis())
    }
}

pub(super) fn apply_jitter_percent(delay: Duration, offset_percent: i8) -> Duration {
    let clamped = i64::from(offset_percent.clamp(-20, 20));
    let base_ms = delay.as_millis().min(i64::MAX as u128) as i64;
    let adjusted = base_ms.saturating_mul(100 + clamped) / 100;
    Duration::from_millis(adjusted.max(1) as u64)
}

/// Apply bounded non-negative jitter (`0..=+20%`) for polling recovery sleeps.
/// Spreads multi-container retries without ever sleeping less than the
/// configured base backoff step.
pub(super) fn apply_positive_jitter_percent(delay: Duration, offset_percent: u8) -> Duration {
    let clamped = u64::from(offset_percent.min(20));
    let base_ms = delay.as_millis().min(u64::MAX as u128) as u64;
    let adjusted = base_ms.saturating_mul(100 + clamped) / 100;
    Duration::from_millis(adjusted.max(1))
}

fn jittered_reconnect_delay(delay: Duration) -> Duration {
    let sample = uuid::Uuid::new_v4().as_bytes()[0];
    let offset_percent = (sample % 41) as i8 - 20;
    apply_jitter_percent(delay, offset_percent)
}

pub(super) fn jittered_polling_recovery_delay(delay: Duration) -> Duration {
    let sample = uuid::Uuid::new_v4().as_bytes()[0];
    let offset_percent = sample % 21;
    apply_positive_jitter_percent(delay, offset_percent)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LogEmission {
    Emit { suppressed: u64 },
    Suppress,
}

/// Fixed-memory per-supervisor throttle that prevents repeated identical
/// reconnect/polling errors from flooding container logs during prolonged
/// outages while preserving immediate reporting on first failure, error
/// transitions, and recovery resets.
#[derive(Debug, Default, Clone)]
pub(super) struct RepeatedErrorLogThrottle {
    last_key: Option<String>,
    repeat_count: u64,
    suppressed_since_last_emit: u64,
}

impl RepeatedErrorLogThrottle {
    pub(super) fn record(&mut self, key: &str) -> LogEmission {
        if self.last_key.as_deref() != Some(key) {
            self.last_key = Some(key.to_string());
            self.repeat_count = 1;
            self.suppressed_since_last_emit = 0;
            return LogEmission::Emit { suppressed: 0 };
        }
        self.repeat_count = self.repeat_count.saturating_add(1);
        let should_emit = self.repeat_count <= 2
            || (self.repeat_count <= 16 && self.repeat_count.is_power_of_two())
            || self.repeat_count.is_multiple_of(16);
        if should_emit {
            let suppressed = self.suppressed_since_last_emit;
            self.suppressed_since_last_emit = 0;
            LogEmission::Emit { suppressed }
        } else {
            self.suppressed_since_last_emit = self.suppressed_since_last_emit.saturating_add(1);
            LogEmission::Suppress
        }
    }

    pub(super) fn reset(&mut self) {
        self.last_key = None;
        self.repeat_count = 0;
        self.suppressed_since_last_emit = 0;
    }
}

pub(super) fn format_suppressed_suffix(suppressed: u64) -> String {
    if suppressed == 0 {
        String::new()
    } else {
        format!(" (suppressed={suppressed})")
    }
}

pub(super) fn schedule_reconnect(
    transport: &str,
    backoff: &mut RetryBackoff,
    emit_stderr: bool,
) -> Duration {
    let delay = jittered_reconnect_delay(backoff.next_delay());
    if emit_stderr {
        eprintln!(
            "webcodex-runner reconnect attempt scheduled transport={} delay={}",
            transport,
            format_delay(delay)
        );
    }
    tracing::debug!(
        transport,
        delay_ms = delay.as_millis() as u64,
        "webcodex-runner reconnect attempt scheduled"
    );
    delay
}

pub(super) fn should_reset_backoff_after_session(elapsed: Duration) -> bool {
    elapsed >= RECONNECT_STABLE_RESET_AFTER
}

pub(super) fn reset_backoff_after_stable_session(
    backoff: &mut RetryBackoff,
    started_at: Instant,
) -> bool {
    if should_reset_backoff_after_session(started_at.elapsed()) {
        backoff.reset();
        true
    } else {
        false
    }
}

#[cfg(test)]
mod jitter_tests {
    use super::*;

    #[test]
    fn reconnect_jitter_stays_within_bounded_twenty_percent_window() {
        let base = Duration::from_secs(10);
        assert_eq!(apply_jitter_percent(base, -20), Duration::from_secs(8));
        assert_eq!(apply_jitter_percent(base, 0), Duration::from_secs(10));
        assert_eq!(apply_jitter_percent(base, 20), Duration::from_secs(12));
        // Out-of-range inputs clamp cleanly to [-20, 20].
        assert_eq!(apply_jitter_percent(base, -99), Duration::from_secs(8));
        assert_eq!(apply_jitter_percent(base, 99), Duration::from_secs(12));
        assert_eq!(
            apply_jitter_percent(Duration::from_millis(1), -20),
            Duration::from_millis(1)
        );
    }

    #[test]
    fn polling_recovery_jitter_never_sleeps_below_base_and_caps_at_plus_twenty_percent() {
        let base = Duration::from_millis(500);
        assert_eq!(apply_positive_jitter_percent(base, 0), base);
        assert_eq!(
            apply_positive_jitter_percent(base, 20),
            Duration::from_millis(600)
        );
        assert_eq!(
            apply_positive_jitter_percent(base, 99),
            Duration::from_millis(600)
        );
        for _ in 0..32 {
            let sampled = jittered_polling_recovery_delay(base);
            assert!(sampled >= base && sampled <= Duration::from_millis(600));
        }
    }

    #[test]
    fn stable_session_threshold_distinguishes_flapping_from_healthy_sessions() {
        assert!(!should_reset_backoff_after_session(
            RECONNECT_STABLE_RESET_AFTER.saturating_sub(Duration::from_millis(1))
        ));
        assert!(should_reset_backoff_after_session(
            RECONNECT_STABLE_RESET_AFTER
        ));
        assert!(should_reset_backoff_after_session(
            RECONNECT_STABLE_RESET_AFTER + Duration::from_secs(300)
        ));
    }

    #[test]
    fn repeated_error_log_throttle_reduces_noise_and_resets_on_change_or_recovery() {
        let mut throttle = RepeatedErrorLogThrottle::default();
        let mut emitted = Vec::new();
        for attempt in 1..=33 {
            if let LogEmission::Emit { suppressed } = throttle.record("websocket:connection reset")
            {
                emitted.push((attempt, suppressed));
            }
        }
        assert_eq!(
            emitted,
            vec![(1, 0), (2, 0), (4, 1), (8, 3), (16, 7), (32, 15)]
        );
        assert_eq!(format_suppressed_suffix(0), "");
        assert_eq!(format_suppressed_suffix(7), " (suppressed=7)");

        // Error transition emits immediately with zero suppression carry-over.
        assert_eq!(
            throttle.record("websocket:tls handshake eof"),
            LogEmission::Emit { suppressed: 0 }
        );
        // Recovery reset clears state so the next occurrence of any error emits immediately.
        throttle.reset();
        assert_eq!(
            throttle.record("websocket:tls handshake eof"),
            LogEmission::Emit { suppressed: 0 }
        );
    }
}
