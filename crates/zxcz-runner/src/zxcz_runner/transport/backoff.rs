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

/// Apply bounded non-negative jitter (`0..=+20%`) for reconnect and polling
/// recovery sleeps. Uses exact nanosecond arithmetic added onto `delay` so the
/// result always stays within `[delay, delay * 1.20]` (saturating at
/// `Duration::MAX`) and never shrinks below `delay` for sub-millisecond, zero,
/// or extreme durations.
pub(super) fn apply_positive_jitter_percent(delay: Duration, offset_percent: u8) -> Duration {
    let pct = u128::from(offset_percent.min(20));
    if pct == 0 || delay.is_zero() {
        return delay;
    }
    let extra_nanos = delay.as_nanos().saturating_mul(pct) / 100;
    let extra_secs = (extra_nanos / 1_000_000_000).min(u64::MAX as u128) as u64;
    let extra_subsec_nanos = (extra_nanos % 1_000_000_000) as u32;
    delay.saturating_add(Duration::new(extra_secs, extra_subsec_nanos))
}

/// Pure random byte indices of an RFC 4122 UUID v4 (skipping byte 6 version
/// bits and byte 8 variant bits so rejection sampling has zero bit bias).
const UUID_V4_RANDOM_BYTE_INDICES: [usize; 14] = [0, 1, 2, 3, 4, 5, 7, 9, 10, 11, 12, 13, 14, 15];

fn sample_positive_jitter_percent_from_uuid_bytes(bytes: &[u8; 16]) -> Option<u8> {
    for index in UUID_V4_RANDOM_BYTE_INDICES {
        let byte = bytes[index];
        if byte < 252 {
            return Some(byte % 21);
        }
    }
    None
}

/// Sample an unbiased integer percentage in `0..=20` using rejection sampling
/// over pure random UUID v4 bytes (`252 = 21 * 12` avoids modulo bias).
fn sample_positive_jitter_percent() -> u8 {
    loop {
        if let Some(pct) =
            sample_positive_jitter_percent_from_uuid_bytes(&uuid::Uuid::new_v4().into_bytes())
        {
            return pct;
        }
    }
}

fn jittered_reconnect_delay(delay: Duration) -> Duration {
    apply_positive_jitter_percent(delay, sample_positive_jitter_percent())
}

pub(super) fn jittered_polling_recovery_delay(delay: Duration) -> Duration {
    apply_positive_jitter_percent(delay, sample_positive_jitter_percent())
}

/// Bounded exponential backoff with positive jitter (`0..=+20%`) for auto-mode
/// polling fallback attempts to re-promote back to a preferred stream
/// transport (QUIC/WebSocket). Prevents synchronized thundering-herd retries
/// across public networks when stream transports are persistently blocked.
#[derive(Debug, Clone)]
pub(super) struct AutoStreamPromotionBackoff {
    base: Duration,
    max: Duration,
    consecutive_fallbacks: u32,
}

impl AutoStreamPromotionBackoff {
    pub(super) fn new(base: Duration, max: Duration) -> Self {
        Self {
            base,
            max: max.max(base),
            consecutive_fallbacks: 0,
        }
    }

    pub(super) fn reset(&mut self) {
        self.consecutive_fallbacks = 0;
    }

    pub(super) fn next_base_delay(&mut self) -> Duration {
        let shift = self.consecutive_fallbacks.min(31);
        let factor = 1u32 << shift;
        let delay = self.base.saturating_mul(factor).min(self.max);
        self.consecutive_fallbacks = self.consecutive_fallbacks.saturating_add(1);
        delay
    }

    pub(super) fn next_jittered_delay(&mut self) -> Duration {
        let base = self.next_base_delay();
        apply_positive_jitter_percent(base, sample_positive_jitter_percent())
    }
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
        let should_emit = if self.repeat_count <= 2 {
            true
        } else if self.repeat_count <= 16 {
            self.repeat_count.is_power_of_two()
        } else {
            // Emit every 16th repeat even if `repeat_count` saturates at `u64::MAX`.
            self.suppressed_since_last_emit >= 15
        };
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
    let attempt = backoff.attempts;
    if emit_stderr {
        eprintln!(
            "zxcz-runner reconnect attempt scheduled transport={} attempt={} delay={}",
            transport,
            attempt,
            format_delay(delay)
        );
    }
    tracing::debug!(
        transport,
        attempt,
        delay_ms = delay.as_millis() as u64,
        "zxcz-runner reconnect attempt scheduled"
    );
    delay
}

pub(super) fn should_reset_backoff_after_session(elapsed: Duration) -> bool {
    elapsed >= RECONNECT_STABLE_RESET_AFTER
}

pub(super) fn reset_backoff_after_elapsed(backoff: &mut RetryBackoff, elapsed: Duration) -> bool {
    if should_reset_backoff_after_session(elapsed) {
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
    fn reconnect_jitter_stays_within_bounded_non_negative_twenty_percent_window() {
        let base = Duration::from_secs(10);
        assert_eq!(apply_positive_jitter_percent(base, 0), base);
        assert_eq!(
            apply_positive_jitter_percent(base, 20),
            Duration::from_secs(12)
        );
        // Out-of-range inputs clamp cleanly to [0, 20].
        assert_eq!(
            apply_positive_jitter_percent(base, 99),
            Duration::from_secs(12)
        );
        for _ in 0..64 {
            let sampled = jittered_reconnect_delay(Duration::from_secs(1));
            assert!(
                sampled >= Duration::from_secs(1) && sampled <= Duration::from_millis(1200),
                "reconnect jitter out of [1s, 1.2s]: {sampled:?}"
            );
        }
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

    #[test]
    fn flapping_disconnects_escalate_to_ceiling_while_stable_session_resets_precisely() {
        let mut backoff = RetryBackoff::new(&RECONNECT_BACKOFF_STEPS);
        let flapping = RECONNECT_STABLE_RESET_AFTER.saturating_sub(Duration::from_millis(1));
        let expected_ladder = [
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_secs(5),
            Duration::from_secs(10),
            Duration::from_secs(30),
            Duration::from_secs(30),
        ];
        for expected in expected_ladder {
            assert!(
                !reset_backoff_after_elapsed(&mut backoff, flapping),
                "sub-threshold flapping session must never reset backoff"
            );
            assert_eq!(backoff.next_delay(), expected);
        }

        // Saturating attempts at usize::MAX must keep the ceiling without wraparound.
        backoff.attempts = usize::MAX;
        assert_eq!(backoff.next_delay(), Duration::from_secs(30));
        assert_eq!(backoff.attempts, usize::MAX);

        // Reaching exact stable threshold resets precisely back to step 0.
        assert!(reset_backoff_after_elapsed(
            &mut backoff,
            RECONNECT_STABLE_RESET_AFTER
        ));
        assert_eq!(backoff.attempts, 0);
        assert_eq!(backoff.next_delay(), Duration::from_secs(1));
    }

    #[test]
    fn jitter_boundaries_never_overflow_or_drop_below_positive_base() {
        let ceiling = *RECONNECT_BACKOFF_STEPS.last().unwrap();
        assert_eq!(
            apply_positive_jitter_percent(ceiling, 0),
            Duration::from_secs(30)
        );
        assert_eq!(
            apply_positive_jitter_percent(ceiling, 20),
            Duration::from_secs(36)
        );

        let poll_ceiling = *POLLING_RECOVERY_BACKOFF_STEPS.last().unwrap();
        assert_eq!(
            apply_positive_jitter_percent(poll_ceiling, 0),
            Duration::from_secs(10)
        );
        assert_eq!(
            apply_positive_jitter_percent(poll_ceiling, 20),
            Duration::from_secs(12)
        );
        assert_eq!(
            apply_positive_jitter_percent(Duration::ZERO, 0),
            Duration::ZERO
        );
        assert_eq!(
            apply_positive_jitter_percent(Duration::ZERO, 20),
            Duration::ZERO
        );
        // Sub-millisecond durations must never be truncated below their base.
        let sub_ms = Duration::from_micros(1500);
        assert_eq!(apply_positive_jitter_percent(sub_ms, 0), sub_ms);
        assert_eq!(
            apply_positive_jitter_percent(sub_ms, 20),
            Duration::from_micros(1800)
        );
        assert_eq!(
            apply_positive_jitter_percent(Duration::from_millis(1), 0),
            Duration::from_millis(1)
        );
        // Extreme durations must saturate at Duration::MAX rather than shrinking below base.
        let near_max = Duration::from_millis(u64::MAX);
        assert!(apply_positive_jitter_percent(near_max, 20) >= near_max);
        assert_eq!(
            apply_positive_jitter_percent(Duration::MAX, u8::MAX),
            Duration::MAX
        );
    }

    #[test]
    fn repeated_error_log_throttle_retriggers_cleanly_after_recovery_and_saturates() {
        let mut throttle = RepeatedErrorLogThrottle::default();
        for _ in 0..10 {
            let _ = throttle.record("poll:503 service unavailable");
        }
        // Recovery clears key, repeat_count, and suppressed counter.
        throttle.reset();
        let mut retriggered = Vec::new();
        for attempt in 1..=8 {
            if let LogEmission::Emit { suppressed } =
                throttle.record("poll:503 service unavailable")
            {
                retriggered.push((attempt, suppressed));
            }
        }
        assert_eq!(retriggered, vec![(1, 0), (2, 0), (4, 1), (8, 3)]);

        // Saturating repeat_count at u64::MAX must never overflow or go permanently silent.
        throttle.repeat_count = u64::MAX;
        throttle.suppressed_since_last_emit = 14;
        assert_eq!(
            throttle.record("poll:503 service unavailable"),
            LogEmission::Suppress
        );
        assert_eq!(
            throttle.record("poll:503 service unavailable"),
            LogEmission::Emit { suppressed: 15 }
        );
        assert_eq!(throttle.repeat_count, u64::MAX);
    }

    #[test]
    fn lease_conflict_delay_clamps_partial_tail_and_stops_at_max_wait() {
        let mut backoff = RetryBackoff::new(&POLLING_RECOVERY_BACKOFF_STEPS);
        assert_eq!(
            next_lease_conflict_delay(
                &mut backoff,
                POLLING_LEASE_CONFLICT_MAX_WAIT - Duration::from_millis(200)
            ),
            Some(Duration::from_millis(200))
        );
        assert_eq!(
            next_lease_conflict_delay(&mut backoff, POLLING_LEASE_CONFLICT_MAX_WAIT),
            None
        );
    }

    #[test]
    fn auto_stream_promotion_backoff_escalates_caps_jitters_and_resets() {
        let mut backoff =
            AutoStreamPromotionBackoff::new(Duration::from_secs(30), Duration::from_secs(300));
        assert_eq!(backoff.next_base_delay(), Duration::from_secs(30));
        assert_eq!(backoff.next_base_delay(), Duration::from_secs(60));
        assert_eq!(backoff.next_base_delay(), Duration::from_secs(120));
        assert_eq!(backoff.next_base_delay(), Duration::from_secs(240));
        assert_eq!(backoff.next_base_delay(), Duration::from_secs(300));
        assert_eq!(backoff.next_base_delay(), Duration::from_secs(300));

        // Saturating fallback counter must stay capped at max without overflow.
        backoff.consecutive_fallbacks = u32::MAX;
        assert_eq!(backoff.next_base_delay(), Duration::from_secs(300));
        assert_eq!(backoff.consecutive_fallbacks, u32::MAX);

        // Reset restores initial interval after a stable stream session.
        backoff.reset();
        assert_eq!(backoff.next_base_delay(), Duration::from_secs(30));

        // Jittered promotion delay stays strictly within [base, base * 1.20].
        for _ in 0..64 {
            let mut probe =
                AutoStreamPromotionBackoff::new(Duration::from_secs(30), Duration::from_secs(300));
            let delay = probe.next_jittered_delay();
            assert!(
                delay >= Duration::from_secs(30) && delay <= Duration::from_secs(36),
                "promotion jitter out of [30s, 36s]: {delay:?}"
            );
        }

        // Misconfigured max < base clamps to base instead of shrinking below base.
        let mut clamped =
            AutoStreamPromotionBackoff::new(Duration::from_secs(60), Duration::from_secs(10));
        assert_eq!(clamped.next_base_delay(), Duration::from_secs(60));
    }

    #[test]
    fn positive_jitter_sampler_always_stays_within_zero_to_twenty_percent() {
        for _ in 0..256 {
            let pct = sample_positive_jitter_percent();
            assert!(pct <= 20, "jitter percent out of [0, 20]: {pct}");
        }

        // Fixed version (byte 6) and variant (byte 8) bytes must be skipped even
        // when all 14 pure random bytes are >= 252.
        let mut all_rejected = [255u8; 16];
        all_rejected[6] = 0x40;
        all_rejected[8] = 0x80;
        assert_eq!(
            sample_positive_jitter_percent_from_uuid_bytes(&all_rejected),
            None
        );

        let mut last_random_accepted = all_rejected;
        last_random_accepted[15] = 41; // 41 % 21 == 20
        assert_eq!(
            sample_positive_jitter_percent_from_uuid_bytes(&last_random_accepted),
            Some(20)
        );
    }
}
