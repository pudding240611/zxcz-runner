//! Presentation-only normalization for captured process output.
//!
//! Execution state, identity, retry, and lifecycle decisions do not belong in
//! this module. Callers provide already-captured bytes and choose whether they
//! came from a local process or a remote SSH byte stream.

const LONG_TRUNCATION_MARKER: &str = "[output truncated]\n";
const SHORT_TRUNCATION_MARKER: &str = "[...]\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutputTextSource {
    LocalProcess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecodePolicy {
    Utf8Lossy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FullStreamUtf8Validity {
    Valid,
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeadingBom {
    None,
    Utf8,
    Utf16Le,
    Utf16Be,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CapturedOutputEncoding {
    pub(crate) full_stream_utf8: FullStreamUtf8Validity,
    pub(crate) leading_bom: LeadingBom,
}

impl OutputTextSource {
    fn policy(self) -> DecodePolicy {
        match self {
            Self::LocalProcess => DecodePolicy::Utf8Lossy,
        }
    }
}

/// Decode a complete retained byte buffer, normalize its presentation, and
/// enforce the final UTF-8 byte budget. `raw_truncated` records truncation that
/// occurred during byte capture even when transcoding makes the retained text
/// shorter than `max_output_bytes`.
pub(crate) fn normalize_output_text(
    bytes: &[u8],
    raw_truncated: bool,
    max_output_bytes: usize,
    source: OutputTextSource,
) -> String {
    normalize_output_text_with_policy(bytes, raw_truncated, max_output_bytes, source.policy())
}

pub(crate) fn normalize_captured_output_text_with_truncation(
    bytes: &[u8],
    raw_truncated: bool,
    max_output_bytes: usize,
    source: OutputTextSource,
    _encoding: CapturedOutputEncoding,
) -> (String, bool) {
    let mut decoded = match source.policy() {
        DecodePolicy::Utf8Lossy => String::from_utf8_lossy(bytes).into_owned(),
    };
    if crate::zxcz_runner::host_privacy::runtime_redaction_enabled() {
        decoded = crate::zxcz_runner::host_privacy::redact_command_output_with_truncation(
            &decoded,
            raw_truncated,
        );
    }
    let presentation_truncated = decoded.len() > max_output_bytes;
    (
        bound_presented_text(&decoded, max_output_bytes, raw_truncated),
        raw_truncated || presentation_truncated,
    )
}

/// Shell-only presentation normalizer with deterministic high-noise folding and
/// reversible redacted log spilling into `<cwd_path>/.command-logs/`.
pub(crate) fn normalize_shell_output_text_with_folding(
    bytes: &[u8],
    raw_truncated: bool,
    max_output_bytes: usize,
    source: OutputTextSource,
    encoding: CapturedOutputEncoding,
    cwd_path: Option<&std::path::Path>,
    exit_code: Option<i32>,
) -> (String, bool) {
    normalize_shell_output_text_with_folding_and_limits(
        bytes,
        raw_truncated,
        max_output_bytes,
        source,
        encoding,
        cwd_path,
        exit_code,
        crate::zxcz_runner::output_fold::CommandLogLimits::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn normalize_shell_output_text_with_folding_and_limits(
    bytes: &[u8],
    raw_truncated: bool,
    max_output_bytes: usize,
    source: OutputTextSource,
    _encoding: CapturedOutputEncoding,
    cwd_path: Option<&std::path::Path>,
    exit_code: Option<i32>,
    log_limits: crate::zxcz_runner::output_fold::CommandLogLimits,
) -> (String, bool) {
    let decoded = match source.policy() {
        DecodePolicy::Utf8Lossy => String::from_utf8_lossy(bytes).into_owned(),
    };
    let runtime_redaction = crate::zxcz_runner::host_privacy::runtime_redaction_enabled();
    let presented_source = if runtime_redaction {
        crate::zxcz_runner::host_privacy::redact_command_output_with_truncation(
            &decoded,
            raw_truncated,
        )
    } else {
        decoded.clone()
    };

    let fold = crate::zxcz_runner::output_fold::fold_command_output(&presented_source, exit_code);
    let presentation_truncated = fold.text.len() > max_output_bytes;
    let needs_spill = fold.did_fold || raw_truncated || presentation_truncated;

    // Reserve enough room for the pointer line before spilling so we never
    // write an orphan log file whose pointer would be truncated away.
    const MIN_BODY_RESERVE_BYTES: usize = 32;
    let est_pointer_bytes = crate::zxcz_runner::output_fold::estimated_max_pointer_bytes(
        fold.folded_lines,
        fold.total_lines,
        raw_truncated,
    );
    let can_fit_pointer =
        max_output_bytes >= est_pointer_bytes.saturating_add(MIN_BODY_RESERVE_BYTES);

    let spilled_rel_path = if needs_spill && can_fit_pointer {
        cwd_path.and_then(|cwd| {
            // Security invariant: disk log payload is ALWAYS redacted via
            // host_privacy (including right-boundary unterminated credential
            // prefix scrubbing when the stream does not end with a newline),
            // even when runtime_redaction_enabled() is false.
            let base_redacted = if runtime_redaction {
                std::borrow::Cow::Borrowed(presented_source.as_str())
            } else {
                std::borrow::Cow::Owned(
                    crate::zxcz_runner::host_privacy::redact_command_output_with_truncation(
                        &decoded,
                        raw_truncated,
                    ),
                )
            };
            let redacted_for_spill =
                scrub_unterminated_trailing_credential_prefix(&base_redacted, raw_truncated);
            crate::zxcz_runner::output_fold::spill_redacted_command_log(
                cwd,
                &redacted_for_spill,
                log_limits,
            )
            .ok()
        })
    } else {
        None
    };

    let pointer_opt = crate::zxcz_runner::output_fold::format_log_pointer(
        fold.folded_lines,
        fold.total_lines,
        raw_truncated,
        spilled_rel_path.as_deref(),
    );

    if let Some(pointer) = pointer_opt {
        let mut suffix = String::with_capacity(pointer.len() + 2);
        suffix.push('\n');
        suffix.push_str(&pointer);
        suffix.push('\n');
        if max_output_bytes >= suffix.len().saturating_add(MIN_BODY_RESERVE_BYTES) {
            let needs_leading_newline = !fold.text.is_empty() && !fold.text.ends_with('\n');
            let pointer_block = if needs_leading_newline {
                suffix.as_str()
            } else {
                &suffix[1..]
            };
            let body_budget = max_output_bytes.saturating_sub(pointer_block.len());
            let body_truncated = fold.text.len() > body_budget;
            let mut bounded_body =
                bound_presented_text(&fold.text, body_budget, raw_truncated || body_truncated);
            if !bounded_body.is_empty() && !bounded_body.ends_with('\n') {
                // Re-budget by 1 byte if needed so the pointer always starts on
                // its own line without exceeding `max_output_bytes`.
                let sep_budget = max_output_bytes.saturating_sub(suffix.len());
                bounded_body = bound_presented_text(
                    &fold.text,
                    sep_budget,
                    raw_truncated || fold.text.len() > sep_budget,
                );
                if !bounded_body.is_empty() && !bounded_body.ends_with('\n') {
                    bounded_body.push('\n');
                }
                bounded_body.push_str(&pointer);
                bounded_body.push('\n');
            } else {
                bounded_body.push_str(&pointer);
                bounded_body.push('\n');
            }
            debug_assert!(bounded_body.len() <= max_output_bytes);
            return (bounded_body, raw_truncated || body_truncated);
        }
    }

    let final_truncated = raw_truncated || fold.text.len() > max_output_bytes;
    (
        bound_presented_text(&fold.text, max_output_bytes, raw_truncated),
        final_truncated,
    )
}

/// Redact a potentially unterminated trailing line (no trailing `\n`) using
/// `host_privacy`'s native right-boundary credential prefix scrubber (covering
/// both URL-prefixed and bare registered proxy credential prefixes) without
/// leaving any streaming holdback state behind.
fn scrub_unterminated_trailing_credential_prefix(
    text: &str,
    raw_truncated: bool,
) -> std::borrow::Cow<'_, str> {
    if text.is_empty() || text.ends_with('\n') {
        return std::borrow::Cow::Borrowed(text);
    }
    let tail_start = text.rfind('\n').map_or(0, |idx| idx + 1);
    let tail = &text[tail_start..];
    let mut privacy = crate::zxcz_runner::host_privacy::active_host_privacy_config();
    privacy.redact_host_fingerprints = true;
    let mut update = zxcz_core::runner_protocol::RunnerJobUpdateRequest {
        client_id: String::new(),
        runner_instance_id: String::new(),
        job_id: String::new(),
        request_id: None,
        update_seq: None,
        status: String::new(),
        stdout_chunk: None,
        stderr_chunk: None,
        log_snapshot: Some(zxcz_core::runner_protocol::ShellJobLogSnapshot {
            stdout: zxcz_core::runner_protocol::ShellJobStreamSnapshot {
                tail: tail.to_string(),
                truncated: raw_truncated && tail_start == 0,
                ..Default::default()
            },
            stderr: zxcz_core::runner_protocol::ShellJobStreamSnapshot::default(),
        }),
        exit_code: None,
        duration_ms: None,
        error: None,
        // `finished: false` instructs `host_privacy::redact_job_update` to run
        // its native `right_unterminated = true` trailing credential prefix
        // scrubber on `log_snapshot.stdout.tail`.
        finished: false,
        command_execution_state: None,
        validation_progress: None,
        test_count_evidence: None,
        format_mutation: None,
        build_artifacts: None,
        activity: None,
    };
    crate::zxcz_runner::host_privacy::redact_job_update(&mut update, &privacy);
    let scrubbed_tail = update
        .log_snapshot
        .map(|s| s.stdout.tail)
        .unwrap_or_else(|| tail.to_string());

    // Also scrub any unterminated URL/auth scheme prefix that has not yet
    // reached `@host` or been registered as a full credential token.
    let lower = scrubbed_tail.to_ascii_lowercase();
    const CREDENTIAL_PREFIX_MARKERS: &[&str] = &[
        "http://",
        "https://",
        "socks5h://",
        "socks5://",
        "socks4://",
        "socks://",
        "ws://",
        "wss://",
        "ftp://",
        "authorization:",
        "bearer ",
        "basic ",
        "proxy=",
    ];
    let final_tail = if let Some(rel_idx) = CREDENTIAL_PREFIX_MARKERS
        .iter()
        .filter_map(|marker| lower.find(marker))
        .min()
    {
        let mut s = String::with_capacity(rel_idx + 32);
        s.push_str(&scrubbed_tail[..rel_idx]);
        s.push_str("[REDACTED_HOST_CREDENTIAL]");
        s
    } else {
        scrubbed_tail
    };

    if final_tail == tail {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(tail_start + final_tail.len());
    out.push_str(&text[..tail_start]);
    out.push_str(&final_tail);
    std::borrow::Cow::Owned(out)
}

fn normalize_output_text_with_policy(
    bytes: &[u8],
    raw_truncated: bool,
    max_output_bytes: usize,
    policy: DecodePolicy,
) -> String {
    let mut decoded = match policy {
        DecodePolicy::Utf8Lossy => String::from_utf8_lossy(bytes).into_owned(),
    };
    if crate::zxcz_runner::host_privacy::runtime_redaction_enabled() {
        decoded = crate::zxcz_runner::host_privacy::redact_command_output_with_truncation(
            &decoded,
            raw_truncated,
        );
    }
    bound_presented_text(&decoded, max_output_bytes, raw_truncated)
}

/// Append Runner-generated text without allowing it to bypass the same final
/// UTF-8 output budget as captured child output.
pub(crate) fn append_bounded_text(
    target: &mut String,
    suffix: &str,
    max_output_bytes: usize,
) -> bool {
    if !target.is_empty() && !target.ends_with('\n') {
        target.push('\n');
    }
    target.push_str(suffix);
    let truncated = target.len() > max_output_bytes;
    *target = bound_presented_text(target, max_output_bytes, false);
    truncated
}

fn truncation_marker(max_bytes: usize) -> &'static str {
    if max_bytes >= LONG_TRUNCATION_MARKER.len() {
        LONG_TRUNCATION_MARKER
    } else if max_bytes >= SHORT_TRUNCATION_MARKER.len() {
        SHORT_TRUNCATION_MARKER
    } else {
        ""
    }
}

fn bound_presented_text(text: &str, max_bytes: usize, force_truncated: bool) -> String {
    if !force_truncated && text.len() <= max_bytes {
        return text.to_string();
    }
    if max_bytes == 0 {
        return String::new();
    }
    let marker = truncation_marker(max_bytes);
    let tail_budget = max_bytes.saturating_sub(marker.len());
    let mut start = text.len().saturating_sub(tail_budget);
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    if marker.is_empty() {
        if tail_budget == 0 {
            return String::new();
        }
        return text[start..].to_string();
    }
    let mut output = String::with_capacity(max_bytes);
    output.push_str(marker);
    output.push_str(&text[start..]);
    output
}

/// Incremental decoder for one stdout or stderr stream.
///
/// The only retained undecoded state is an incomplete UTF-8 scalar (at most
/// three bytes).
#[derive(Debug)]
pub(crate) struct OutputTextDecoder {
    pending: Vec<u8>,
}

impl OutputTextDecoder {
    pub(crate) fn new(source: OutputTextSource) -> Self {
        let _ = source.policy();
        Self {
            pending: Vec::with_capacity(3),
        }
    }

    /// Decode the next bytes. `end_of_stream` flushes malformed or incomplete
    /// decoder state deterministically.
    pub(crate) fn push(&mut self, bytes: &[u8], end_of_stream: bool) -> String {
        let pending = std::mem::replace(&mut self.pending, Vec::with_capacity(3));
        let (next, output) = decode_utf8_stream(pending, bytes, end_of_stream);
        self.pending = next;
        output
    }

    #[cfg(test)]
    fn pending_state_bytes(&self) -> usize {
        self.pending.len()
    }
}

fn decode_utf8_stream(
    mut pending: Vec<u8>,
    bytes: &[u8],
    end_of_stream: bool,
) -> (Vec<u8>, String) {
    pending.extend_from_slice(bytes);
    let mut output = String::new();
    loop {
        match std::str::from_utf8(&pending) {
            Ok(text) => {
                output.push_str(text);
                pending.clear();
                break;
            }
            Err(error) => {
                let valid_up_to = error.valid_up_to();
                if valid_up_to > 0 {
                    let valid = std::str::from_utf8(&pending[..valid_up_to])
                        .expect("valid_up_to identifies valid UTF-8");
                    output.push_str(valid);
                    pending.drain(..valid_up_to);
                }
                if let Some(error_len) = error.error_len() {
                    pending.drain(..error_len);
                    output.push('\u{fffd}');
                    continue;
                }
                if end_of_stream {
                    output.push_str(&String::from_utf8_lossy(&pending));
                    pending.clear();
                }
                break;
            }
        }
    }
    (pending, output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase_f_ascii_and_empty_output_remain_identical() {
        assert_eq!(
            normalize_output_text(
                b"plain ASCII\n",
                false,
                1024,
                OutputTextSource::LocalProcess
            ),
            "plain ASCII\n"
        );
        assert_eq!(
            normalize_output_text(b"", false, 1024, OutputTextSource::LocalProcess),
            ""
        );
    }

    #[test]
    fn phase_f_valid_utf8_unicode_wins_exactly() {
        for text in ["中文", "🙂 e\u{301}"] {
            let output =
                normalize_output_text(text.as_bytes(), false, 1024, OutputTextSource::LocalProcess);
            assert_eq!(output, text);
            assert!(!output.contains('\u{fffd}'));
        }
    }

    #[test]
    fn phase_f_stream_reconstructs_split_utf8_scalar() {
        let bytes = "🙂".as_bytes();
        let mut decoder = OutputTextDecoder::new(OutputTextSource::LocalProcess);
        assert_eq!(decoder.push(&bytes[..2], false), "");
        assert_eq!(decoder.push(&bytes[2..], true), "🙂");
    }

    #[test]
    fn phase_f_truncation_never_slices_utf8_scalar() {
        let output = normalize_output_text(
            "🙂🙂🙂🙂".as_bytes(),
            false,
            15,
            OutputTextSource::LocalProcess,
        );
        assert!(output.len() <= 15);
        assert!(std::str::from_utf8(output.as_bytes()).is_ok());
    }

    #[test]
    fn phase_f_large_malformed_input_stays_bounded() {
        let output = normalize_output_text(
            &vec![0xFF; 1_000_000],
            false,
            4096,
            OutputTextSource::LocalProcess,
        );
        assert!(output.len() <= 4096);
        assert!(std::str::from_utf8(output.as_bytes()).is_ok());
    }

    #[test]
    fn phase_f_streaming_decoder_pending_state_is_tiny() {
        let mut decoder = OutputTextDecoder::new(OutputTextSource::LocalProcess);
        for byte in "🙂".as_bytes().iter().copied().take(3) {
            let _ = decoder.push(&[byte], false);
            assert!(decoder.pending_state_bytes() <= 3);
        }
    }

    #[test]
    fn phase_f_unix_policy_keeps_existing_utf8_lossy_contract() {
        let bytes = b"a\r\n\xff";
        let output = normalize_output_text(bytes, false, 1024, OutputTextSource::LocalProcess);
        assert_eq!(output, "a\r\n\u{fffd}");
    }

    #[test]
    fn phase_f_append_generated_text_remains_bounded() {
        let mut output = "🙂".repeat(100);
        append_bounded_text(&mut output, "command timed out", 64);
        assert!(output.len() <= 64);
        assert!(std::str::from_utf8(output.as_bytes()).is_ok());
    }
}
