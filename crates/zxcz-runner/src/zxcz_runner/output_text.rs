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
    encoding: CapturedOutputEncoding,
) -> (String, bool) {
    let default_dir = crate::zxcz_runner::output_fold::default_command_logs_dir();
    normalize_captured_output_text_with_log_dir(
        bytes,
        raw_truncated,
        max_output_bytes,
        source,
        encoding,
        Some(default_dir.as_path()),
        crate::zxcz_runner::output_fold::CommandLogLimits::default(),
    )
}

pub(crate) fn normalize_captured_output_text_with_log_dir(
    bytes: &[u8],
    raw_truncated: bool,
    max_output_bytes: usize,
    source: OutputTextSource,
    _encoding: CapturedOutputEncoding,
    log_dir: Option<&std::path::Path>,
    log_limits: crate::zxcz_runner::output_fold::CommandLogLimits,
) -> (String, bool) {
    let mut decoded = match source.policy() {
        DecodePolicy::Utf8Lossy => String::from_utf8_lossy(bytes).into_owned(),
    };
    // Security invariant: host_privacy redaction MUST run before folding and
    // before spilling any full log to disk.
    if crate::zxcz_runner::host_privacy::runtime_redaction_enabled() {
        decoded = crate::zxcz_runner::host_privacy::redact_command_output_with_truncation(
            &decoded,
            raw_truncated,
        );
    }

    let fold = crate::zxcz_runner::output_fold::fold_command_output(&decoded);
    let presentation_truncated = fold.text.len() > max_output_bytes;
    let needs_spill = fold.did_fold || raw_truncated || presentation_truncated;

    let spilled_path = if needs_spill {
        log_dir.and_then(|dir| {
            crate::zxcz_runner::output_fold::spill_redacted_command_log(dir, &decoded, log_limits)
                .ok()
        })
    } else {
        None
    };

    let mut presented = fold.text;
    if let Some(pointer) = crate::zxcz_runner::output_fold::format_log_pointer(
        fold.folded_lines,
        fold.total_lines,
        spilled_path.as_deref(),
    ) {
        // Only append the pointer when the budget has enough room so tiny
        // byte-budget callers do not lose the actual command output tail.
        if max_output_bytes >= pointer.len().saturating_add(64) {
            if !presented.is_empty() && !presented.ends_with('\n') {
                presented.push('\n');
            }
            presented.push_str(&pointer);
            presented.push('\n');
        }
    }

    let final_truncated = raw_truncated || presented.len() > max_output_bytes;
    (
        bound_presented_text(&presented, max_output_bytes, raw_truncated),
        final_truncated,
    )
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
