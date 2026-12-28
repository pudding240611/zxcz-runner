//! Runner-owned output draining and bounded process-tree convergence.
//! Native process ownership remains in `webcodex-process`; this module does not own Jobs.
use super::output_text::{OutputTextDecoder, OutputTextSource};
use super::shutdown::lock_unpoison;
use std::io::Read;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use zxcz_core::runner_protocol::JOB_SNAPSHOT_STREAM_MAX_BYTES;
use zxcz_process::{GracefulTermination, ManagedChild};

const CLEANUP_DRAIN_MAX_CHUNKS_PER_PASS: usize = 64;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TrimmedTailStats {
    pub(crate) pre_truncated: bool,
    pub(crate) dropped_bytes: usize,
    pub(crate) dropped_newlines: usize,
}

impl TrimmedTailStats {
    pub(crate) fn record_trim(&mut self, dropped_bytes: usize, dropped_newlines: usize) {
        if dropped_bytes > 0 {
            self.pre_truncated = true;
            self.dropped_bytes = self.dropped_bytes.saturating_add(dropped_bytes);
            self.dropped_newlines = self.dropped_newlines.saturating_add(dropped_newlines);
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DrainedOutputStats {
    pub(crate) stdout: TrimmedTailStats,
    pub(crate) stderr: TrimmedTailStats,
}

fn trim_utf8_tail_in_place(buf: &mut String, max_bytes: usize) -> (usize, usize) {
    if buf.len() <= max_bytes {
        return (0, 0);
    }
    let mut start = buf.len() - max_bytes;
    while start < buf.len() && !buf.is_char_boundary(start) {
        start += 1;
    }
    let dropped_newlines = buf[..start].bytes().filter(|&b| b == b'\n').count();
    buf.drain(..start);
    (start, dropped_newlines)
}

#[derive(Debug)]
pub(crate) enum OutputChunk {
    Stdout(String),
    Stderr(String),
}

pub(crate) fn spawn_reader<R: Read + Send + 'static>(
    mut reader: R,
    tx: mpsc::SyncSender<OutputChunk>,
    stdout: bool,
    source: OutputTextSource,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        // A bounded channel plus fixed-size reads prevents a fast child (or
        // one enormous line) from retaining unbounded output in the runner
        // while a transport send is slow.
        let mut buf = [0_u8; 8 * 1024];
        let mut decoder = OutputTextDecoder::new(source);
        loop {
            match reader.read(&mut buf) {
                Ok(0) => {
                    let text = decoder.push(&[], true);
                    if !text.is_empty() {
                        let _ = if stdout {
                            tx.send(OutputChunk::Stdout(text))
                        } else {
                            tx.send(OutputChunk::Stderr(text))
                        };
                    }
                    break;
                }
                Ok(read) => {
                    let text = decoder.push(&buf[..read], false);
                    if !text.is_empty() {
                        let _ = if stdout {
                            tx.send(OutputChunk::Stdout(text))
                        } else {
                            tx.send(OutputChunk::Stderr(text))
                        };
                    }
                }
                Err(_) => {
                    let text = decoder.push(&[], true);
                    if !text.is_empty() {
                        let _ = if stdout {
                            tx.send(OutputChunk::Stdout(text))
                        } else {
                            tx.send(OutputChunk::Stderr(text))
                        };
                    }
                    break;
                }
            }
        }
    })
}

pub(crate) fn drain_output_chunks_bounded(
    rx: &mpsc::Receiver<OutputChunk>,
    stdout: &mut String,
    stderr: &mut String,
    max_chunks: usize,
    max_bytes_per_pass: usize,
) -> bool {
    let mut chunks = 0usize;
    let mut bytes = 0usize;
    while chunks < max_chunks && bytes < max_bytes_per_pass {
        match rx.try_recv() {
            Ok(OutputChunk::Stdout(text)) => {
                bytes = bytes.saturating_add(text.len());
                stdout.push_str(&text);
                chunks += 1;
            }
            Ok(OutputChunk::Stderr(text)) => {
                bytes = bytes.saturating_add(text.len());
                stderr.push_str(&text);
                chunks += 1;
            }
            Err(_) => return false,
        }
    }
    true
}

fn drain_output_chunks_pass(
    rx: &mpsc::Receiver<OutputChunk>,
    stdout: &mut String,
    stderr: &mut String,
) -> (bool, DrainedOutputStats) {
    let mut stats = DrainedOutputStats::default();
    let more = drain_output_chunks_bounded(
        rx,
        stdout,
        stderr,
        CLEANUP_DRAIN_MAX_CHUNKS_PER_PASS,
        JOB_SNAPSHOT_STREAM_MAX_BYTES,
    );
    let (out_bytes, out_nl) = trim_utf8_tail_in_place(stdout, JOB_SNAPSHOT_STREAM_MAX_BYTES);
    stats.stdout.record_trim(out_bytes, out_nl);
    let (err_bytes, err_nl) = trim_utf8_tail_in_place(stderr, JOB_SNAPSHOT_STREAM_MAX_BYTES);
    stats.stderr.record_trim(err_bytes, err_nl);
    (more, stats)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn drain_output_chunks(
    rx: &mpsc::Receiver<OutputChunk>,
    stdout: &mut String,
    stderr: &mut String,
) -> DrainedOutputStats {
    drain_output_chunks_pass(rx, stdout, stderr).1
}

/// Drain the bounded output channel while joining reader threads until
/// `deadline`. Draining and joining must progress together: a reader can be
/// blocked in `SyncSender::send` after the child exits, so waiting for the
/// reader before draining the channel creates a terminal-output race. Returns
/// the number of readers detached after the existing bounded cleanup deadline
/// together with any pre-truncation stats from tail trimming.
pub(crate) fn drain_and_join_reader_threads_until(
    mut readers: Vec<std::thread::JoinHandle<()>>,
    rx: &mpsc::Receiver<OutputChunk>,
    stdout: &mut String,
    stderr: &mut String,
    deadline: Instant,
) -> (usize, DrainedOutputStats) {
    let mut stats = DrainedOutputStats::default();
    let mut record = |pass: DrainedOutputStats| {
        stats
            .stdout
            .record_trim(pass.stdout.dropped_bytes, pass.stdout.dropped_newlines);
        stats
            .stderr
            .record_trim(pass.stderr.dropped_bytes, pass.stderr.dropped_newlines);
    };
    loop {
        record(drain_output_chunks_pass(rx, stdout, stderr).1);
        let mut index = 0;
        while index < readers.len() {
            if readers[index].is_finished() {
                let reader = readers.swap_remove(index);
                let _ = reader.join();
            } else {
                index += 1;
            }
        }
        if readers.is_empty() {
            // All reader threads have exited, so the bounded channel is closed.
            // Drain every remaining buffered chunk (trimming each pass to 64 KiB
            // and accumulating stats) so no right-side truncation occurs.
            loop {
                let (more, pass) = drain_output_chunks_pass(rx, stdout, stderr);
                record(pass);
                if !more {
                    break;
                }
            }
            return (0, stats);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            // Dropping a JoinHandle detaches it. The output channel is bounded,
            // so an abnormal pipe holder cannot retain unbounded runner memory
            // or block process shutdown.
            record(drain_output_chunks_pass(rx, stdout, stderr).1);
            return (readers.len(), stats);
        }
        std::thread::sleep(Duration::from_millis(10).min(remaining));
    }
}

/// Forcefully terminate the entire process tree owned by a job.
///
/// The platform detail (SIGKILL to a private process group on Unix,
/// `TerminateJobObject` on Windows) stays inside `webcodex-process`.
pub(crate) fn terminate_managed_tree(child: &Arc<Mutex<ManagedChild>>) -> Result<(), String> {
    lock_unpoison(child)
        .terminate_tree()
        .map_err(|error| error.to_string())
}

/// Request graceful tree termination, escalating to force termination where the
/// platform cannot deliver a graceful signal to the whole tree (Windows Job
/// Objects). An already-exited tree is idempotent success.
pub(crate) fn request_terminate_managed_tree(
    child: &Arc<Mutex<ManagedChild>>,
) -> Result<(), String> {
    // Bind the result first so the temporary `MutexGuard` is released before
    // the match arms: the Unsupported arm re-locks the same mutex, and a guard
    // still alive across the match would deadlock that re-lock.
    let outcome = lock_unpoison(child).request_terminate_tree();
    match outcome {
        Ok(GracefulTermination::Requested | GracefulTermination::AlreadyExited) => Ok(()),
        Ok(GracefulTermination::Unsupported) => terminate_managed_tree(child),
        Err(error) => Err(error.to_string()),
    }
}

/// Wait, bounded by `deadline`, until the managed process tree is empty.
///
/// Returns `Ok(true)` when the tree exited within the budget, `Ok(false)` when
/// the deadline elapsed first, and `Err` on a platform failure.
pub(crate) fn wait_managed_tree_exit(
    child: &Arc<Mutex<ManagedChild>>,
    deadline: Instant,
) -> Result<bool, String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Ok(false);
    }
    lock_unpoison(child)
        .wait_tree_exit(remaining)
        .map_err(|error| error.to_string())
}

/// Non-blocking probe: is the managed process tree still running?
///
/// Opportunistically reaps the direct child so a Unix zombie is not mistaken
/// for a live tree member. A busy lock or a platform probe failure is treated
/// conservatively as "still running".
pub(crate) fn managed_tree_running(child: &Arc<Mutex<ManagedChild>>) -> bool {
    let mut guard = match child.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::WouldBlock) => return true,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
    };
    if guard.try_wait().is_err() {
        return true;
    }
    match guard.try_tree_exit() {
        Ok(true) => false,
        Ok(false) => true,
        Err(_) => true,
    }
}

/// Complete a job step's tree lifecycle after the direct child's status has
/// been decided: give the tree a short bounded window to exit on its own,
/// force-terminate whatever remains, and confirm the tree emptied, so
/// pipe-holding descendants cannot stall the output readers forever.
pub(crate) fn cleanup_managed_tree(child: &Arc<Mutex<ManagedChild>>) {
    const NATURAL_EXIT_GRACE: Duration = Duration::from_millis(500);
    const FORCE_EXIT_GRACE: Duration = Duration::from_millis(500);
    let natural_deadline = Instant::now() + NATURAL_EXIT_GRACE;
    if !wait_managed_tree_exit(child, natural_deadline).unwrap_or(false) {
        let _ = terminate_managed_tree(child);
        let force_deadline = Instant::now() + FORCE_EXIT_GRACE;
        let _ = wait_managed_tree_exit(child, force_deadline);
    }
}

/// Best-effort bounded reap of the direct child. Returns `Ok(true)` once the
/// direct child has been reaped, `Ok(false)` if the deadline elapsed first
/// (including when another thread reaped it concurrently), and `Err` on a wait
/// failure. The lock is only ever taken briefly with `try_lock`.
pub(crate) fn reap_managed_direct_child(
    child: &Arc<Mutex<ManagedChild>>,
    deadline: Instant,
) -> Result<bool, String> {
    loop {
        let mut guard = match child.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(false),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        };
        match guard.try_wait() {
            Ok(Some(_)) => return Ok(true),
            Ok(None) => {}
            Err(error) => return Err(error.to_string()),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(10).min(remaining));
    }
}
