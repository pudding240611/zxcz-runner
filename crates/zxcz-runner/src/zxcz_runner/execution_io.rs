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

fn append_utf8_tail_bounded(buf: &mut String, chunk: &str, max_bytes: usize) -> (usize, usize) {
    if chunk.is_empty() {
        return (0, 0);
    }
    let (dropped_bytes, dropped_newlines) = if chunk.len() >= max_bytes {
        let old_bytes = buf.len();
        let old_newlines = buf.bytes().filter(|&b| b == b'\n').count();
        buf.clear();
        let mut start = chunk.len() - max_bytes;
        while start < chunk.len() && !chunk.is_char_boundary(start) {
            start += 1;
        }
        let chunk_newlines = chunk[..start].bytes().filter(|&b| b == b'\n').count();
        buf.push_str(&chunk[start..]);
        (
            old_bytes.saturating_add(start),
            old_newlines.saturating_add(chunk_newlines),
        )
    } else if buf.len().saturating_add(chunk.len()) > max_bytes {
        // Pre-evict the bytes that will definitely be pushed out BEFORE calling
        // `push_str` so steady-state streaming reuses the allocated capacity
        // without reallocating on every batch.
        let keep_from_buf = max_bytes - chunk.len();
        let mut drop_end = buf.len().saturating_sub(keep_from_buf);
        while drop_end < buf.len() && !buf.is_char_boundary(drop_end) {
            drop_end += 1;
        }
        let dropped_newlines = buf[..drop_end].bytes().filter(|&b| b == b'\n').count();
        buf.drain(..drop_end);
        buf.push_str(chunk);
        (drop_end, dropped_newlines)
    } else {
        buf.push_str(chunk);
        (0, 0)
    };
    let high_water = max_bytes.saturating_mul(4).max(4096);
    let reuse_cap = max_bytes.saturating_mul(2).max(1024);
    if buf.capacity() > high_water {
        buf.shrink_to(reuse_cap);
    }
    (dropped_bytes, dropped_newlines)
}

fn trim_utf8_tail_in_place(buf: &mut String, max_bytes: usize) -> (usize, usize) {
    if buf.len() <= max_bytes {
        let high_water = max_bytes.saturating_mul(4).max(4096);
        let reuse_cap = max_bytes.saturating_mul(2).max(1024);
        if buf.capacity() > high_water {
            buf.shrink_to(reuse_cap);
        }
        return (0, 0);
    }
    let mut start = buf.len() - max_bytes;
    while start < buf.len() && !buf.is_char_boundary(start) {
        start += 1;
    }
    let dropped_newlines = buf[..start].bytes().filter(|&b| b == b'\n').count();
    buf.drain(..start);
    let high_water = max_bytes.saturating_mul(4).max(4096);
    let reuse_cap = max_bytes.saturating_mul(2).max(1024);
    if buf.capacity() > high_water {
        buf.shrink_to(reuse_cap);
    }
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
    let (out_pre_b, out_pre_nl) = trim_utf8_tail_in_place(stdout, JOB_SNAPSHOT_STREAM_MAX_BYTES);
    stats.stdout.record_trim(out_pre_b, out_pre_nl);
    let (err_pre_b, err_pre_nl) = trim_utf8_tail_in_place(stderr, JOB_SNAPSHOT_STREAM_MAX_BYTES);
    stats.stderr.record_trim(err_pre_b, err_pre_nl);

    let mut chunks = 0usize;
    let mut bytes = 0usize;
    let mut more = true;
    while chunks < CLEANUP_DRAIN_MAX_CHUNKS_PER_PASS && bytes < JOB_SNAPSHOT_STREAM_MAX_BYTES {
        match rx.try_recv() {
            Ok(OutputChunk::Stdout(text)) => {
                bytes = bytes.saturating_add(text.len());
                let (dropped_b, dropped_nl) =
                    append_utf8_tail_bounded(stdout, &text, JOB_SNAPSHOT_STREAM_MAX_BYTES);
                stats.stdout.record_trim(dropped_b, dropped_nl);
                chunks += 1;
            }
            Ok(OutputChunk::Stderr(text)) => {
                bytes = bytes.saturating_add(text.len());
                let (dropped_b, dropped_nl) =
                    append_utf8_tail_bounded(stderr, &text, JOB_SNAPSHOT_STREAM_MAX_BYTES);
                stats.stderr.record_trim(dropped_b, dropped_nl);
                chunks += 1;
            }
            Err(_) => {
                more = false;
                break;
            }
        }
    }
    (more, stats)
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
/// Releases the `ManagedChild` mutex between short polls so concurrent
/// `try_wait`, `terminate_tree`, or `managed_tree_running` callers never block
/// behind a waiting stop/cleanup thread.
///
/// Returns `Ok(true)` when the tree exited within the budget, `Ok(false)` when
/// the deadline elapsed first, and `Err` on a platform failure.
pub(crate) fn wait_managed_tree_exit(
    child: &Arc<Mutex<ManagedChild>>,
    deadline: Instant,
) -> Result<bool, String> {
    loop {
        let exited = {
            let mut guard = lock_unpoison(child);
            // Confirm whole-group exit (and fence further `-pgid` signaling)
            // BEFORE reaping the process group leader so the kernel cannot
            // recycle the PGID while descendants are still draining.
            let exited = guard.try_tree_exit().map_err(|error| error.to_string())?;
            if exited {
                let _ = guard.try_wait();
            }
            exited
        };
        if exited {
            return Ok(true);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(10).min(remaining));
    }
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
    match guard.try_tree_exit() {
        Ok(true) => {
            // Only reap the leader once the entire group has exited and `-pgid`
            // signaling is atomically fenced.
            let _ = guard.try_wait();
            false
        }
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

#[cfg(test)]
mod resilience_tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn append_utf8_tail_bounded_avoids_per_batch_reallocation_in_steady_state() {
        let mut buf = String::new();
        let chunk = "0123456789abcdef\n".repeat(3855); // ~65.5 KiB per batch
        assert!(chunk.len() <= JOB_SNAPSHOT_STREAM_MAX_BYTES);
        // Warm up to steady-state window.
        let _ = append_utf8_tail_bounded(&mut buf, &chunk, JOB_SNAPSHOT_STREAM_MAX_BYTES);
        let _ = append_utf8_tail_bounded(&mut buf, &chunk, JOB_SNAPSHOT_STREAM_MAX_BYTES);
        let steady_cap = buf.capacity();
        let steady_ptr = buf.as_ptr();
        assert!(
            steady_cap <= JOB_SNAPSHOT_STREAM_MAX_BYTES * 2,
            "steady capacity {steady_cap} exceeded 2x ceiling"
        );
        for _ in 0..64 {
            let _ = append_utf8_tail_bounded(&mut buf, &chunk, JOB_SNAPSHOT_STREAM_MAX_BYTES);
            assert!(buf.len() <= JOB_SNAPSHOT_STREAM_MAX_BYTES);
            assert_eq!(
                buf.capacity(),
                steady_cap,
                "steady-state bounded append must not reallocate or shrink-thrash per batch"
            );
            assert_eq!(
                buf.as_ptr(),
                steady_ptr,
                "steady-state buffer allocation must be reused in place"
            );
        }

        // One-off extreme spike above 4x shrinks back to reusable 2x watermark.
        buf.reserve(JOB_SNAPSHOT_STREAM_MAX_BYTES * 5);
        assert!(buf.capacity() > JOB_SNAPSHOT_STREAM_MAX_BYTES * 4);
        let _ = append_utf8_tail_bounded(&mut buf, &chunk, JOB_SNAPSHOT_STREAM_MAX_BYTES);
        assert!(
            buf.capacity() <= JOB_SNAPSHOT_STREAM_MAX_BYTES * 4,
            "oversized spike capacity {} must shrink back toward reusable watermark",
            buf.capacity()
        );
    }

    #[cfg(unix)]
    #[test]
    fn wait_managed_tree_exit_releases_mutex_between_polls_and_kills_orphan_grandchild_group() {
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg("sleep 30 & echo $!; wait")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut managed = ManagedChild::spawn(&mut cmd).expect("spawn shell with grandchild");
        let mut stdout = managed.child_mut().stdout.take().unwrap();
        let mut pid_line = String::new();
        let mut byte = [0u8; 1];
        while stdout.read(&mut byte).unwrap_or(0) == 1 {
            if byte[0] == b'\n' {
                break;
            }
            pid_line.push(byte[0] as char);
        }
        let grandchild_pid: i32 = pid_line
            .trim()
            .parse()
            .expect("grandchild pid printed by shell");
        let shared = Arc::new(Mutex::new(managed));

        // Synchronize waiter start so it enters `wait_managed_tree_exit` and
        // completes its initial poll before we probe `try_lock`. Under an
        // implementation holding the mutex across the entire 400ms wait,
        // `try_lock` after 40ms would always fail with `WouldBlock`.
        let entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let waiter_entered = Arc::clone(&entered);
        let waiter_child = Arc::clone(&shared);
        let waiter = std::thread::spawn(move || {
            waiter_entered.store(true, std::sync::atomic::Ordering::Release);
            wait_managed_tree_exit(&waiter_child, Instant::now() + Duration::from_millis(400))
        });
        let enter_deadline = Instant::now() + Duration::from_secs(1);
        while !entered.load(std::sync::atomic::Ordering::Acquire) {
            assert!(
                Instant::now() < enter_deadline,
                "waiter thread never started"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(Duration::from_millis(40));
        assert!(
            !waiter.is_finished(),
            "waiter must still be actively waiting for live process tree"
        );
        let mut observed_unlocked = false;
        let probe_deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < probe_deadline {
            if shared.try_lock().is_ok() {
                observed_unlocked = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            observed_unlocked,
            "wait_managed_tree_exit must release child mutex between polls"
        );
        assert_eq!(waiter.join().unwrap().unwrap(), false);

        // Terminate the process group and confirm both direct child and orphan
        // grandchild are killed, the inherited stdout pipe reaches EOF, and no
        // executable grandchild remains (tolerating PID 1 zombie-reap latency).
        terminate_managed_tree(&shared).expect("terminate managed process group");
        assert!(
            wait_managed_tree_exit(&shared, Instant::now() + Duration::from_secs(2)).unwrap(),
            "managed process group did not exit after SIGKILL"
        );
        assert!(
            reap_managed_direct_child(&shared, Instant::now() + Duration::from_secs(1)).unwrap(),
            "direct child was not reaped"
        );
        let mut trailing = Vec::new();
        stdout
            .read_to_end(&mut trailing)
            .expect("stdout pipe must reach EOF once grandchild exits");

        let alive_deadline = Instant::now() + Duration::from_secs(1);
        let mut non_executable = false;
        while Instant::now() < alive_deadline {
            let kill_rc = unsafe { libc::kill(grandchild_pid, 0) };
            if kill_rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                non_executable = true;
                break;
            }
            #[cfg(target_os = "linux")]
            if let Ok(stat) = std::fs::read_to_string(format!("/proc/{grandchild_pid}/stat")) {
                if let Some((_, rest)) = stat.rsplit_once(')') {
                    if matches!(rest.split_whitespace().next(), Some("Z" | "X")) {
                        non_executable = true;
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            non_executable,
            "orphan grandchild pid {grandchild_pid} survived process-group kill"
        );
    }
}
