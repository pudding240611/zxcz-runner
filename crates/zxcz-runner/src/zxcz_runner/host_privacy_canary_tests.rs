//! Offline host privacy canaries. All host fingerprints are synthetic.

use super::{tests::make_stream_update, *};
use crate::zxcz_runner::execution_io::{spawn_reader, OutputChunk};
use crate::zxcz_runner::job_manager::append_runner_stream_with_pre_trim;
use crate::zxcz_runner::output_text::{OutputTextDecoder, OutputTextSource};
use std::io::{self, Read};
use std::sync::mpsc;
use zxcz_core::runner_protocol::ShellJobLogSnapshot;

const IP: &str = "198.51.100.42";
const HOST: &str = "canary-host.internal.test";
const CORP: &str = "canary-corp.invalid";

fn canary_redactor() -> (HostFingerprintRedactor, ExtraProxyFingerprints) {
    let redactor = HostFingerprintRedactor::from_fingerprints(&[HOST], &[], &[IP], &[], None, None);
    let extra = ExtraProxyFingerprints {
        // Matching the replacement text detects accidental re-redaction.
        extra_patterns: normalize_extra_redact_patterns(&[CORP.into(), "redacted".into()]),
        ..ExtraProxyFingerprints::default()
    };
    (redactor, extra)
}

#[test]
fn privacy_canary_streams_split_bytes_and_release_both_tails_at_eof() {
    let (redactor, extra) = canary_redactor();
    const BOUNDARY: usize = 4096;
    let stdout = format!("中{IP}🔥{HOST} {CORP} 尾");
    let stderr = format!("文🔥{CORP} {HOST} {IP} 末");
    for (case, (chunk_size, split)) in [
        (1, None),
        (3, None),
        (7, None),
        (BOUNDARY, Some(IP)),
        (BOUNDARY, Some(HOST)),
        (BOUNDARY, Some(CORP)),
        (BOUNDARY, Some("🔥")),
    ]
    .into_iter()
    .enumerate()
    {
        let job_id = format!("privacy-canary-stream-{case}");
        // Put the first byte of each selected canary at the end of the first
        // 4096-byte chunk in each stream, including inside the emoji scalar.
        let padding = |stream: &str| {
            let len = split.map_or(0, |needle| BOUNDARY - stream.find(needle).unwrap() - 1);
            "x".repeat(len)
        };
        let out_padding = padding(&stdout);
        let err_padding = padding(&stderr);
        let expected_stdout =
            format!("{out_padding}中{REDACTED_HOST_IP}🔥{REDACTED_HOST} {REDACTED_EXTRA} 尾");
        let expected_stderr =
            format!("{err_padding}文🔥{REDACTED_EXTRA} {REDACTED_HOST} {REDACTED_HOST_IP} 末");

        // Advance a full window past the canaries to exercise emission before EOF.
        let suffix = if split.is_some() {
            " y".repeat(BOUNDARY / 2)
        } else {
            String::new()
        };
        let stdout = format!("{out_padding}{stdout}{suffix}");
        let stderr = format!("{err_padding}{stderr}{suffix}");
        let mut out_bytes = stdout.as_bytes().chunks(chunk_size);
        let mut err_bytes = stderr.as_bytes().chunks(chunk_size);
        let mut out_decoder = OutputTextDecoder::new(OutputTextSource::LocalProcess);
        let mut err_decoder = OutputTextDecoder::new(OutputTextSource::LocalProcess);
        let mut out = String::new();
        let mut err = String::new();
        let mut first_update = true;

        loop {
            let (out_chunk, err_chunk) = (out_bytes.next(), err_bytes.next());
            let finished = out_chunk.is_none() && err_chunk.is_none();
            let decoded_out = out_decoder.push(out_chunk.unwrap_or_default(), finished);
            let decoded_err = err_decoder.push(err_chunk.unwrap_or_default(), finished);
            let mut update = make_stream_update(
                &job_id,
                (!decoded_out.is_empty()).then_some(decoded_out),
                (!decoded_err.is_empty()).then_some(decoded_err),
                finished,
            );
            redact_job_update_with_redactor(
                &mut update,
                &redactor,
                &extra,
                STREAMING_REDACTION_ROLLING_TAIL_BYTES,
            );
            out.push_str(update.stdout_chunk.as_deref().unwrap_or_default());
            err.push_str(update.stderr_chunk.as_deref().unwrap_or_default());
            if finished {
                break;
            }
            if split.is_none() || first_update {
                assert!(
                    out.is_empty() && err.is_empty(),
                    "{chunk_size}-byte chunks escaped holdback"
                );
            }
            first_update = false;
            if out_bytes.len() == 0 && err_bytes.len() == 0 {
                assert!(stream_holdback_len_for_test(&job_id, false).is_some());
                assert!(stream_holdback_len_for_test(&job_id, true).is_some());
                if split.is_some() {
                    assert!(out.contains(REDACTED_HOST_IP) && err.contains(REDACTED_EXTRA));
                }
            }
        }

        // Exact output checks detect leakage, loss, mojibake, duplicate
        // placeholders, and re-redaction in any emitted chunk, including EOF.
        assert_eq!(
            out,
            expected_stdout + &suffix,
            "stdout, {chunk_size}-byte chunks, split {split:?}"
        );
        assert_eq!(
            err,
            expected_stderr + &suffix,
            "stderr, {chunk_size}-byte chunks, split {split:?}"
        );
        assert_eq!(stream_holdback_len_for_test(&job_id, false), None);
        assert_eq!(stream_holdback_len_for_test(&job_id, true), None);

        let mut repeated_eof = make_stream_update(&job_id, None, None, true);
        redact_job_update_with_redactor(
            &mut repeated_eof,
            &redactor,
            &extra,
            STREAMING_REDACTION_ROLLING_TAIL_BYTES,
        );
        assert_eq!(
            (repeated_eof.stdout_chunk, repeated_eof.stderr_chunk),
            (None, None)
        );
    }
}

#[test]
fn privacy_canary_job_readers_keep_partial_lines_out_of_running_snapshots() {
    struct ThreeByteReads<R>(R);

    impl<R: Read> Read for ThreeByteReads<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let len = buf.len().min(3);
            self.0.read(&mut buf[..len])
        }
    }

    let (redactor, extra) = canary_redactor();
    let (tx, rx) = mpsc::sync_channel(4);
    let stdout = format!("stdout ready\n输出🔥{HOST} {IP}");
    let stderr = format!("stderr ready\n错误🔥{CORP}");
    let readers = [(stdout, true), (stderr, false)].map(|(text, is_stdout)| {
        spawn_reader(
            ThreeByteReads(io::Cursor::new(text.into_bytes())),
            tx.clone(),
            is_stdout,
            OutputTextSource::LocalProcess,
        )
    });
    drop(tx);
    let job_id = "privacy-canary-job-snapshot";
    let mut snapshot = ShellJobLogSnapshot {
        stdout: Default::default(),
        stderr: Default::default(),
    };
    let mut running_logs = snapshot.clone();
    for chunk in rx {
        let (target, text) = match chunk {
            OutputChunk::Stdout(text) => (&mut snapshot.stdout, text),
            OutputChunk::Stderr(text) => (&mut snapshot.stderr, text),
        };
        append_runner_stream_with_pre_trim(target, Some(&text), false, 0, 0);
        let mut update = make_stream_update(job_id, None, None, false);
        update.log_snapshot = Some(snapshot.clone());
        redact_job_update_with_redactor(
            &mut update,
            &redactor,
            &extra,
            STREAMING_REDACTION_ROLLING_TAIL_BYTES,
        );
        let logs = update.log_snapshot.unwrap();
        assert!(logs.stdout.tail.is_empty() || logs.stdout.tail == "stdout ready\n");
        assert!(logs.stderr.tail.is_empty() || logs.stderr.tail == "stderr ready\n");
        running_logs = logs;
    }
    for reader in readers {
        reader.join().unwrap();
    }
    assert_eq!(running_logs.stdout.tail, "stdout ready\n");
    assert_eq!(running_logs.stderr.tail, "stderr ready\n");
    let mut eof = make_stream_update(job_id, None, None, true);
    eof.log_snapshot = Some(snapshot);
    redact_job_update_with_redactor(
        &mut eof,
        &redactor,
        &extra,
        STREAMING_REDACTION_ROLLING_TAIL_BYTES,
    );
    let logs = eof.log_snapshot.unwrap();
    assert_eq!(
        logs.stdout.tail,
        format!("stdout ready\n输出🔥{REDACTED_HOST} {REDACTED_HOST_IP}")
    );
    assert_eq!(
        logs.stderr.tail,
        format!("stderr ready\n错误🔥{REDACTED_EXTRA}")
    );
}

#[test]
fn privacy_canary_benign_output_is_byte_for_byte_unchanged() {
    let (redactor, mut extra) = canary_redactor();
    // The overlapping pattern is specific to the streaming canary.
    extra.extra_patterns = vec![CORP.to_string()];
    let corpus = [
        "   Compiling canary-fixture v0.3.1 (/workspace/canary-fixture)\n",
        "error[E0308]: mismatched types\n  --> src/main.rs:13:5\n",
        "warning: unused variable: `value`\n  = note: `#[warn(unused_variables)]` on by default\n",
        "test result: ok. 21 passed; 0 failed; 0 ignored; finished in 0.03s\n",
        "note: expected struct `Vec<String>`\n         found reference `&[&str]`\n",
        "src/app.ts(12,9): error TS2322: Type 'number' is not assignable to type 'string'.\n",
        "src/App.tsx:7:2 - error TS2304: Cannot find name 'Widget'.\n",
        "export const port: number = 3000;\n",
        "diff --git a/src/app.ts b/src/app.ts\nindex 0123abc..4567def 100644\n",
        "@@ -1,2 +1,2 @@\n-export const retries = 1;\n+export const retries = 3;\n",
        "commit 0123456789abcdef0123456789abcdef01234567\n",
        "[package]\nname = \"canary-fixture\"\nversion = \"1.2.3\"\nedition = \"2024\"\n",
        "[dependencies]\nfixture = { version = \"0.10.3\", default-features = false }\n",
        "uuid=11111111-2222-4333-8444-555555555555\n",
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
        r#"{"level":"info","message":"fixture ready","duration_ms":42,"retries":0}"#,
        r#"{"timestamp":"2030-01-02T03:04:05Z","status":200,"time_zone":"UTC"}"#,
        r#"{"flags":[true,false],"counts":{"passed":21,"failed":0},"detail":null}"#,
        "GET http://127.0.0.1:3000/health HTTP/1.1\n",
        "Listening on [::1]:3000\n",
        "let semver_components = [198, 51, 100, 42];\n",
        "version range: >=198.51.100.420\n",
        "fixture filename: canary-hosting.internal.test\n",
        "测试通过 🎉\r\n下一步：编译\r\n",
    ];
    for (i, sample) in corpus.iter().enumerate() {
        assert_eq!(
            redactor.redact_with_extra(sample, &extra, false),
            *sample,
            "benign canary #{i}"
        );
    }
}

#[test]
fn privacy_canary_timezone_and_git_config_override_host_environment() {
    const IDENTITY: [(&str, &str); 7] = [
        ("HOSTNAME", HOST),
        ("USER", "canary-user"),
        ("SSH_CLIENT", "198.51.100.42 50000 22"),
        ("DISPLAY", "canary-host.internal.test:0"),
        ("LC_TIME", "en_US.UTF-8"),
        ("LC_MESSAGES", "en_US.UTF-8"),
        ("LANGUAGE", "en_US"),
    ];
    const GIT_CONFIG: &str = "'log.date=iso-strict-local' 'blame.date=iso-strict-local'";
    let initial = IDENTITY.into_iter().chain([
        ("TZ", "Asia/Shanghai"),
        ("LC_ALL", "en_US.UTF-8"),
        ("LANG", "en_US.UTF-8"),
        (
            "GIT_CONFIG_PARAMETERS",
            "'log.date'='relative' 'blame.date'='short'",
        ),
        ("CANARY_KEEP", "intact"),
    ]);
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("runner.toml");
    let root = toml::Value::String(tmp.path().to_str().unwrap().to_owned());
    for (timezone, valid) in [
        ("UTC", true),
        ("America/Phoenix", true),
        ("", false),
        ("../etc/passwd", false),
        ("/UTC", false),
        ("America/Phoenix;id", false),
    ] {
        std::fs::write(
            &config,
            format!(
                "server_url = \"https://gateway.invalid\"\n\
                 token = \"canary-placeholder\"\n\
                 client_id = \"canary-runner\"\n\
                 project_registry_dir = {root}\n\
                 [policy]\n\
                 allowed_roots = [{root}]\n\
                 [host_privacy]\n\
                 neutralize_timezone = true\n\
                 strip_host_env = true\n\
                 timezone = \"{timezone}\"\n"
            ),
        )
        .unwrap();
        let loaded = crate::zxcz_runner::config::load_config(&config);
        if !valid {
            assert!(
                loaded.unwrap_err().contains("host_privacy.timezone"),
                "expected config validation to reject {timezone:?}"
            );
            continue;
        }
        let privacy = loaded.unwrap().host_privacy;

        // Exercise both production environment adapters on the same synthetic
        // snapshot, without mutating or spawning with the test process's env.
        let mut env: HashMap<String, String> = initial
            .clone()
            .map(|(key, value)| (key.into(), value.into()))
            .collect();
        let mut command = Command::new("canary-command");
        command.env_clear().envs(initial.clone());
        apply_host_privacy_env_to_map(&mut env, &privacy);
        apply_host_privacy_env_to_command(&mut command, &privacy);

        let command_env: HashMap<_, _> = command
            .get_envs()
            .filter_map(|(key, value)| Some((key.to_str()?, value?.to_str()?)))
            .collect();
        for (key, _) in IDENTITY {
            assert!(
                !env.contains_key(key),
                "snapshot leaked {key} with {timezone}"
            );
            assert!(
                !command_env.contains_key(key),
                "command leaked {key} with {timezone}"
            );
        }
        for (key, expected) in [
            ("TZ", timezone),
            ("LC_ALL", "C.UTF-8"),
            ("LANG", "C.UTF-8"),
            ("GIT_CONFIG_PARAMETERS", GIT_CONFIG),
            ("CANARY_KEEP", "intact"),
        ] {
            assert_eq!(
                env.get(key).map(String::as_str),
                Some(expected),
                "snapshot {key}"
            );
            assert_eq!(
                command_env.get(key).copied(),
                Some(expected),
                "command {key}"
            );
        }
    }
}

#[test]
fn privacy_canary_docker_seccomp_allows_only_the_runner_unshare_flags() {
    let profile: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../deploy/docker/seccomp-zxcz-runner.json"
    ))
    .expect("valid Docker seccomp JSON");
    assert_eq!(profile["defaultAction"], "SCMP_ACT_ERRNO");
    assert_eq!(profile["defaultErrnoRet"], 1);
    for arch in ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"] {
        assert!(profile["archMap"].as_array().unwrap().iter().any(|entry| {
            entry["architecture"] == arch && entry["subArchitectures"] == serde_json::json!([])
        }));
    }

    let rules = profile["syscalls"].as_array().unwrap();
    let rules_for = |name: &str| {
        rules
            .iter()
            .filter(|rule| rule["names"].as_array().unwrap().iter().any(|n| n == name))
            .collect::<Vec<_>>()
    };
    let unshare = rules_for("unshare");
    assert_eq!(unshare.len(), 1);
    assert_eq!(unshare[0]["action"], "SCMP_ACT_ALLOW");
    assert_eq!(
        unshare[0]["args"],
        serde_json::json!([{"index": 0, "value": 335675392, "op": "SCMP_CMP_EQ"}])
    );
    for syscall in ["mount", "umount2", "sethostname"] {
        let allowed = rules_for(syscall);
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0]["action"], "SCMP_ACT_ALLOW");
        assert!(allowed[0].get("args").is_none());
    }
    let clone3 = rules_for("clone3");
    assert_eq!(clone3.len(), 1);
    assert_eq!(clone3[0]["action"], "SCMP_ACT_ERRNO");
    assert_eq!(clone3[0]["errnoRet"], 38);
    for denied in [
        "bpf",
        "ptrace",
        "setns",
        "io_uring_setup",
        "io_uring_enter",
        "io_uring_register",
        "keyctl",
        "kexec_load",
        "kexec_file_load",
        "open_tree",
        "open_tree_attr",
        "mount_setattr",
        "fsopen",
        "fsconfig",
        "fsmount",
        "fspick",
        "move_mount",
        "pivot_root",
    ] {
        assert!(
            rules_for(denied)
                .iter()
                .all(|rule| rule["action"] == "SCMP_ACT_ERRNO"),
            "{denied} must remain denied in Stage 1"
        );
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn privacy_canary_runner_fallback_installs_stage2_before_exec() {
    use std::process::{Command, Stdio};

    const CHILD: &str = "ZXCZ_TEST_RUNNER_STAGE2_CHILD";
    const VERIFIED: i32 = 17;
    let filter_count = || {
        std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("Seccomp_filters:"))
            .map(|count| count.trim().parse::<u32>().unwrap())
    };
    if let Ok(parent_count) = std::env::var(CHILD) {
        if let Ok(count) = parent_count.parse::<u32>() {
            assert_eq!(filter_count(), Some(count + 1));
        }
        let rc = unsafe { libc::syscall(libc::SYS_clone3, 0usize, 0usize) };
        assert_eq!(rc, -1);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOSYS)
        );
        let rc = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
        assert_eq!(rc, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
        std::process::exit(VERIFIED);
    }

    let module = module_path!().split_once("::").unwrap().1;
    let name = format!("{module}::privacy_canary_runner_fallback_installs_stage2_before_exec");
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .arg("--exact")
        .arg(name)
        .env(
            CHILD,
            filter_count().map(|n| n.to_string()).unwrap_or_default(),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child =
        zxcz_process::ManagedChild::spawn_with_options(&mut command, active_spawn_options())
            .expect("spawn canary through Runner fallback options");
    assert_eq!(child.wait().unwrap().code(), Some(VERIFIED));
}
