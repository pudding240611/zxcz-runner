use super::*;
use crate::webcodex_runner::shell::ShellExecutionContext;

#[cfg(unix)]
#[test]
fn shell_job_profile_prepare_stop_reaps_whole_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let pid_file = tmp.path().join("prepare.pid");
    let started_marker = tmp.path().join("prepare-started.txt");
    let init_script = format!(
        "echo $$ > {}; : > {}; sleep 60",
        shell_tree_quote(&pid_file.to_string_lossy()),
        shell_tree_quote(&started_marker.to_string_lossy())
    );
    let shell = shell_with_profiles(
        Some("test"),
        vec![(
            "test",
            ShellProfileConfig {
                init_script: Some(init_script),
                ..ShellProfileConfig::default()
            },
        )],
    );
    let policy = unrestricted_test_policy();
    let cache = PreparedShellProfileCache::default();
    let cwd = tmp.path().to_string_lossy().to_string();
    let stop_requested = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop_requested);
    let stop_marker = started_marker.clone();
    let stopper = std::thread::spawn(move || {
        let written = wait_until_file(&stop_marker, Duration::from_secs(15));
        stop_flag.store(true, Ordering::SeqCst);
        written
    });

    let result = (ShellExecutionContext {
        generation: 1,
        policy: &policy,
        shell: &shell,
        project_registry_dir: tmp.path(),
        cache: &cache,
        cwd: Some(&cwd),
        timeout_secs: 10,
        stop_requested: Some(stop_requested.as_ref()),
    })
    .run_shell("true", None, false, None)
    .result;

    assert!(stopper.join().expect("stopper thread panicked"));
    assert!(
        result
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("profile prepare stopped during runner shutdown"),
        "{result:?}"
    );
    let prepare_pid = std::fs::read_to_string(&pid_file)
        .expect("read prepare pid")
        .trim()
        .parse::<u32>()
        .expect("parse prepare pid");
    assert!(
        wait_until_process_dead(prepare_pid, Duration::from_secs(10), "prepare"),
        "profile prepare tree survived stop"
    );
}
