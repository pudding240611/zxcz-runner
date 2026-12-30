#![cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]

use std::process::{Command, Stdio};
use std::sync::Arc;
use zxcz_process::{
    probe_linux_namespace_isolation, LinuxNamespaceConfig, ManagedChild, SpawnOptions,
};

#[test]
fn stage2_survives_exec_and_preserves_threads() {
    const CHILD: &str = "ZXCZ_TEST_STAGE2_CHILD";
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
        verify_stage2();
        return;
    }

    let spawn_and_check = |options| {
        let log = tempfile::NamedTempFile::new().unwrap();
        let stdout = log.reopen().unwrap();
        let stderr = stdout.try_clone().unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "stage2_survives_exec_and_preserves_threads",
                "--nocapture",
            ])
            .env(
                CHILD,
                filter_count().map(|n| n.to_string()).unwrap_or_default(),
            )
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr);
        let mut child = ManagedChild::spawn_with_options(&mut command, options).unwrap();
        let status = child.wait().unwrap();
        assert!(
            status.success(),
            "Stage 2 child failed: {status}\n{}",
            std::fs::read_to_string(log.path()).unwrap()
        );
    };

    spawn_and_check(SpawnOptions::new().with_required_linux_seccomp());

    // Verify the same restrictions after the real namespace setup on hosts
    // that support it, without making the fallback canary depend on userns.
    let stage = tempfile::tempdir().unwrap();
    let namespace = LinuxNamespaceConfig::prepare(Some(stage.path())).unwrap();
    if probe_linux_namespace_isolation(&namespace).is_ok() {
        spawn_and_check(SpawnOptions::new().with_linux_namespace(Arc::new(namespace)));
    }
}

fn verify_stage2() {
    fn assert_denied(nr: libc::c_long, arg: i32, errno: i32) {
        // Unused arguments are zero, so the mount-family calls cannot perform
        // filesystem changes even on a kernel without the tested filter.
        let rc = unsafe {
            libc::syscall(
                nr,
                libc::c_long::from(arg),
                0 as libc::c_long,
                0 as libc::c_long,
                0 as libc::c_long,
                0 as libc::c_long,
                0 as libc::c_long,
            )
        };
        assert_eq!(rc, -1, "syscall {nr}, arg {arg:#x}");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(errno),
            "syscall {nr}, arg {arg:#x}"
        );
    }

    for flag in [libc::CLONE_NEWUSER, libc::CLONE_NEWNS, libc::CLONE_NEWUTS] {
        assert_denied(libc::SYS_unshare, flag, libc::EPERM);
        // CLONE_THREAD without CLONE_SIGHAND cannot create a child.
        assert_denied(libc::SYS_clone, flag | libc::CLONE_THREAD, libc::EPERM);
    }
    assert_denied(libc::SYS_unshare, 0x1402_0000, libc::EPERM);
    assert_denied(libc::SYS_unshare, 0x0010_0000, libc::EPERM);
    assert_denied(libc::SYS_clone3, 0, libc::ENOSYS);
    for nr in [
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_setns,
        libc::SYS_pivot_root,
        libc::SYS_sethostname,
        libc::SYS_open_tree,
        libc::SYS_move_mount,
        libc::SYS_fsopen,
        libc::SYS_fsconfig,
        libc::SYS_fsmount,
        libc::SYS_fspick,
        442, // mount_setattr
        467, // open_tree_attr
    ] {
        assert_denied(nr, -1, libc::EPERM);
    }

    let thread = std::thread::spawn(|| {
        assert_denied(libc::SYS_clone3, 0, libc::ENOSYS);
        42
    });
    assert_eq!(thread.join().unwrap(), 42);
}
