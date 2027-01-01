//! `scripts/run-bg.sh`: bounded wrapper for long checks — limit, whole-group kill, log, busy lock,
//! `--name`, `--status`, `--stop`, disk guard, and safe pruning.
#![cfg(not(target_os = "none"))]

use carrick_ladder::folder::Folder;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/run-bg.sh")
}

fn cmd(room: &Path, args: &[&str]) -> Command {
    let mut c = Command::new("bash");
    c.arg(script())
        .args(args)
        .env("CARRICK_BG_DIR", room.join("bg"))
        .env("CARRICK_BG_LOCK", room.join("lock"))
        .env("CARRICK_MIN_FREE_GB", "0")
        .env("CARRICK_KILL_GRACE", "1");
    c
}

#[test]
fn normal_ok_writes_log_done_and_summary() {
    let room = Folder::new("run-bg-ok").expect("folder");
    let out = cmd(
        &room,
        &["--name", "smoke", "--limit", "10", "--", "echo", "hello-bg"],
    )
    .output()
    .expect("run");
    let said = String::from_utf8([out.stdout, out.stderr].concat()).expect("utf8");
    assert!(out.status.success(), "{said}");
    assert!(said.contains("run-bg.sh: smoke-"), "{said}");
    assert!(said.contains(" ok (exit 0,"), "{said}");
    assert!(said.contains("hello-bg"), "{said}");
    assert!(!room.join("lock").exists(), "lock must be removed");

    let status = cmd(&room, &["--status"]).output().expect("status");
    assert_eq!(String::from_utf8_lossy(&status.stdout).trim(), "idle");
}

#[test]
fn failing_command_propagates_exit_code_and_log_tail() {
    let room = Folder::new("run-bg-fail").expect("folder");
    let out = cmd(
        &room,
        &["--limit", "10", "--", "sh", "-c", "echo boom >&2; exit 7"],
    )
    .output()
    .expect("run");
    let said = String::from_utf8([out.stdout, out.stderr].concat()).expect("utf8");
    assert_eq!(out.status.code(), Some(7), "{said}");
    assert!(said.contains(" failed (exit 7,"), "{said}");
    assert!(said.contains("boom"), "{said}");
}

#[test]
fn timeout_kills_whole_process_group_including_grandchild() {
    let room = Folder::new("run-bg-timeout").expect("folder");
    let pid_file = room.join("grandchild.pid");
    let sh_cmd = format!("sleep 60 & echo $! > '{}'; wait", pid_file.display());
    let out = cmd(&room, &["--limit", "1", "--", "sh", "-c", &sh_cmd])
        .output()
        .expect("run");
    let said = String::from_utf8([out.stdout, out.stderr].concat()).expect("utf8");
    assert_eq!(out.status.code(), Some(124), "{said}");
    assert!(said.contains(" timeout (exit 124,"), "{said}");

    let gpid: i32 = fs::read_to_string(&pid_file)
        .expect("grandchild pid written")
        .trim()
        .parse()
        .expect("pid integer");
    // Give the OS a moment to reap the killed grandchild.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let alive = Command::new("kill")
            .args(["-0", &gpid.to_string()])
            .status()
            .expect("kill -0")
            .success();
        if !alive {
            return;
        }
        thread::yield_now();
    }
    panic!("grandchild pid {gpid} survived timeout!");
}

#[test]
fn refuses_second_run_and_status_and_stop_work() {
    let room = Folder::new("run-bg-busy").expect("folder");
    let first = cmd(
        &room,
        &["--name", "hold", "--limit", "30", "--", "sleep", "30"],
    )
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .expect("spawn first");

    // Wait for lock/cmd to appear.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !room.join("lock/cmd").exists() {
        assert!(Instant::now() < deadline, "lock never appeared");
        thread::yield_now();
    }

    let status = cmd(&room, &["--status"]).output().expect("status");
    let status_txt = String::from_utf8_lossy(&status.stdout);
    assert!(status_txt.contains("running: job=hold-"), "{status_txt}");

    let second = cmd(&room, &["--limit", "10", "--", "echo", "nope"])
        .output()
        .expect("second");
    let second_said = String::from_utf8([second.stdout, second.stderr].concat()).expect("utf8");
    assert!(!second.status.success(), "{second_said}");
    assert!(second_said.contains("busy: hold-"), "{second_said}");

    let stop = cmd(&room, &["--stop"]).output().expect("stop");
    let stop_said = String::from_utf8([stop.stdout, stop.stderr].concat()).expect("utf8");
    assert!(stop.status.success(), "{stop_said}");
    assert!(stop_said.contains("stopped hold-"), "{stop_said}");

    let first_out = first.wait_with_output().expect("wait first");
    assert!(!first_out.status.success());
    assert!(!room.join("lock").exists(), "lock must be gone after stop");
}

#[test]
fn stale_lock_from_dead_pid_is_reclaimed() {
    let room = Folder::new("run-bg-stale").expect("folder");
    fs::create_dir_all(room.join("lock")).expect("mkdir lock");
    fs::write(room.join("lock/pid"), "999999\n").expect("write stale pid");

    let out = cmd(&room, &["--limit", "10", "--", "echo", "reclaimed"])
        .output()
        .expect("run");
    let said = String::from_utf8([out.stdout, out.stderr].concat()).expect("utf8");
    assert!(out.status.success(), "{said}");
    assert!(said.contains("reclaimed"), "{said}");
}

#[test]
fn low_disk_space_refuses_to_start() {
    let room = Folder::new("run-bg-disk").expect("folder");
    let ladder = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = env::var("PATH").expect("PATH");
    let out = cmd(&room, &["--limit", "10", "--", "echo", "nope"])
        .env("CARRICK_MIN_FREE_GB", "20")
        .env(
            "PATH",
            format!("{}:{path}", ladder.join("tests/run_bg").display()),
        )
        .output()
        .expect("run");
    let said = String::from_utf8([out.stdout, out.stderr].concat()).expect("utf8");
    assert!(!out.status.success(), "{said}");
    assert!(said.contains("less than 20 GiB free"), "{said}");
}

#[test]
fn pruning_only_removes_old_marked_finished_jobs() {
    let room = Folder::new("run-bg-prune").expect("folder");
    let bg = room.join("bg");
    let foreign = bg.join("foreign-dir");
    let unfinished = bg.join("unfinished-job");
    let finished = bg.join("finished-job");
    for d in [&foreign, &unfinished, &finished] {
        fs::create_dir_all(d).expect("mkdir");
    }
    fs::write(unfinished.join(".carrick-bg-job"), "").expect("marker");
    fs::write(finished.join(".carrick-bg-job"), "").expect("marker");
    fs::write(finished.join("done"), "ok\n").expect("done");
    for d in [&foreign, &unfinished, &finished] {
        assert!(
            Command::new("touch")
                .args(["-t", "202001010000"])
                .arg(d)
                .status()
                .expect("touch")
                .success()
        );
    }

    let out = cmd(&room, &["--limit", "10", "--", "true"])
        .output()
        .expect("run");
    assert!(out.status.success());
    assert!(
        foreign.exists(),
        "must never prune a folder it did not make"
    );
    assert!(unfinished.exists(), "must not prune a folder without done");
    assert!(!finished.exists(), "should prune old marked finished job");
}

#[test]
fn invalid_limit_or_label_is_refused() {
    let room = Folder::new("run-bg-bad").expect("folder");
    for args in [
        &["--limit", "0", "--", "true"][..],
        &["--limit", "abc", "--", "true"][..],
        &["--name", "../escape", "--", "true"][..],
    ] {
        let out = cmd(&room, args).output().expect("run");
        assert!(!out.status.success(), "expected failure for {args:?}");
    }
}
