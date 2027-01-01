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

fn stand_in_path() -> String {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/run_bg");
    let path = env::var("PATH").expect("PATH");
    format!("{}:{path}", dir.display())
}

fn pid_alive(pid: i32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .expect("kill -0")
        .success()
}

fn read_pid_file(path: &Path) -> i32 {
    fs::read_to_string(path)
        .expect("pid file written")
        .trim()
        .parse()
        .expect("pid integer")
}

fn wait_for_nonempty(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while fs::metadata(path).map(|m| m.len()).unwrap_or(0) == 0 {
        assert!(
            Instant::now() < deadline,
            "{} never appeared",
            path.display()
        );
        thread::yield_now();
    }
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
    let out = cmd(&room, &["--limit", "2", "--", "sh", "-c", &sh_cmd])
        .env("RUN_BG_WAIT_FILE", &pid_file)
        .env("PATH", stand_in_path())
        .output()
        .expect("run");
    let said = String::from_utf8([out.stdout, out.stderr].concat()).expect("utf8");
    assert_eq!(out.status.code(), Some(124), "{said}");
    assert!(said.contains(" timeout (exit 124,"), "{said}");

    let gpid = read_pid_file(&pid_file);
    assert!(!pid_alive(gpid), "grandchild pid {gpid} survived timeout!");
}

#[test]
fn timeout_kills_grandchild_that_ignores_term() {
    let room = Folder::new("run-bg-ignore-term").expect("folder");
    let pid_file = room.join("grandchild.pid");
    let sh_cmd = format!(
        "(trap '' TERM; exec /bin/sleep 60) & echo $! > '{}'; wait",
        pid_file.display()
    );
    let out = cmd(&room, &["--limit", "2", "--", "sh", "-c", &sh_cmd])
        .env("RUN_BG_WAIT_FILE", &pid_file)
        .env("PATH", stand_in_path())
        .output()
        .expect("run");
    let said = String::from_utf8([out.stdout, out.stderr].concat()).expect("utf8");
    assert_eq!(out.status.code(), Some(124), "{said}");
    assert!(said.contains(" timeout (exit 124,"), "{said}");

    let gpid = read_pid_file(&pid_file);
    assert!(
        !pid_alive(gpid),
        "grandchild pid {gpid} ignoring TERM survived timeout!"
    );
}

#[test]
fn term_to_wrapper_kills_group_before_removing_lock() {
    let room = Folder::new("run-bg-wrapper-term").expect("folder");
    let pid_file = room.join("grandchild.pid");
    let sh_cmd = format!(
        "(trap '' TERM; exec /bin/sleep 60) & echo $! > '{}'; wait",
        pid_file.display()
    );
    let wrapper = cmd(&room, &["--limit", "30", "--", "sh", "-c", &sh_cmd])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wrapper");

    wait_for_nonempty(&pid_file);
    wait_for_nonempty(&room.join("lock/cmd"));
    let gpid = read_pid_file(&pid_file);
    assert!(pid_alive(gpid), "grandchild should be running");

    assert!(
        Command::new("kill")
            .args(["-TERM", &wrapper.id().to_string()])
            .status()
            .expect("kill wrapper")
            .success()
    );
    let out = wrapper.wait_with_output().expect("wait wrapper");
    assert!(!out.status.success());
    assert!(
        !room.join("lock").exists(),
        "lock must be removed after wrapper exits"
    );
    assert!(
        !pid_alive(gpid),
        "grandchild pid {gpid} survived TERM to run-bg.sh!"
    );
}

#[test]
fn concurrent_start_never_runs_two_jobs() {
    let room = Folder::new("run-bg-race").expect("folder");
    let entered = room.join("in_date");
    let release = room.join("release_date");

    let first = cmd(&room, &["--limit", "10", "--", "echo", "first-ran"])
        .env("RUN_BG_HOLD_DATE", "1")
        .env("RUN_BG_DATE_ENTERED", &entered)
        .env("RUN_BG_DATE_RELEASE", &release)
        .env("PATH", stand_in_path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn first");

    wait_for_nonempty(&entered);

    let second = cmd(&room, &["--limit", "10", "--", "echo", "second-ran"])
        .output()
        .expect("second");
    let second_said = String::from_utf8([second.stdout, second.stderr].concat()).expect("utf8");

    fs::write(&release, "go\n").expect("release");
    let first_out = first.wait_with_output().expect("wait first");
    let first_said =
        String::from_utf8([first_out.stdout, first_out.stderr].concat()).expect("utf8");

    assert!(first_out.status.success(), "first failed: {first_said}");
    assert!(
        !second.status.success(),
        "second must fail with busy, got: {second_said}"
    );
    assert!(second_said.contains("busy:"), "{second_said}");
}

#[test]
fn stale_lock_race_never_steals_fresh_lock() {
    let room = Folder::new("run-bg-stale-race").expect("folder");
    let mut dead = Command::new("true").spawn().expect("spawn true");
    let dead_pid = dead.id();
    assert!(dead.wait().expect("wait true").success());

    fs::create_dir_all(room.join("lock")).expect("mkdir lock");
    fs::write(room.join("lock/pid"), format!("{dead_pid}\n")).expect("write stale pid");

    let entered = room.join("in_mv");
    let release = room.join("release_mv");
    let two_started = room.join("two_started");
    let stop_two = room.join("stop_two");

    let first = cmd(&room, &["--limit", "10", "--", "echo", "one-ran"])
        .env("RUN_BG_HOLD_MV", "1")
        .env("RUN_BG_MV_ENTERED", &entered)
        .env("RUN_BG_MV_RELEASE", &release)
        .env("PATH", stand_in_path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn first");

    wait_for_nonempty(&entered);

    let two_cmd = format!(
        "echo started > '{}'; while [ ! -f '{}' ]; do /bin/sleep 0.05; done; echo two-ran",
        two_started.display(),
        stop_two.display(),
    );
    let mut second = cmd(&room, &["--limit", "10", "--", "sh", "-c", &two_cmd])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn second");

    let deadline = Instant::now() + Duration::from_secs(5);
    while !two_started.exists() && second.try_wait().expect("try_wait").is_none() {
        assert!(
            Instant::now() < deadline,
            "second neither started nor exited"
        );
        thread::yield_now();
    }

    fs::write(&release, "go\n").expect("release mv");
    let first_out = first.wait_with_output().expect("wait first");
    fs::write(&stop_two, "go\n").expect("stop two");
    let second_out = second.wait_with_output().expect("wait second");

    let first_said =
        String::from_utf8([first_out.stdout, first_out.stderr].concat()).expect("utf8");
    let second_said =
        String::from_utf8([second_out.stdout, second_out.stderr].concat()).expect("utf8");

    assert!(
        first_out.status.success() != second_out.status.success(),
        "exactly one run must succeed!\nfirst ({:?}): {first_said}\nsecond ({:?}): {second_said}",
        first_out.status.code(),
        second_out.status.code(),
    );
    let loser = if first_out.status.success() {
        &second_said
    } else {
        &first_said
    };
    assert!(loser.contains("busy:"), "loser must say busy: {loser}");
}

#[test]
fn normal_exit_warns_and_kills_leftover_child() {
    let room = Folder::new("run-bg-leftover").expect("folder");
    let pid_file = room.join("leftover.pid");
    let sh_cmd = format!(
        "/bin/sleep 60 >/dev/null 2>&1 & echo $! > '{}'; exit 0",
        pid_file.display()
    );
    let out = cmd(&room, &["--limit", "10", "--", "sh", "-c", &sh_cmd])
        .output()
        .expect("run");
    let said = String::from_utf8([out.stdout, out.stderr].concat()).expect("utf8");
    assert!(out.status.success(), "{said}");
    assert!(said.contains("left processes behind"), "{said}");
    let gpid = read_pid_file(&pid_file);
    assert!(
        !pid_alive(gpid),
        "leftover pid {gpid} survived normal exit!"
    );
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
fn stale_lock_from_dead_or_reused_pid_is_reclaimed() {
    let room = Folder::new("run-bg-stale").expect("folder");
    let mut dead = Command::new("true").spawn().expect("spawn true");
    let dead_pid = dead.id();
    assert!(dead.wait().expect("wait true").success());

    fs::create_dir_all(room.join("lock")).expect("mkdir lock");
    fs::write(room.join("lock/pid"), format!("{dead_pid}\n")).expect("write stale pid");

    let out = cmd(&room, &["--limit", "10", "--", "echo", "reclaimed-dead"])
        .output()
        .expect("run");
    let said = String::from_utf8([out.stdout, out.stderr].concat()).expect("utf8");
    assert!(out.status.success(), "{said}");
    assert!(said.contains("reclaimed-dead"), "{said}");

    // PID reuse after reboot: a live PID (our own test process) with a mismatched start time.
    fs::create_dir_all(room.join("lock")).expect("mkdir lock");
    fs::write(room.join("lock/pid"), format!("{}\n", std::process::id())).expect("write live pid");
    fs::write(room.join("lock/start"), "Thu Jan  1 00:00:00 1970\n").expect("write old start");

    let out = cmd(&room, &["--limit", "10", "--", "echo", "reclaimed-reused"])
        .output()
        .expect("run");
    let said = String::from_utf8([out.stdout, out.stderr].concat()).expect("utf8");
    assert!(out.status.success(), "{said}");
    assert!(said.contains("reclaimed-reused"), "{said}");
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
