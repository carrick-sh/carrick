//! Unit tests for the nightly real-image shell session comparison, diffing, encryption, and
//! planted mistakes (`ShellDiffNotListed`, `ShellStopShownInPublicLog`).
#![cfg(not(target_os = "none"))]

use carrick_ladder::{
    folder::Folder,
    programs::TargetArch,
    shell_session::{
        GapEntry, ImageName, LineId, LineRun, NightReport, Noted, OAEP_PADDING, RunStatus, SESSION,
        STOPPED_ENCRYPTED_PREFIX, check_docker_consistency, diff_nights, extract_unknown_calls,
        format_public_log, lines_for, run_openssl, should_write_kept, snapshot_trace_marks,
        summarize, syscall_name, timeout_status,
    },
};
use carrick_wire::Event;
use std::{
    collections::{BTreeMap, BTreeSet},
    process::Command,
};

fn ok_run(stdout: &str) -> LineRun {
    LineRun {
        status: RunStatus::Exited(0),
        stdout: stdout.to_owned(),
        stderr: String::new(),
        unknown_calls: 0,
        unknown_by_call: BTreeMap::new(),
        unknown_missing_from_ring: 0,
    }
}

fn plain_run(status: RunStatus, stdout: &str, stderr: &str) -> LineRun {
    LineRun {
        status,
        stdout: stdout.to_owned(),
        stderr: stderr.to_owned(),
        unknown_calls: 0,
        unknown_by_call: BTreeMap::new(),
        unknown_missing_from_ring: 0,
    }
}

#[test]
fn differing_line_is_always_listed() {
    let mut docker = BTreeMap::new();
    let mut carrick = BTreeMap::new();
    let line = LineId::new(ImageName::Debian, "redirect_file_roundtrip");
    docker.insert(line.clone(), ok_run("hello\n"));
    carrick.insert(
        line.clone(),
        plain_run(
            RunStatus::Exited(1),
            "",
            "sh: 1: cannot create /tmp/c_redir: Read-only file system\n",
        ),
    );

    let (report, stopped) = summarize(&docker, &carrick);
    assert!(stopped.is_empty());
    let listed: Vec<&LineId> = report.gaps.iter().flat_map(|g| g.stopped.iter()).collect();
    assert!(
        listed.contains(&&line),
        "differing line must be listed, got: {:?}",
        report.gaps
    );
    assert_eq!(report.gaps[0].key, "Read-only file system");
}

#[test]
fn kernel_stop_is_never_shown_in_public_log() {
    let room = Folder::new("shell-stop-key").expect("folder");
    let priv_key = room.join("priv.pem");
    let pub_key = room.join("pub.pem");
    assert!(
        Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-out",
            ])
            .arg(&priv_key)
            .status()
            .expect("openssl genpkey")
            .success()
    );
    assert!(
        Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(&priv_key)
            .args(["-pubout", "-out"])
            .arg(&pub_key)
            .status()
            .expect("openssl pubout")
            .success()
    );

    let mut docker = BTreeMap::new();
    let mut carrick = BTreeMap::new();
    let secret_line = LineId::new(ImageName::Alpine, "secret_crash_trigger");
    docker.insert(secret_line.clone(), ok_run("ok\n"));
    carrick.insert(
        secret_line.clone(),
        plain_run(RunStatus::KernelStop, "", ""),
    );

    let (report, stopped) = summarize(&docker, &carrick);
    assert_eq!(stopped, vec![secret_line.clone()]);
    assert_eq!(report.stopped_count, 1);
    assert!(report.gaps.is_empty());

    // Serialized report (for cache) must never contain the stopped line name.
    let json = serde_json::to_string(&report).expect("json");
    assert!(
        !json.contains("secret_crash_trigger"),
        "cache json must not leak stopped line: {json}"
    );

    let diff = diff_nights(None, &report);
    let log = format_public_log(&diff, &report, &stopped, Some(&pub_key)).expect("public log");
    assert!(
        log.contains("1 lines aren't shown here"),
        "missing hidden count in log:\n{log}"
    );
    assert!(
        !log.contains("secret_crash_trigger"),
        "the log tells which line is left out:\n{log}"
    );

    // Decrypt the encrypted line with the private key to verify round-trip.
    let enc_line = log
        .lines()
        .find_map(|l| l.strip_prefix(STOPPED_ENCRYPTED_PREFIX))
        .expect("encrypted stopped line");
    let raw = run_openssl(
        Command::new("openssl").args(["base64", "-d", "-A"]),
        enc_line.as_bytes(),
    )
    .expect("base64 decode");
    let plain = run_openssl(
        Command::new("openssl")
            .args(["pkeyutl", "-decrypt", "-inkey"])
            .arg(&priv_key)
            .args(OAEP_PADDING),
        &raw,
    )
    .expect("decrypt");
    assert_eq!(
        String::from_utf8(plain).expect("utf8"),
        "alpine:secret_crash_trigger"
    );
}

#[test]
fn works_with_unknown_calls_is_separate_non_failure_section() {
    let mut docker = BTreeMap::new();
    let mut carrick = BTreeMap::new();
    let line = LineId::new(ImageName::Debian, "ls_etc_files");
    docker.insert(line.clone(), ok_run("/etc/group\n/etc/passwd\n"));
    carrick.insert(
        line.clone(),
        LineRun {
            status: RunStatus::Exited(0),
            stdout: "/etc/group\n/etc/passwd\n".to_owned(),
            stderr: String::new(),
            unknown_calls: 3,
            unknown_by_call: BTreeMap::from([("fcntl".to_owned(), 2), ("rename".to_owned(), 1)]),
            unknown_missing_from_ring: 0,
        },
    );

    let (report, stopped) = summarize(&docker, &carrick);
    assert!(stopped.is_empty());
    assert!(report.gaps.is_empty(), "matching line must not be a gap");
    assert_eq!(report.works_with_unknown.len(), 1);
    assert_eq!(report.works_with_unknown[0].line, line);
    assert_eq!(report.works_with_unknown[0].unknown_calls, 3);
    assert_eq!(report.works_with_unknown[0].calls.get("fcntl"), Some(&2));
    assert_eq!(report.works_with_unknown[0].calls.get("rename"), Some(&1));

    let diff = diff_nights(None, &report);
    let log = format_public_log(&diff, &report, &stopped, None).expect("log");
    assert!(
        log.contains(
            "Works, but asked for something that is missing:\n  debian:ls_etc_files (fcntl x2, rename x1)"
        ),
        "{log}"
    );
}

#[test]
fn docker_disagreement_is_caught_at_once() {
    let line = LineId::new(ImageName::Debian, "flaky_line");
    let mut r1 = BTreeMap::new();
    let mut r2 = BTreeMap::new();
    r1.insert(line.clone(), ok_run("12:00:01\n"));
    r2.insert(line.clone(), ok_run("12:00:02\n"));

    let flakes = check_docker_consistency(&r1, &r2);
    assert_eq!(flakes.len(), 1);
    assert_eq!(flakes[0].line, line);
}

#[test]
fn night_diff_puts_new_and_gone_first_and_sorts_gaps_by_count() {
    let mut docker = BTreeMap::new();
    let mut carrick = BTreeMap::new();
    for id in ["a", "b", "c"] {
        let l = LineId::new(ImageName::Debian, id);
        docker.insert(l.clone(), ok_run("ok\n"));
        carrick.insert(
            l,
            plain_run(
                RunStatus::Exited(1),
                "",
                "mkdir: cannot create: Read-only file system\n",
            ),
        );
    }
    let l_to = LineId::new(ImageName::Alpine, "hang");
    docker.insert(l_to.clone(), ok_run("ok\n"));
    carrick.insert(l_to.clone(), plain_run(RunStatus::Timeout, "", ""));

    let (tonight, _) = summarize(&docker, &carrick);
    assert_eq!(tonight.gaps.len(), 2);
    assert_eq!(tonight.gaps[0].key, "Read-only file system");
    assert_eq!(tonight.gaps[0].stopped.len(), 3);
    assert_eq!(tonight.gaps[1].key, "timeout");
    assert_eq!(tonight.gaps[1].stopped.len(), 1);

    let previous = NightReport {
        gaps: vec![carrick_ladder::shell_session::GapEntry {
            key: "Read-only file system".to_owned(),
            stopped: vec![
                LineId::new(ImageName::Debian, "a"),
                LineId::new(ImageName::Debian, "old_fixed"),
            ],
            unknown_calls: 0,
            calls: BTreeMap::new(),
            missing_from_ring: 0,
        }],
        works_with_unknown: Vec::new(),
        stopped_count: 0,
    };
    let diff = diff_nights(Some(&previous), &tonight);
    assert!(diff.has_previous);
    assert_eq!(diff.same_count, 1);
    assert_eq!(diff.gone_items.len(), 1);
    assert_eq!(diff.new_items.len(), 3);

    let log = format_public_log(&diff, &tonight, &[], None).expect("log");
    let new_pos = log.find("NEW:").expect("NEW section");
    let gone_pos = log.find("GONE:").expect("GONE section");
    let list_pos = log
        .find("Missing calls / messages")
        .expect("full list section");
    assert!(
        new_pos < list_pos && gone_pos < list_pos,
        "NEW and GONE must come before the long list:\n{log}"
    );
}

#[test]
fn hidden_line_leaves_nothing_else_in_log() {
    let room = Folder::new("shell-hidden-only").expect("folder");
    let priv_key = room.join("priv.pem");
    let pub_key = room.join("pub.pem");
    assert!(
        Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-out",
            ])
            .arg(&priv_key)
            .status()
            .expect("openssl genpkey")
            .success()
    );
    assert!(
        Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(&priv_key)
            .args(["-pubout", "-out"])
            .arg(&pub_key)
            .status()
            .expect("openssl pubout")
            .success()
    );

    let line_a = LineId::new(ImageName::Debian, "line_a");
    let line_b = LineId::new(ImageName::Alpine, "line_b");
    let mut docker = BTreeMap::new();
    let mut carrick = BTreeMap::new();
    docker.insert(line_a.clone(), ok_run("ok\n"));
    docker.insert(line_b.clone(), ok_run("ok\n"));
    carrick.insert(line_a.clone(), plain_run(RunStatus::KernelStop, "", ""));
    carrick.insert(
        line_b.clone(),
        plain_run(RunStatus::Exited(1), "", "err: Read-only file system\n"),
    );

    let previous = NightReport {
        gaps: vec![GapEntry {
            key: "Read-only file system".to_owned(),
            stopped: vec![line_a.clone(), line_b.clone()],
            unknown_calls: 0,
            calls: BTreeMap::new(),
            missing_from_ring: 0,
        }],
        works_with_unknown: Vec::new(),
        stopped_count: 0,
    };

    let (tonight, hidden) = summarize(&docker, &carrick);
    let diff = diff_nights(Some(&previous), &tonight);
    let log = format_public_log(&diff, &tonight, &hidden, Some(&pub_key)).expect("log");

    assert!(log.contains("1 lines aren't shown here"), "{log}");
    for forbidden in ["NEW:", "GONE:", "Missing calls", "line_a", "line_b"] {
        assert!(
            !log.contains(forbidden),
            "the log tells which line is left out (found `{forbidden}`):\n{log}"
        );
    }
}

#[test]
fn unanswered_kill_counts_as_hidden() {
    assert_eq!(timeout_status(true), RunStatus::Timeout);
    assert_eq!(
        timeout_status(false),
        RunStatus::KernelStop,
        "the log tells which line is left out"
    );
}

#[test]
fn kept_file_is_not_written_with_hidden_lines() {
    assert!(should_write_kept(&[]));
    assert!(
        !should_write_kept(&[LineId::new(ImageName::Debian, "line_a")]),
        "the log tells which line is left out"
    );
}

#[test]
fn session_lines_have_unique_ids_for_each_image() {
    let mut ids = BTreeSet::new();
    for line in SESSION {
        assert!(
            ids.insert(line.id),
            "duplicate session line id: {}",
            line.id
        );
    }
    assert!(lines_for(ImageName::Debian).len() >= 26);
    assert!(lines_for(ImageName::Alpine).len() >= 25);
}

#[test]
fn unknown_call_numbers_are_named_and_ring_overflow_is_noted() {
    assert_eq!(syscall_name(72, TargetArch::X86_64), "fcntl");
    assert_eq!(syscall_name(82, TargetArch::X86_64), "rename");
    assert_eq!(syscall_name(9999, TargetArch::X86_64), "syscall 9999");
    assert_eq!(syscall_name(25, TargetArch::Aarch64), "fcntl");
    assert_eq!(syscall_name(276, TargetArch::Aarch64), "renameat2");

    let before = vec![vec![Noted {
        number: 10,
        time: 100,
        event: Event::UnknownCall,
        thread: 1,
        about: 72,
        and: 0,
    }]];
    let marks = snapshot_trace_marks(&before);
    let after = vec![vec![
        Noted {
            number: 10,
            time: 100,
            event: Event::UnknownCall,
            thread: 1,
            about: 72,
            and: 0,
        },
        Noted {
            number: 20,
            time: 200,
            event: Event::UnknownCall,
            thread: 1,
            about: 82,
            and: 0,
        },
        Noted {
            number: 25,
            time: 250,
            event: Event::UnknownCall,
            thread: 1,
            about: 82,
            and: 0,
        },
    ]];
    let (calls, missing) = extract_unknown_calls(&marks, &after, 5, TargetArch::X86_64);
    assert_eq!(calls, BTreeMap::from([("rename".to_owned(), 2)]));
    assert_eq!(missing, 3);

    let line = LineId::new(ImageName::Debian, "sed_inplace");
    let docker = BTreeMap::from([(line.clone(), ok_run("ok\n"))]);
    let carrick = BTreeMap::from([(
        line,
        LineRun {
            status: RunStatus::Exited(1),
            stdout: String::new(),
            stderr: "sed: rename failed\n".to_owned(),
            unknown_calls: 5,
            unknown_by_call: calls,
            unknown_missing_from_ring: missing,
        },
    )]);
    let (report, stopped) = summarize(&docker, &carrick);
    let diff = diff_nights(None, &report);
    let log = format_public_log(&diff, &report, &stopped, None).expect("log");
    assert!(
        log.contains("rename x2, +3 not in ring") && log.contains("unknown call: rename"),
        "{log}"
    );
}
