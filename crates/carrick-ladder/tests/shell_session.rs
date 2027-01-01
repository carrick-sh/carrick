//! Unit tests for the nightly real-image shell session comparison, diffing, encryption, and
//! planted mistakes (`ShellDiffNotListed`, `ShellStopShownInPublicLog`).
#![cfg(not(target_os = "none"))]

use carrick_ladder::{
    folder::Folder,
    shell_session::{
        ImageName, LineId, LineRun, NightReport, OAEP_PADDING, RunStatus, SESSION,
        STOPPED_ENCRYPTED_PREFIX, check_docker_consistency, diff_nights, format_public_log,
        lines_for, run_openssl, summarize,
    },
};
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
        LineRun {
            status: RunStatus::Exited(1),
            stdout: String::new(),
            stderr: "sh: 1: cannot create /tmp/c_redir: Read-only file system\n".to_owned(),
            unknown_calls: 0,
        },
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
        LineRun {
            status: RunStatus::KernelStop,
            stdout: String::new(),
            stderr: String::new(),
            unknown_calls: 0,
        },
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
        "stopped line id must not appear in public log:\n{log}"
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
        },
    );

    let (report, stopped) = summarize(&docker, &carrick);
    assert!(stopped.is_empty());
    assert!(report.gaps.is_empty(), "matching line must not be a gap");
    assert_eq!(report.works_with_unknown.len(), 1);
    assert_eq!(report.works_with_unknown[0].line, line);
    assert_eq!(report.works_with_unknown[0].unknown_calls, 3);

    let diff = diff_nights(None, &report);
    let log = format_public_log(&diff, &report, &stopped, None).expect("log");
    assert!(
        log.contains("Works, but asked for something that is missing:\n  debian:ls_etc_files (3 unknown calls)"),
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
            LineRun {
                status: RunStatus::Exited(1),
                stdout: String::new(),
                stderr: "mkdir: cannot create: Read-only file system\n".to_owned(),
                unknown_calls: 0,
            },
        );
    }
    let l_to = LineId::new(ImageName::Alpine, "hang");
    docker.insert(l_to.clone(), ok_run("ok\n"));
    carrick.insert(
        l_to.clone(),
        LineRun {
            status: RunStatus::Timeout,
            stdout: String::new(),
            stderr: String::new(),
            unknown_calls: 0,
        },
    );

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
fn session_lines_have_unique_ids_for_each_image() {
    let mut ids = BTreeSet::new();
    for line in SESSION {
        assert!(
            ids.insert(line.id),
            "duplicate session line id: {}",
            line.id
        );
    }
    assert!(lines_for(ImageName::Debian).len() >= 18);
    assert!(lines_for(ImageName::Alpine).len() >= 17);
}
