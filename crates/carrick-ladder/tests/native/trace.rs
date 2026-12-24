//! A trial that never lands: what the demonstration of slice 3 asks of real Linux, on the CPU that runs this.
#![cfg(target_os = "linux")]

use std::{
    io::Write as _,
    process::{Command, Stdio},
    thread,
};

/// Each by the digest of its list of CPUs, and how it gets strace.
const IMAGES: [(&str, &str, &str); 2] = [
    (
        "debian",
        "debian@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c",
        "apt-get update -qq && apt-get install -qqy strace",
    ),
    (
        "alpine",
        "alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e",
        "apk add --quiet strace",
    ),
];

/// What it prints on both outputs, if it gets this to read.
fn docker(args: &[&str], input: &str) -> String {
    let mut child = Command::new("docker")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("docker");
    let mut to = child.stdin.take().expect("its input");
    to.write_all(input.as_bytes()).expect("it reads");
    drop(to);
    let ran = child.wait_with_output().expect("it ends");
    let [out, err] = [ran.stdout, ran.stderr].map(|all| String::from_utf8_lossy(&all).into_owned());
    assert!(ran.status.success(), "{args:?}: {out}{err}");
    out + &err
}

#[test]
fn trace_the_demonstration() {
    let all = thread::scope(|scope| {
        let each = IMAGES.map(|(name, image, get)| {
            scope.spawn(move || {
                let tag = format!("carrick-trace-{name}");
                let file = format!("FROM {image}\nRUN {get}\n");
                docker(&["build", "--quiet", "--tag", &tag, "-"], &file);
                let run = [
                    "run",
                    "--rm",
                    "--interactive",
                    "--cap-add=SYS_PTRACE",
                    "--security-opt=seccomp=unconfined",
                    &tag,
                    "sh",
                    "-s",
                ];
                (name, docker(&run, include_str!("trace.sh")))
            })
        });
        each.map(|one| one.join().expect("it ran"))
    });
    for (name, said) in all {
        for line in said.lines() {
            eprintln!("TRACE {name} {line}");
        }
    }
}
