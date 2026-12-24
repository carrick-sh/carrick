//! A trial that never lands: what does Docker make of a layer behind a link of a lower one? It asks the Docker of GitHub's machine in three
//! ways, with the two tests that ask a Docker already: this one only changes the daemon's settings between them.
//!
//! Its name puts it first, so that no other test needs Docker meanwhile. **It does nothing on any other machine.**
#![cfg(target_os = "linux")]

use carrick_ladder::native::say_now;
use std::{env, fs, process::Command};

fn run(command: &mut Command) -> (bool, String) {
    let ran = command.output().expect("it starts");
    let text = [ran.stdout, ran.stderr].concat();
    (
        ran.status.success(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}
fn shell(script: &str) -> String {
    let (good, text) = run(Command::new("sh").args(["-ec", script]));
    if !good {
        say_now(&format!("TRIAL {script}: it failed"));
    }
    text
}
fn say(way: &str, text: &str) {
    for line in text.lines() {
        say_now(&format!("TRIAL {way}| {line}"));
    }
}

fn ask(way: &str) {
    say(
        way,
        &shell(
            "uname -r; docker version; docker info; containerd --version || true; sudo cat /etc/docker/daemon.json || true",
        ),
    );
    say(
        way,
        &shell("cat /sys/module/overlay/parameters/redirect_dir"),
    );
    let cargo = env::var_os("CARGO").expect("cargo runs this");
    let test = |args: &[&str]| run(Command::new(&cargo).args(["test", "--locked"]).args(args)).1;
    let list = [
        "-p",
        "carrick-ladder",
        "--test",
        "native",
        "docker_says_what_the_list_says",
        "--",
        "--nocapture",
    ];
    say(&format!("{way} list"), &test(&list));
    let record = concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/tmp/rules.txt");
    _ = fs::remove_file(record);
    let rules = [
        "-p",
        "carrick-oci",
        "--test",
        "oci",
        "docker_still_does_the_same",
        "--",
        "--ignored",
    ];
    say(&format!("{way} test"), &test(&rules));
    say(
        &format!("{way} rules"),
        &fs::read_to_string(record).unwrap_or_else(|why| why.to_string()),
    );
}

#[test]
fn docker_in_three_ways() {
    let is = |name: &str, what: &str| env::var(name).is_ok_and(|it| it == what);
    if !is("GITHUB_ACTIONS", "true") || !is("RUNNER_ENVIRONMENT", "github-hosted") {
        return;
    }
    ask("as-it-is");
    let restart = "sudo systemctl reset-failed docker; sudo systemctl restart docker; docker info > /dev/null";
    say(
        "alone",
        &shell(&format!(
            "echo N | sudo tee /sys/module/overlay/parameters/redirect_dir; {restart}"
        )),
    );
    ask("alone");
    let store = r#"echo Y | sudo tee /sys/module/overlay/parameters/redirect_dir
        old=$(sudo cat /etc/docker/daemon.json || echo '{}')
        echo "$old" | jq '.features["containerd-snapshotter"] = true' | sudo tee /etc/docker/daemon.json"#;
    say("containerd", &shell(&format!("{store}\n{restart}")));
    ask("containerd");
    // Nobody needs the rest of this job.
    say(
        "end",
        &shell(&format!("kill {}", std::os::unix::process::parent_id())),
    );
    panic!("a trial never passes")
}
