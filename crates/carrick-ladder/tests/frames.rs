//! The lint for large frames finds one. The toy has a function that takes more than a whole stack, for `stacks.rs`, and the kernel with the
//! toy in it goes through the lint as the one that ships does in `scripts/lint.sh`.
use carrick_bare::{build_kernel, target_dir};
use carrick_frames::{Build, CPUS, Frame, frames};
use carrick_ladder::toy::TOO_LARGE;
use std::{env, process::Command};

#[test]
fn a_large_frame_is_named() {
    let us = env::current_exe().expect("this test");
    let prebuilt = env::var_os("CARRICK_MISTAKES_PREBUILT_READ")
        .filter(|value| !value.is_empty())
        .and_then(|_| {
            us.parent()
                .and_then(|deps| deps.parent())
                .map(|profile| profile.join("large-frames"))
        });
    let mut cmd = match prebuilt {
        Some(path) if cfg!(carrick_planted) && path.exists() => Command::new(path),
        _ => {
            let mut cargo = Command::new(env!("CARGO"));
            cargo
                .args([
                    "run",
                    "--locked",
                    "-p",
                    "carrick-frames",
                    "--bin",
                    "large-frames",
                ])
                .arg("--target-dir")
                .arg(target_dir(&us))
                .arg("--");
            if cfg!(carrick_planted) && env::var_os("RUSTFLAGS").is_none() {
                cargo.env(
                    "RUSTFLAGS",
                    "--cfg carrick_planted -C force-unwind-tables=yes",
                );
            }
            cargo
        }
    };
    let lint = cmd
        .args(["carrick-ladder", "kernel-test"])
        .output()
        .expect("it runs");
    let says = String::from_utf8_lossy(&lint.stderr);
    for cpu in CPUS {
        let begins = format!(
            "kernel-test, {}: carrick_ladder::toy::go_down_at_once takes ",
            cpu.name
        );
        let bytes = says.lines().find_map(|line| {
            let bytes = line.strip_prefix(&begins)?.split(' ').next()?;
            bytes.parse::<usize>().ok()
        });
        let bytes = bytes.unwrap_or_else(|| panic!("a large frame passes on {}: {says}", cpu.name));
        // It has little beside that.
        assert!(
            (TOO_LARGE..TOO_LARGE + 1024).contains(&bytes),
            "it has {bytes}"
        );
    }
    assert_eq!(lint.status.code(), Some(1), "{says}");
}
/// The kernel with the planted mistakes has a limit of its own, and only the toy's one function may go past it. That one is as large there as
/// it has to be, and hides no other.
#[test]
fn only_the_toy_may_have_a_large_frame() {
    let how = Build::WithMistakes;
    let frame = |bytes, name: &str| Frame {
        bytes,
        name: name.into(),
    };
    let frames = [
        frame(TOO_LARGE as u64, "carrick_ladder::toy::go_down_at_once"),
        frame(how.most() + 16, "carrick_ladder::toy::go_down"),
        frame(how.most(), "carrick_kernel::boot::Kernel<S>::a_record"),
    ];
    let names: Vec<_> = how.too_large(&frames).map(|its| &its.name).collect();
    assert_eq!(names, ["carrick_ladder::toy::go_down"]);
}
/// An ordinary kernel says nothing about its frames. That isn't the same as one without large ones.
#[test]
fn a_kernel_without_sizes_isnt_clean() {
    let file = build_kernel("carrick-ladder", "kernel-test");
    let [x86, arm] = CPUS;
    let ours = if cfg!(target_arch = "x86_64") {
        x86
    } else {
        arm
    };
    let why = frames(&file, ours).expect_err("a kernel without sizes passes");
    assert!(why.starts_with("nobody knows how large "), "{why}");
}
