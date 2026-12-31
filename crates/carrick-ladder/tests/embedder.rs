//! Somebody else's program that runs Linux programs on carrick. `only_builds.rs` has what their build is like.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick_bare::build_kernel_as;
use carrick_ladder::{
    plant::uses_vm,
    programs::{TargetArch, committed_bytes, named},
};
use std::{
    env,
    fs::{self, Permissions},
    os::unix::fs::PermissionsExt,
};
use theirs::{Folder, good};

mod theirs;

const THEIRS: &str = r#"
use carrick::{LaunchSpec, Machine, Stdio};
use carrick_linux::{Container, Image, linux};
use std::{env, error::Error, io::Write, time::Duration};

fn main() -> Result<(), Box<dyn Error>> {
    let machine = Machine::new(linux(), Duration::from_secs(30))?;
    let image = Image::pack(env::args().nth(1).ok_or("which folder?")?)?;
    let hello = Container::new(image).command(["/hello"]);
    let running = machine.run(LaunchSpec {
        stdout: Stdio::Captured { most: 1 << 20 },
        ..hello.launch()?
    })?;
    std::io::stdout().write_all(&running.wait_with_output()?.stdout.bytes)?;
    Ok(())
}
"#;

/// With their kernel, which is the same as in our own build, their program starts one of ours.
///
/// No mistake: the build has them, in `only_builds.rs`.
#[test]
fn somebody_elses_program_runs() {
    let theirs = Folder::new(THEIRS);
    let own = build_kernel_as("release", "carrick-kernel-linux", "carrick-kernel-linux");
    assert!(theirs.kernel == own, "another kernel than ours");

    let arch = TargetArch::host().expect("a CPU that we know");
    // Their image is a folder with one program in it.
    let image = theirs.dir.join("image");
    fs::create_dir_all(&image).expect("a folder");
    let hello = image.join("hello");
    let program = committed_bytes(named("hello"), arch).expect("a program");
    fs::write(&hello, program).expect("a program in their image");
    #[expect(
        clippy::disallowed_methods,
        reason = "nobody runs this file here: it goes into an image"
    )]
    let anybody_runs_it = Permissions::from_mode(0o755);
    fs::set_permissions(&hello, anybody_runs_it).expect("a program that runs");
    let done = theirs.cargo("run").arg("--").arg(image).output();
    assert_eq!(good(done.expect("run cargo")), "hello from carrick\n");
}

/// The runner of the planted mistakes looks for this name, or these tests would run beside others.
#[test]
fn another_program_has_our_machine() {
    let exe = env::current_exe().expect("this program");
    assert_eq!(uses_vm(&exe), Ok(true), "{}", exe.display());
}
