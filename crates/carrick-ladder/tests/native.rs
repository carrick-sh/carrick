//! Only in the trial: the same storms on a second machine.
#[test]
fn storms() {
    let done = std::process::Command::new(env!("CARGO")).args(["run", "--locked", "-p", "carrick-ladder", "--bin", "soft-arm64"]).status();
    assert!(done.unwrap().success());
}
