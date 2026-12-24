//! Only in the trial: the other files on a second machine.
#[test]
fn others() {
    let done = std::process::Command::new(env!("CARGO")).env("SECOND", "1").args(["run", "--locked", "-p", "carrick-ladder", "--bin", "soft-arm64", "--", "4"]).status();
    assert!(done.unwrap().success());
}
