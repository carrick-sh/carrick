#[test]
#[ignore = "a probe"]
fn probe_5028_program() {
    use carrick::{LaunchSpec, Machine, Stdio};
    use std::time::Duration;
    let machine = Machine::builder(carrick_linux::linux())
        .cpus(2)
        .start(Duration::from_secs(10))
        .unwrap();
    let file = std::fs::read(std::env::var("PROBE_PROGRAM").unwrap()).unwrap();
    let program = carrick_linux::Program {
        path: c"/f".into(),
        file,
        args: vec![c"f".into(), c"carrick".into()],
        ..Default::default()
    };
    let stdout = Stdio::Captured { most: 1 << 20 };
    let run = machine
        .run(LaunchSpec {
            stdout,
            ..program.into()
        })
        .unwrap();
    let out = run.wait_with_output().unwrap();
    println!(
        "{}\n{:?}",
        String::from_utf8_lossy(&out.stdout.bytes),
        out.end
    );
}
