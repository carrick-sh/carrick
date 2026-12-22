//! The reviewer's probes on real hardware. Each prints how it ended.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use carrick_bare::run;
use carrick_kvm::{Kvm, KvmOptions};
use std::{fs, panic::catch_unwind};

#[test]
fn probes() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target/x86_64-unknown-none/release/guest"
    );
    let elf = fs::read(path).expect("build the guest first");
    let mut failed = Vec::new();
    for (test, cpus, rounds) in [
        ("selectors", 1, 1),
        ("last_word", 1, 1),
        ("local_table", 1, 1),
        ("step_over_syscall", 1, 1000),
        ("flush_storm", 4, 20_000),
        ("flush_storm", 12, 10_000),
        ("flush_storm", 20, 5_000),
        ("flush_storm", 40, 1_000),
    ] {
        let elf = elf.clone();
        let own = KvmOptions {
            kick_signal: libc::SIGUSR1,
        };
        let end = catch_unwind(move || run::<Kvm>(&elf, own, test, cpus, rounds));
        let good = matches!(&end, Ok(end) if end.halt.0 == 0 && end.done >= rounds);
        let word = if good { "held" } else { "FAILED" };
        match end {
            Ok(end) => println!("PROBE {test} on {cpus}: {word}: {end}"),
            Err(_) => println!("PROBE {test} on {cpus}: {word}: see the panic above"),
        }
        if !good {
            failed.push((test, cpus));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}
