//! The soft CPU as a backend: what `carrick-hvf` has to do, it has to do too.
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]

#[path = "../../carrick-hvf/tests/adapter/mod.rs"]
mod adapter;

/// A `Bell` that panics once leaves `SoftCpu` broken so every later `run` returns `Stop::Broken`
/// with its registers unchanged, even if kicked.
#[test]
fn a_soft_cpu_that_panicked_in_bell_never_runs_again() {
    use carrick_machine::{
        Backend, Bell, Cpu as _, CpuCount, CpuId, EntryState, RAM_BASE, Roster, Stop, VmConfig,
    };
    use carrick_soft_arm64::Soft;
    use carrick_wire::bytes_of;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    };

    struct PanicOnce(AtomicBool);
    impl Bell for PanicOnce {
        fn ring(&self, _: CpuId) {
            assert!(!self.0.swap(false, SeqCst), "doorbell fuse blown");
        }
    }

    let cfg = VmConfig {
        cpus: CpuCount::new(1).unwrap(),
        ram: 2 << 20,
    };
    let (vm, _) = Soft::create(&cfg, (), Arc::new(PanicOnce(AtomicBool::new(true)))).unwrap();
    let vm = Arc::new(vm);
    // HVC #0 (HVC_BELL); MOVZ X0, #7; HVC #1 (HVC_HALT)
    let code: [u32; 3] = [0xd400_0002, 0xd280_00e0, 0xd400_0022];
    vm.ram().write(RAM_BASE, &[bytes_of(&code)]).unwrap();

    let (roster, mut seats) = Roster::new(cfg.cpus);
    let entry = EntryState {
        pc: RAM_BASE.0,
        record: 0,
        registers: Vec::new(),
    };
    let mut cpu = vm.bind(seats.pop().unwrap(), &entry).unwrap();
    let sealed = roster.all_bound().unwrap();

    let caught = catch_unwind(AssertUnwindSafe(|| cpu.run(&sealed)));
    let payload = caught.expect_err("expected doorbell panic");
    let words = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("");
    assert!(words.contains("doorbell fuse blown"), "{words}");

    let at_panic = cpu.registers().unwrap().0;
    let second = cpu.run(&sealed);
    assert!(
        matches!(second, Stop::Broken(_)),
        "it ran again after a panic: {second:?}"
    );
    assert_eq!(
        cpu.registers().unwrap().0,
        at_panic,
        "registers changed after a panic"
    );

    vm.kick(CpuId(0));
    let kicked = cpu.run(&sealed);
    assert!(
        matches!(kicked, Stop::Broken(_)),
        "it ran again after a panic: {kicked:?}"
    );
    assert_eq!(
        cpu.registers().unwrap().0,
        at_panic,
        "registers changed after a panic"
    );
}
