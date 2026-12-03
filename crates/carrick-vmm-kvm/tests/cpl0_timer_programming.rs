//! Live KVM timer programming cost: each sleep enters the production CPL0
//! scheduler, which arms the local timer. KVM's own vCPU statistics count
//! instructions emulated in the xAPIC MMIO page, including redundant writes.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![allow(clippy::expect_used, clippy::panic)]

#[path = "common/kvm_pool_fixture.rs"]
#[allow(dead_code)]
mod kvm_pool_fixture;

const SCALE_POINTS: [u32; 3] = [16, 64, 256];
// One sleep can rearm its deadline at several scheduler boundaries. The
// remaining APIC LVT, EOI and wake operations fit below twelve emulations;
// repeatedly enabling the APIC adds at least two writes per arm.
const EMULATIONS_PER_SLEEP: u64 = 12;

fn run_point(rounds: u32) -> (u32, u64) {
    let elf = kvm_pool_fixture::assemble_fixture(
        "native_root_nanosleep_timer.S",
        &[&format!("-DLOOP_COUNT={rounds}")],
    );
    let mut census = None;
    let outcome = kvm_pool_fixture::run_pool_fixture_with(&elf, 128, |carrier| {
        census = Some(carrier.kernel_stats().expect("live KVM stats"));
    });
    assert_eq!(outcome.run.exit_code, 0, "every nanosleep completed");
    let emulations = census
        .expect("census bound before the run")
        .totals()
        .expect("read carrier KVM stats")
        .get("insn_emulation")
        .expect("KVM publishes instruction emulation count");
    (rounds, emulations)
}

#[test]
fn serial_host_nanosleep_timer_arms_do_not_reenable_apic() {
    const TEST: &str = "serial_host_nanosleep_timer_arms_do_not_reenable_apic";
    if !kvm_pool_fixture::bounded_child::in_bounded_child(TEST, std::time::Duration::from_secs(120))
    {
        return;
    }
    let points: Vec<_> = SCALE_POINTS.into_iter().map(run_point).collect();
    for (rounds, emulations) in &points {
        eprintln!("nanosleeps={rounds} kvm_emulations={emulations}");
    }
    let base = points[0];
    for (rounds, emulations) in points.into_iter().skip(1) {
        let extra = emulations.saturating_sub(base.1);
        let sleeps = u64::from(rounds - base.0);
        assert!(
            extra <= sleeps * EMULATIONS_PER_SLEEP,
            "WorkBudgetExceeded: {extra} extra emulated instructions for {sleeps} more \
             production nanosleeps (budget {}); the APIC is enabled once per CPU, not on every arm",
            sleeps * EMULATIONS_PER_SLEEP
        );
    }
}
