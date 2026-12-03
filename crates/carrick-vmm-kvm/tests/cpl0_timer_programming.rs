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
// A run that bypasses most timer arms (for example after host descheduling)
// cannot certify an upper cost bound. Reject it instead of reporting green.
const MIN_EMULATIONS_PER_SLEEP: u64 = 7;
// KVM also counts intercepted CPUID separately from MMIO emulation. The
// production sleep path uses about fifteen exits per iteration after setup;
// re-reading timer capability on every arm crosses this independent bound.
const EXITS_PER_SLEEP: u64 = 16;

fn run_point(rounds: u32) -> (u32, u64, u64) {
    let elf = kvm_pool_fixture::assemble_fixture(
        "native_root_nanosleep_timer.S",
        &[&format!("-DLOOP_COUNT={rounds}")],
    );
    let mut census = None;
    let outcome = kvm_pool_fixture::run_pool_fixture_with(&elf, 128, |carrier| {
        census = Some(carrier.kernel_stats().expect("live KVM stats"));
    });
    assert_eq!(outcome.run.exit_code, 0, "every nanosleep completed");
    let totals = census
        .expect("census bound before the run")
        .totals()
        .expect("read carrier KVM stats");
    let emulations = totals
        .get("insn_emulation")
        .expect("KVM publishes instruction emulation count");
    let exits = totals.get("exits").expect("KVM publishes exit count");
    (rounds, emulations, exits)
}

#[test]
fn serial_host_nanosleep_timer_arms_do_not_reenable_apic() {
    const TEST: &str = "serial_host_nanosleep_timer_arms_do_not_reenable_apic";
    // Print the inapplicability on the parent test process; the bounded
    // runner captures successful child stderr and does not forward it.
    if let Ok(kvm) = kvm_ioctls::Kvm::new()
        && !kvm.check_extension(kvm_ioctls::Cap::TscDeadlineTimer)
    {
        // libtest captures successful test output by default. Write to the
        // test process' real stderr so the gate receipt records the missing
        // hardware mode instead of presenting an unexplained green result.
        const NOTICE: &[u8] =
            b"INAPPLICABLE: KVM lacks TSC-deadline support; x86 timer cost witness did not run\n";
        // SAFETY: NOTICE is a static byte slice and stderr is borrowed only
        // for this one write; a failed write cannot affect guest execution.
        unsafe { libc::write(libc::STDERR_FILENO, NOTICE.as_ptr().cast(), NOTICE.len()) };
        return;
    }
    if !kvm_pool_fixture::bounded_child::in_bounded_child(TEST, std::time::Duration::from_secs(120))
    {
        return;
    }
    // This budget is for the qualified TSC-deadline route: its one xAPIC
    // LVT write per arm differs from the fallback's three MMIO writes.
    let points: Vec<_> = SCALE_POINTS.into_iter().map(run_point).collect();
    for (rounds, emulations, exits) in &points {
        eprintln!("nanosleeps={rounds} kvm_emulations={emulations} kvm_exits={exits}");
    }
    let base = points[0];
    for (rounds, emulations, exits) in points.into_iter().skip(1) {
        let extra = emulations.saturating_sub(base.1);
        let extra_exits = exits.saturating_sub(base.2);
        let sleeps = u64::from(rounds - base.0);
        assert!(
            extra >= sleeps * MIN_EMULATIONS_PER_SLEEP,
            "timer cost fixture did not exercise enough live timer arms: \
             {extra} emulations for {sleeps} more nanosleeps"
        );
        assert!(
            extra <= sleeps * EMULATIONS_PER_SLEEP,
            "WorkBudgetExceeded: {extra} extra emulated instructions for {sleeps} more \
             production nanosleeps (budget {}); the APIC is enabled once per CPU, not on every arm",
            sleeps * EMULATIONS_PER_SLEEP
        );
        assert!(
            extra_exits <= sleeps * EXITS_PER_SLEEP,
            "WorkBudgetExceeded: {extra_exits} extra KVM exits for {sleeps} more \
             production nanosleeps (budget {}); timer capability is read once per CPU",
            sleeps * EXITS_PER_SLEEP
        );
    }
}
