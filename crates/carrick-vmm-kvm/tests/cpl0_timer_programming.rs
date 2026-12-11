//! Live KVM timer programming cost: each sleep enters the production CPL0
//! scheduler, which arms the local timer. KVM's own vCPU statistics count
//! instructions emulated in the xAPIC MMIO page, including redundant writes.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![allow(clippy::expect_used, clippy::panic)]

#[path = "common/kvm_pool_fixture.rs"]
#[allow(dead_code)]
mod kvm_pool_fixture;

const SCALE_POINTS: [u32; 3] = [16, 64, 256];
// Once `LVT_TIMER` is programmed in TSC-deadline mode on a vCPU's first arm
// (#3911), each timer arm is only `wrmsr IA32_TSC_DEADLINE` (0x6e0) and does
// not touch xAPIC MMIO. Each sleep's timer interrupt still reads ISR and writes
// EOI (~2 emulated MMIO instructions per sleep); restoring the per-arm LVT
// write adds at least 2 (arm-only) to 5 (arm + disarm) emulations per sleep,
// crossing this bound.
const EMULATIONS_PER_SLEEP: u64 = 3;
// KVM also counts intercepted CPUID and MSR writes separately from MMIO
// emulation. The production sleep path uses about nine exits per iteration
// after setup (MSR writes, HLT, ISR read, EOI write); re-reading timer
// capability or restoring per-arm LVT MMIO writes crosses this bound.
const EXITS_PER_SLEEP: u64 = 12;

struct Point {
    rounds: u32,
    tsc_deadline_arms: u64,
    emulations: u64,
    exits: u64,
}

fn run_point(rounds: u32) -> Point {
    let elf = kvm_pool_fixture::assemble_fixture(
        "native_root_nanosleep_timer.S",
        &[&format!("-DLOOP_COUNT={rounds}")],
    );
    let mut census = None;
    let outcome = kvm_pool_fixture::run_pool_fixture_with(&elf, 128, |carrier| {
        census = Some(carrier.kernel_stats().expect("live KVM stats"));
    });
    assert_eq!(outcome.run.exit_code, 0, "every nanosleep completed");
    let tsc_deadline_arms = outcome
        .physical
        .tsc_deadline_arms()
        .expect("read carrier TSC-deadline arm count");
    let totals = census
        .expect("census bound before the run")
        .totals()
        .expect("read carrier KVM stats");
    let emulations = totals
        .get("insn_emulation")
        .expect("KVM publishes instruction emulation count");
    let exits = totals.get("exits").expect("KVM publishes exit count");
    Point {
        rounds,
        tsc_deadline_arms,
        emulations,
        exits,
    }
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
    // This budget is for the qualified TSC-deadline route: `LVT_TIMER` is
    // programmed once per CPU, and subsequent arms write only `IA32_TSC_DEADLINE`.
    let points: Vec<_> = SCALE_POINTS.into_iter().map(run_point).collect();
    for point in &points {
        eprintln!(
            "nanosleeps={} tsc_deadline_arms={} kvm_emulations={} kvm_exits={}",
            point.rounds, point.tsc_deadline_arms, point.emulations, point.exits
        );
        assert!(
            point.tsc_deadline_arms >= u64::from(point.rounds),
            "timer cost fixture did not arm IA32_TSC_DEADLINE for each nanosleep: \
             {} arms for {} nanosleeps",
            point.tsc_deadline_arms,
            point.rounds
        );
    }
    let base = &points[0];
    for point in &points[1..] {
        let extra_arms = point
            .tsc_deadline_arms
            .saturating_sub(base.tsc_deadline_arms);
        let extra = point.emulations.saturating_sub(base.emulations);
        let extra_exits = point.exits.saturating_sub(base.exits);
        let sleeps = u64::from(point.rounds - base.rounds);
        assert!(
            extra_arms >= sleeps,
            "timer cost fixture did not arm IA32_TSC_DEADLINE for each additional nanosleep: \
             {extra_arms} arms for {sleeps} more nanosleeps"
        );
        assert!(
            extra <= sleeps * EMULATIONS_PER_SLEEP,
            "WorkBudgetExceeded: {extra} extra emulated instructions for {sleeps} more \
             production nanosleeps (budget {}); the APIC and LVT_TIMER are programmed once per CPU, \
             not on every arm",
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
