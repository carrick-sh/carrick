//! Threads and processes on this machine's real CPUs: `kernel/row_tests.rs` says what each test does.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod machine;
#[path = "plant/stub.rs"]
mod stub;

use carrick_bare::{End, TestKernel};
use carrick_ladder::kernels::ROWS;
use carrick_wire::{BootRecord, KERNEL_NEEDS, MAX_CPUS, REACH};
use std::{sync::LazyLock, time::Duration};

static KERNEL: LazyLock<TestKernel> = LazyLock::new(|| machine::kernel("rows", ROWS));
fn passes(test: &str, rounds: u32) -> End {
    machine::passes(&KERNEL, test, rounds)
}

/// The runner of the planted mistakes has to know that, or it would start these machines side by side.
#[test]
fn this_binary_links_a_hypervisor() {
    let exe = std::env::current_exe().expect("this program");
    let limit = Duration::from_secs(60);
    let built = stub::built("kernel-has-a-machine", &exe, None, (limit, limit), None);
    let (twice, sums) = built.expect("a list of these tests");
    let known = twice.iter().map(|program| program.uses_vm);
    assert_eq!(known.collect::<Vec<_>>(), [true; 2], "{}", exe.display());
    assert_eq!(sums.vm_binaries, 2);
}
#[test]
fn each_cpu_ran_a_thread() {
    passes("each_cpu_ran_a_thread", 1_000);
}
#[test]
fn two_threads_pass_a_token() {
    let end = passes("two_threads_pass_a_token", 1_000_000);
    let [_, _, switches, wakes, asleep, awake, ..] = end.out;
    println!("{switches} switches, and {wakes} times a CPU was woken for a thread");
    println!(
        "the token came {asleep} times just after a thread had gone to sleep, {awake} just before"
    );
    // It's half and half. But a busy host may take one of the two CPUs away again and again.
    assert!(asleep.min(awake) > 1_000, "they never met in between");
}
#[test]
fn a_load_that_fails_ends_the_process() {
    passes("a_load_that_fails_ends_the_process", 1_000);
}
#[test]
fn a_launch_without_memory() {
    passes("a_launch_without_memory", 1);
}
#[test]
fn a_process_ends_in_order() {
    passes("a_process_ends_in_order", 1_000);
}
#[test]
fn nothing_is_left_after_a_program() {
    passes("nothing_is_left_after_a_program", 1_000);
}
#[test]
fn an_idle_cpu_keeps_no_space() {
    let end = passes("an_idle_cpu_keeps_no_space", 1);
    println!("after {} programs", end.out[1]);
}
#[test]
fn a_wait_ends_in_time_on_an_idle_cpu() {
    let end = passes("a_wait_ends_in_time_on_an_idle_cpu", 2_000);
    println!("at most {} us late", end.out[1]);
}
#[test]
fn an_earlier_time_moves_the_alarm() {
    let end = passes("an_earlier_time_moves_the_alarm", 200);
    println!(
        "{} of 200 times, and once only {} us late",
        end.out[1], end.out[4]
    );
}
#[test]
fn a_busy_lock_is_left_to_whoever_waits() {
    a_busy_lock(2)
}
/// With one other CPU, a number is always our own.
#[test]
fn a_lock_that_three_others_want_is_left_to_whoever_waits() {
    a_busy_lock(4)
}
fn a_busy_lock(cpus: u32) {
    let end = machine::passes_with(&KERNEL, "a_busy_lock_is_left_to_whoever_waits", cpus, 1_000);
    println!(
        "others have had it again at most {} times, and {} if each keeps it for 5 us",
        end.out[1], end.out[4]
    );
}
#[test]
fn two_programs_pass_a_token() {
    passes("two_programs_pass_a_token", 1_000_000);
}
#[test]
fn a_fault_ends_only_its_program() {
    passes("a_fault_ends_only_its_program", 100_000);
}
#[test]
fn a_program_keeps_its_registers() {
    passes("a_program_keeps_its_registers", 400_000);
}
#[test]
fn a_deadline_passes_while_a_program_runs() {
    let end = passes("a_deadline_passes_while_a_program_runs", 500);
    println!(
        "after {} programs, and at most {} us late",
        end.out[1], end.out[4]
    );
}
#[test]
fn who_gives_way_goes_last() {
    passes("who_gives_way_goes_last", 200);
}
#[test]
fn a_long_loop_breathes() {
    passes("a_long_loop_breathes", 200);
}
#[test]
fn a_personality_changes_a_thread_pointer() {
    passes("a_personality_changes_a_thread_pointer", 200);
}
#[test]
fn a_copy_goes_on_where_it_was() {
    passes("a_copy_goes_on_where_it_was", 200);
}
#[test]
fn a_parent_killed_before_the_commit_has_no_child() {
    passes("a_parent_killed_before_the_commit_has_no_child", 200);
}
#[test]
fn a_child_killed_before_its_first_step() {
    passes("a_child_killed_before_its_first_step", 200);
}
#[test]
fn an_abandoned_child_leaves_nothing() {
    passes("an_abandoned_child_leaves_nothing", 200);
}
#[test]
fn a_fork_without_memory_leaves_nothing() {
    let end = passes("a_fork_without_memory_leaves_nothing", 1);
    println!("a fork can fail at {} places", end.out[1]);
}
#[test]
fn a_container_ends_with_its_first_process() {
    passes("a_container_ends_with_its_first_process", 200);
}
/// Prints, and tests nothing.
#[test]
fn measure_a_fork() {
    // As it ships, without its checks of itself.
    let shipped = TestKernel {
        file: carrick_bare::build_kernel_as("release", "carrick-ladder", "rows"),
        tests: ROWS,
    };
    for (rounds, what) in [(1, "on one CPU"), (2, "with another CPU to wake")] {
        let end = machine::passes(&shipped, "measure_a_fork", rounds);
        let [.., best, median, fork, hz] = end.out;
        let ns = |ticks: u64| ticks as f64 * 1e9 / hz as f64;
        println!(
            "MEASURED {what}: fork, exit and wait: best {:.0} ns, median {:.0} ns, of which the fork {:.0} ns",
            ns(best),
            ns(median),
            ns(fork)
        );
    }
}
#[test]
fn a_container_ends_as_a_process_forks() {
    passes("a_container_ends_as_a_process_forks", 200);
}
#[test]
fn a_kill_ends_a_program() {
    passes("a_kill_ends_a_program", 1_000);
}
#[test]
fn a_kill_finds_a_program_at_its_new_cpu() {
    let end = passes("a_kill_finds_a_program_at_its_new_cpu", 1_000);
    println!("it took {} programs", end.out[1]);
}
#[test]
fn killed_programs_leave_the_token() {
    passes("killed_programs_leave_the_token", 2_000);
}
#[test]
fn a_call_ends_its_own_program() {
    passes("a_call_ends_its_own_program", 1_000);
}
#[test]
fn the_first_to_end_a_process_wins() {
    let end = passes("the_first_to_end_a_process_wins", 2_000);
    let [_, killed, _, _, left, ..] = end.out;
    println!("the kill came first {killed} times, and the program's own exit {left} times");
    assert!(killed.min(left) > 0, "they never met");
}
#[test]
fn an_alert_reaches_a_program() {
    passes("an_alert_reaches_a_program", 1_000);
}
#[test]
fn a_call_sets_a_time() {
    passes("a_call_sets_a_time", 20);
}
/// No CPU can set another's alarm, so nobody would hear of that time.
#[test]
fn a_time_on_another_cpus_clock() {
    let crash = machine::stops(&KERNEL, "a_time_on_another_cpus_clock", 2);
    assert!(
        crash
            .why
            .contains("TIME: somebody waits for a time on another CPU's clock"),
        "{crash:?}"
    );
}
#[test]
fn nobody_leaves_idle_during_the_check() {
    let end = passes("nobody_leaves_idle_during_the_check", 500);
    println!(
        "both alarms rang during the check {} times of 500",
        end.out[1]
    );
}
#[test]
fn a_late_nudge_waits_for_the_check() {
    passes("a_late_nudge_waits_for_the_check", 500);
}
#[test]
fn the_idle_check_names_a_lost_wake() {
    let crash = machine::stops(&KERNEL, "the_idle_check_names_a_lost_wake", 2);
    let says = "a thread sleeps that should have gone on: thread 1 waits for what nobody tells it of (()), which is there";
    assert!(crash.why.contains(says), "{crash:?}");
}
#[test]
fn the_idle_check_counts_every_object() {
    let crash = machine::stops(&KERNEL, "the_idle_check_counts_every_object", 2);
    let says = "objects wait that nobody shows: 1 wait, and 0 were shown";
    assert!(crash.why.contains(says), "{crash:?}");
}
#[test]
fn the_idle_check_counts_no_object_twice() {
    let crash = machine::stops(&KERNEL, "the_idle_check_counts_no_object_twice", 2);
    let says = "somebody shows an object twice: 1 wait, and 2 were shown";
    assert!(crash.why.contains(says), "{crash:?}");
}
#[test]
fn the_idle_check_asks_each_process() {
    let crash = machine::stops(&KERNEL, "the_idle_check_asks_each_process", 2);
    let says = "a law of this process's own doesn't hold: (in a process of the rows')";
    assert!(crash.why.contains(says), "{crash:?}");
}
#[test]
fn the_idle_check_looks_at_the_memory() {
    let crash = machine::stops(&KERNEL, "the_idle_check_looks_at_the_memory", 2);
    let says = "STACK: a thread used more than 12 KiB of its stack";
    assert!(crash.why.contains(says), "{crash:?}");
}
#[test]
fn the_idle_check_measures_each_cpus_own_stack() {
    let name = "the_idle_check_measures_each_cpus_own_stack";
    let crash = machine::stops(&KERNEL, name, 2);
    let deep = 1 - crash.cpu.0;
    let says = format!("STACK: a CPU's own stack is nearly full: CPU {deep} has used ");
    assert!(crash.why.contains(&says), "{crash:?}");
}
/// The machine's first thread has number 1. It launches this program after the two that show that every CPU
/// runs one.
#[test]
fn a_panic_is_recorded() {
    let crash = machine::stops(&KERNEL, "a_panic_is_recorded", 2);
    assert!(
        crash.why.contains("a program's thread gives up"),
        "{crash:?}"
    );
    assert_eq!(crash.thread, 4, "{crash:?}");
}
/// The panic handler needs nothing but the boot record.
#[test]
fn a_panic_before_the_kernel_exists_is_recorded() {
    let name = "a_panic_before_the_kernel_exists_is_recorded";
    let crash = machine::stops(&KERNEL, name, 2);
    assert!(crash.why.contains("nothing is here yet"), "{crash:?}");
    assert_eq!((crash.cpu.0, crash.thread), (0, 0), "{crash:?}");
}
/// What each CPU says that stops at such a boot record. It never gets as far as a test.
fn last_words(cpus: u32, change: fn(&mut BootRecord)) -> Vec<String> {
    let crashes = machine::stops_with(&KERNEL, ROWS[0].name, cpus, change);
    assert!(!crashes.is_empty(), "nobody says why");
    crashes.into_iter().map(|crash| crash.why).collect()
}
/// The CPU layer looks at the boot record first of all. The kernel file has no words for what it finds there,
/// because its panic handler doesn't know yet where they go. So the layer has to say it itself, on any CPU.
#[test]
fn a_law_that_breaks_before_the_kernel() {
    type Change = fn(&mut BootRecord);
    let ram: Change = |record| record.ram_len = REACH;
    let images: Change = |record| record.images_base = REACH - record.images_len + 1;
    let cpus: Change = |record| record.cpus = MAX_CPUS as u32 + 1;
    #[cfg_attr(target_arch = "x86_64", expect(unused_mut, reason = "arm64 has more"))]
    let mut laws = vec![
        (ram, "guest RAM outside the 512 GiB direct window"),
        (images, "guest image area outside the 512 GiB direct window"),
        (cpus, "more CPUs than static slots"),
    ];
    #[cfg(target_arch = "aarch64")]
    laws.push((
        // Nobody uses the last of these numbers. Here it looks like the last redistributor, and like that of a CPU
        // that we don't have. The boot record is on the page before the crash records.
        |record| {
            record.platform[3] = u64::MAX;
            let platform = record.crash - 4096 + std::mem::offset_of!(BootRecord, platform) as u64;
            record.platform[carrick_wire::arm64::REDISTRIBUTORS] = platform + 3 * 8 - 8;
        },
        "this CPU has no redistributor",
    ));
    for (change, why) in laws {
        for cpus in [1, 2] {
            let said = last_words(cpus, change);
            assert!(said.iter().all(|said| said == why), "{cpus} CPUs: {said:?}");
        }
    }
}
/// Every CPU looks at the first free byte, and only CPU 0 lays out the rest. So each has to know by itself that
/// it's RAM.
#[test]
fn a_kernel_without_room() {
    for cpus in [1, 4] {
        let short = |record: &mut BootRecord| {
            record.ram_len = record.free_base - record.ram_base + KERNEL_NEEDS - 4096;
        };
        let said = last_words(cpus, short);
        let right = |said: &String| said.contains("too little memory for the kernel");
        assert!(
            said.iter().all(right),
            "too little memory, and {cpus} CPUs say {said:?}"
        );
    }
}
