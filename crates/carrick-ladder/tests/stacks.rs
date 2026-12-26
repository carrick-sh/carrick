//! What a machine does when one of its threads goes too deep on its kernel stack. A toy program asks for just that, with the call
//! `GO_DOWN`.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use carrick::{Crash, Error, LaunchSpec, Machine, System};
use carrick_arch::{KernelStack, PAGE};
use carrick_bare::{GUEST_PROFILE, HangLimit, alone, build_kernel_as};
use carrick_ladder::{
    programs::{TOY as PROGRAMS, TargetArch, committed_bytes},
    run::{until, watched, within},
    toy::{MARK, TOY},
};
use carrick_wire::{Cursor, bytes_of, index};
use std::{
    iter,
    sync::LazyLock,
    time::{Duration, Instant},
};

/// Far longer than any test takes.
const LIMIT: HangLimit = HangLimit::secs(30);
/// It looks at every stack whenever nobody has anything to do.
static CHECKED: LazyLock<Vec<u8>> =
    LazyLock::new(|| build_kernel_as("checked", "carrick-ladder", "kernel-test"));
/// As the kernel that ships, which never looks: only the page below a stack is left to notice anything.
static ORDINARY: LazyLock<Vec<u8>> =
    LazyLock::new(|| build_kernel_as(GUEST_PROFILE, "carrick-ladder", "kernel-test"));

fn machine(kernel: &[u8]) -> Machine {
    let kernel = System::from_kernel_file(kernel.to_vec());
    let machine = Machine::builder(kernel).cpus(2).memory(64 << 20);
    watched(machine.start(LIMIT.time() / 2).expect("a machine"))
}
/// How a program goes down its kernel stack.
#[derive(Clone, Copy)]
enum Way {
    /// So many bytes, in many small frames.
    Step(u64),
    /// In one frame, which is larger than a whole stack and what lies below it.
    AtOnce,
}
fn deep(way: Way) -> LaunchSpec {
    let mut specs = PROGRAMS.iter();
    let spec = specs.find(|spec| spec.name == "toy_deep");
    let host = TargetArch::host().expect("one of our two CPUs");
    let mut code = committed_bytes(spec.expect("it is on the list"), host).expect("its code");
    let words: [u64; 2] = match way {
        Way::Step(bytes) => [bytes, 0],
        Way::AtOnce => [0, 1],
    };
    code.extend_from_slice(bytes_of(&words));
    LaunchSpec::new(TOY, code)
}
/// It never gets to its first instruction, and sleeps for ever.
fn sleeps() -> LaunchSpec {
    LaunchSpec::new(TOY, Vec::new())
}

/// A test may wait for something that a machine tells nobody. If the machine stops meanwhile, it hears so at once, with the kernel's own
/// words. It used to go on until its time was over, and then say that something hadn't come (#5006).
#[test]
fn whoever_waits_hears_that_the_machine_has_stopped() {
    LazyLock::force(&CHECKED);
    alone(LIMIT, || {
        let machine = machine(&CHECKED);
        let sleeper = machine.run(sleeps()).expect("a launch");
        let (mut looks, mut stopped) = (0, None);
        let never = || {
            looks += 1;
            if stopped.is_none() {
                // Somebody waits already, and now it goes wrong. The program itself ends well: the kernel looks at the stacks once
                // both CPUs have nothing to do.
                let program = machine.run(deep(Way::Step(12 << 10))).expect("a launch");
                drop(program.wait());
                let over = sleeper.loaded().expect_err("a thread went too deep");
                assert!(matches!(over, Error::Kernel(_)), "{over:?}");
                stopped = Some(Instant::now());
            }
            false
        };
        let heard = until(&machine, within(Duration::from_secs(4)), never);
        let took = stopped.expect("it has looked").elapsed();
        let says = "the kernel gives up: STACK: a thread used more than 12 KiB of its stack: ";
        let why = heard.expect_err("nobody can say that it has come");
        assert!(why.starts_with(says), "{why}");
        assert!(
            looks == 1 && took < Duration::from_secs(1),
            "it heard that the machine has stopped only after {took:?}, and looked {looks} times"
        );
    })
}

/// How many pages of the machine's memory have many marks. A thread that goes down in small steps leaves hundreds in each.
fn marked(machine: &Machine) -> usize {
    let memory = machine.memory().expect("it has started");
    let is_marked = |page: &&[u8]| {
        let mut words = Cursor::starting(page, 0).expect("a page");
        let words = iter::from_fn(|| words.take::<u64>());
        words.filter(|word| *word == MARK).count() > 64
    };
    memory.chunks_exact(PAGE).filter(is_marked).count()
}
/// A thread goes over the end of its stack. The CPU itself stops it at the first page below, whatever this kernel checks or doesn't,
/// and the machine says so. Nothing else gets anything of it: only so many pages have the thread's marks.
fn overflows(way: Way, pages: usize) {
    LazyLock::force(&ORDINARY);
    alone(LIMIT, move || {
        let machine = machine(&ORDINARY);
        // So another thread's stack is in use, too.
        let sleeper = machine.run(sleeps()).expect("a launch");
        let program = machine.run(deep(way)).expect("a launch");
        let Err(Error::Kernel(wreck)) = program.wait() else {
            panic!("it came back from there")
        };
        assert!(sleeper.loaded().is_err(), "the whole machine has stopped");
        let marked = marked(&machine);
        assert_eq!(marked, pages, "pages that it has written on: {wreck}");
        let [Crash { why, site, .. }] = wreck.crashes.as_slice() else {
            panic!("one CPU stops, and the others only follow: {wreck}")
        };
        assert_eq!(why, "a kernel stack overflowed", "{wreck}");
        // Each stack is the upper half of a place that is twice as large.
        let [.., address] = site;
        let below = KernelStack::LEN - index(address % (2 * KernelStack::LEN as u64));
        assert!(
            (1..=PAGE).contains(&below),
            "it stopped {below} bytes below its stack, and not at the first page: {wreck}"
        );
    })
}
/// As a call that goes round and round, or has too many callers. Its own stack is full of marks.
#[test]
fn a_thread_that_goes_too_deep_stops_at_the_first_page() {
    overflows(Way::Step(4 * KernelStack::LEN as u64), KernelStack::PAGES)
}
/// As one large local. Its lowest byte would be in the next stack, so the compiler has to touch each page of it from the top. It stops
/// there before it has written anything.
#[test]
fn a_frame_that_is_too_large_stops_at_the_first_page() {
    overflows(Way::AtOnce, 0)
}
