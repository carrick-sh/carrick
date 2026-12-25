//! How many copies there are between a program and the kernel: one for a record, and whoever checks it checks that copy.
//! One for each piece of a `write` too, from the program's memory to where the host takes them. A copy from one place in
//! the kernel to another isn't counted.
use carrick_arch::{Arch, Pages, Rights, UserVa, VaRange};
use carrick_cpu_x86::Regs;
use carrick_guest_linux::{Arguments, LinuxRegs, NotCopied, Place, PlaceOrNull, arguments};
use carrick_kernel::{
    AllIdle, Cx, Exiting, Finding, Launch, Personality, Real, Roles, ThreadRole, Trouble, run,
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{FakeCpu, Host, Step},
    hoard::{Free, Hoard},
    hosted::{CODE, EXITED, LEAVE, PAGE, Slow, boot_with, code, launch, stop},
    toy::{EXIT, TOY, Toy, ToyRegs, load_code, map_pages},
};
use carrick_linux_abi::{Limit, Rlimit, Word};
use carrick_mem::{Goes, Pool, Pooled, Ref, Sys, as_dyn};
use carrick_sync::{Alerts, At, Drain, Top};
use carrick_wire::{Count, End, How, News, PersonalityName, StartError, bytes_of};

arguments! {
    /// Takes a record from one place to another.
    struct MoveArgs { from: Place<Rlimit>, to: Place<Rlimit> }
    /// Changes one where it is, as `ppoll` does with the time.
    struct ChangeArgs { at: PlaceOrNull<Rlimit>, was: Word }
}
const MOVE: u64 = 100;
const CHANGE: u64 = 102;
/// `MOVE`, while the program shares all its pages and somebody else has all the memory. It forgets how that went, as
/// `clone` may.
const MOVE_WITHOUT_MEMORY: u64 = 103;
/// What `MOVE` answers to a bad place.
const FAULT: u64 = 14;
/// Copies nothing.
const NOTHING: u64 = 101;
/// A page of zeros that the program may write to.
const ROOM: u64 = CODE + 16 * PAGE as u64;

/// The toy, but its threads have calls with a declaration.
struct Mover<S: Sys> {
    toy: Toy<S>,
    threads: Pool<Thread>,
}
struct Thread;
impl Pooled for Thread {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Personality<S> for Mover<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn name(&self) -> PersonalityName {
        TOY
    }
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        let process = self.toy.admit(at, what)?.process;
        let thread = Ref::new(at, &self.threads, Thread)?;
        let thread = as_dyn!(thread, dyn ThreadRole<S>);
        Ok(Roles { process, thread })
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
}
/// What a program has for us.
const RECORD: [u64; 2] = [0x1111, 0x2222];
fn moves<S: Sys>(cx: &mut Cx<'_, S>, args: MoveArgs) -> Result<(), NotCopied> {
    let (from, to) = (args.from.read(), args.to.read());
    let record = from.get(cx)?;
    assert_eq!(bytes_of(&record), bytes_of(&RECORD), "what came");
    to.put(cx, record)
}
fn changes<S: Sys>(cx: &mut Cx<'_, S>, args: ChangeArgs) -> Result<(), NotCopied> {
    let at = args.at.read().expect("it isn't null");
    let (mut record, back) = at.get_to_change(cx)?;
    assert_eq!(Word::from(record.soft.0), args.was.read(), "what is there");
    record.soft = Limit(record.soft.0 + 1);
    back.put(cx, record)
}
fn answer(done: Result<(), NotCopied>) -> u64 {
    match done {
        Ok(()) => 0,
        Err(NotCopied::Fault) => FAULT,
        Err(why) => unreachable!("{why:?}"),
    }
}
impl<S: Sys> ThreadRole<S> for Thread
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn load(&self, cx: &mut Cx<'_, S>, what: &Launch<S>) -> Result<(), StartError> {
        let room = VaRange {
            start: UserVa::new(ROOM).ok_or(StartError::BadProgram)?,
            pages: Pages(1),
        };
        let rights = Rights {
            write: true,
            execute: false,
        };
        let mapped = map_pages(&cx.space, &mut cx.at, &cx.me, room, rights);
        mapped.or(Err(StartError::NoMemory))?;
        load_code(cx, &what.payload)
    }
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        let [call, a, b] = cx.regs().call();
        // As they come from a program on x86-64.
        let regs = Regs {
            rdi: a,
            rsi: b,
            ..Regs::default()
        };
        #[expect(clippy::disallowed_methods, reason = "this is the program's door here")]
        let (_, all_args) = LinuxRegs::call(&regs);
        let answer = match call {
            MOVE => answer(moves(cx, MoveArgs::of(all_args))),
            CHANGE => answer(changes(cx, ChangeArgs::of(all_args))),
            MOVE_WITHOUT_MEMORY => {
                // So its first write to a page needs a new one.
                let shared = cx.space.duplicate(&mut cx.at, &cx.me, |_| Goes::Along);
                let _shared = shared.expect("there is memory yet");
                let mut all = Hoard::<S>::new(&mut cx.at, RAM);
                all.leave(&mut cx.at, Free::Apart(0), None, None);
                let _ = moves(cx, MoveArgs::of(all_args));
                0
            }
            NOTHING => 0,
            EXIT => {
                let (how, code) = (How::Exited, a as u32);
                return cx.end_process(End { how, code });
            }
            _ => unreachable!("it has five calls"),
        };
        cx.regs().answer(answer)
    }
    fn trouble(&self, cx: &mut Cx<'_, S>, _: Trouble) {
        let (how, code) = (How::Faulted, 0);
        cx.end_process(End { how, code })
    }
    fn attention(&self, _: &mut Cx<'_, S>, _: Alerts) {
        unreachable!("nobody posts any")
    }
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}

const RAM: u64 = 16 << 20;
fn boots() -> Host {
    boot_with(1, RAM, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| {
            let (toy, threads) = (Toy::new(|| ()), Pool::new::<Real<FakeCpu>>());
            kinds.add(at, Mover { toy, threads })
        })
    })
}
/// A record goes to a page that the program shares, and there is no memory for one of its own. The program ends, though its call
/// has forgotten what `put` said. The next one has memory again.
#[test]
fn a_place_without_memory_ends_the_program() {
    alone("a_place_without_memory_ends_the_program", || {
        let (mut host, mut slow) = (boots(), Slow::new(PAGE));
        let from = CODE + 2 * Step::LEN;
        let killed = News::Ended(End {
            how: How::OutOfMemory,
            code: 0,
        });
        for (job, call, end) in [(1, MOVE_WITHOUT_MEMORY, killed), (2, MOVE, EXITED)] {
            let steps = code(&[Step::Call([call, from, ROOM]), LEAVE]);
            launch(
                &mut host,
                job,
                [0; 3],
                &[&steps, bytes_of(&RECORD)].concat(),
            );
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(job, end)), "a page without memory");
        }
        stop(host)
    })
}

/// Once out of the program and once back. The second time it's taken from where the first has put it.
///
/// With a bad place to go to it has been taken out all the same. That is Linux's order: `prlimit64` has set the new limit
/// by the time it finds that the old one has nowhere to go.
#[test]
fn a_record_is_copied_once() {
    alone("a_record_is_copied_once", || {
        let mut host = boots();
        let mut slow = Slow::new(PAGE);
        let from = CODE + 3 * Step::LEN;
        let mut copies = |job, first, second| {
            let steps = [Step::Call(first), Step::Call(second), LEAVE];
            let before = host.counts()[Count::Copy as usize];
            let code = [&code(&steps), bytes_of(&RECORD)].concat();
            launch(&mut host, job, [0; 3], &code);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(job, EXITED)));
            host.counts()[Count::Copy as usize] - before
        };
        let without = copies(1, [NOTHING, 0, 0], [NOTHING, 0, 0]);
        let with = copies(2, [MOVE, from, ROOM], [MOVE, ROOM, ROOM + 16]) - without;
        assert_eq!(with, 4, "copies for a record, twice");
        let bad = copies(3, [MOVE, from, ROOM], [MOVE, ROOM, UserVa::END]) - without;
        assert_eq!(bad, 3, "copies when the second has nowhere to go");
        // The second finds what the first has left there.
        let changed = copies(4, [CHANGE, ROOM, 0], [CHANGE, ROOM, 1]) - without;
        assert_eq!(changed, 4, "copies for a record that is changed, twice");
        stop(host)
    })
}

/// `asks` writes so many bytes to standard output, or none. All else that it does is the same.
#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod on_carrick {
    use carrick::{Machine, System};
    use carrick_arch::PAGE;
    use carrick_bare::{HangLimit, alone, build_kernel};
    use carrick_elf::Machine as Cpu;
    use carrick_ladder::{
        programs::{ASKS, TargetArch, committed_bytes},
        run::{launch_file, watched},
    };
    use carrick_linux_abi::Program;
    use carrick_wire::{Count, How};
    use std::time::Duration;

    /// Far longer than it takes.
    const LIMIT: HangLimit = HangLimit::secs(30);

    /// The stream takes a piece whole or not at all, so nobody has to look at it before.
    #[test]
    fn a_write_copies_each_piece_once() {
        alone(LIMIT, || {
            let host = TargetArch::host().expect("one of our two CPUs");
            let file = committed_bytes(&ASKS, host).expect("its file");
            let (cpu, write) = if cfg!(target_arch = "x86_64") {
                (Cpu::X86_64, 1)
            } else {
                (Cpu::AARCH64, 64)
            };
            let program = Program::parse(&file, cpu).expect("a program");
            // Its own buffer, which ends with the program.
            let last = program.parts().last().expect("it has a buffer");
            let from = last.pages.end() - 4 * PAGE as u64;
            let kernel = build_kernel("carrick-ladder", "kernel-test");
            let life = |len: usize| {
                let machine = Machine::builder(System::from_kernel_file(kernel.clone()));
                let machine = machine.cpus(1).memory(64 << 20);
                let machine = watched(machine.start(LIMIT.time() / 2).expect("a machine"));
                // As long in both, so that the program's stack is the same.
                let call = format!("call:{write:x},1,{from:x},{len:04x}");
                let running = machine.run(launch_file(file.clone(), "asks", &[&call]));
                let output = running.expect("a launch").wait_with_output();
                let output = output.expect("it runs");
                assert_eq!(
                    (output.end.how, output.stdout.bytes.len()),
                    (How::Exited, len)
                );
                let counts = machine.shutdown_counted(Duration::ZERO);
                counts.expect("the CPU halts").kernel[Count::Copy as usize]
            };
            let nothing = life(0);
            for (len, pieces) in [(100, 1), (PAGE, 1), (3 * PAGE + 100, 4)] {
                assert_eq!(life(len) - nothing, pieces, "copies for a write of {len}");
            }
        })
    }
}
