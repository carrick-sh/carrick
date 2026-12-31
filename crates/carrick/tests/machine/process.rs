//! What the library does to the process that starts it. Each of these has a process of its own.
use super::{output::*, *};
use std::{
    collections::{BTreeMap, VecDeque},
    env,
    io::{self, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsFd, AsRawFd, RawFd},
        unix::process::CommandExt,
    },
    process::{Child, Command, Stdio as To, exit},
    ptr::null,
    sync::{
        atomic::{AtomicU32, Ordering::Relaxed},
        mpsc::{self, RecvTimeoutError},
    },
};

/// The same test once more, in a process of its own. `None` if this is that one.
fn again(name: &str) -> Option<Command> {
    const THERE: &str = "CARRICK_TEST_OF_ITS_OWN";
    if env::var_os(THERE).is_some() {
        return None;
    }
    let mut it = Command::new(env::current_exe().unwrap());
    let name = format!("process::{name}");
    it.args(["--exact", &name, "--nocapture"]).env(THERE, "1");
    it.stdin(To::piped())
        .stdout(To::piped())
        .stderr(To::piped());
    Some(it)
}
/// In that process. Nobody prints anything after the test, because there may be nobody who reads it.
fn here(test: impl FnOnce() + Send + 'static) -> ! {
    LazyLock::force(&KERNEL);
    let (goes, gone) = mpsc::channel::<()>();
    let test = thread::spawn(move || {
        let _goes = goes;
        test()
    });
    if gone.recv_timeout(LIMIT.time()) == Err(RecvTimeoutError::Timeout) {
        eprintln!("after {:?} it is still waiting", LIMIT.time());
        exit(3)
    }
    exit(match test.join() {
        Ok(()) => 0,
        Err(_) => 1,
    })
}
fn went_well(mut child: Child) {
    let mut said = String::new();
    let stderr = child.stderr.take();
    stderr.map(|mut errors| errors.read_to_string(&mut said));
    let end = child.wait().unwrap();
    assert!(end.success(), "{end}: {said}");
}
/// The test in there has begun, and waits for [`go_on`]. Before that, the harness writes to standard output too.
fn until_it_waits(child: &mut Child) -> std::process::ChildStdout {
    let mut stdout = child.stdout.take().unwrap();
    let mut said = Vec::new();
    while !said.ends_with(WAITS) {
        let mut byte = [0];
        stdout.read_exact(&mut byte).unwrap();
        said.extend(byte);
    }
    stdout
}
fn go_on(child: &mut Child) {
    drop(child.stdin.take());
}
const WAITS: &[u8] = b"it waits";
fn wait_for_the_other() {
    io::stdout().write_all(WAITS).unwrap();
    io::stdout().flush().unwrap();
    assert_eq!(io::stdin().read(&mut [0]).unwrap(), 0);
}

static HANDLED: AtomicU32 = AtomicU32::new(0);
/// What a process does with a signal.
fn handle(signal: i32, how: usize) {
    // SAFETY: zeros are a good one, but for what we fill in.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = how;
    // SAFETY: the handler only counts, and nobody else in this process uses the signal.
    let done = unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) };
    assert_eq!(done, 0, "{}", io::Error::last_os_error());
}
fn count() -> usize {
    extern "C" fn count(_: i32) {
        HANDLED.fetch_add(1, Relaxed);
    }
    count as extern "C" fn(i32) as usize
}
/// Of the thread that calls it. `how` is what `pthread_sigmask` wants to hear.
fn mask(how: i32, signals: &[i32]) -> Vec<i32> {
    let mut set = MaybeUninit::uninit();
    let mut before = MaybeUninit::uninit();
    // SAFETY: the first call fills in the set. The last one fills in what there was.
    let before = unsafe {
        libc::sigemptyset(set.as_mut_ptr());
        for &signal in signals {
            libc::sigaddset(set.as_mut_ptr(), signal);
        }
        libc::pthread_sigmask(how, set.as_ptr(), before.as_mut_ptr());
        before.assume_init()
    };
    // SAFETY: a good set.
    let is_in = |&signal: &i32| unsafe { libc::sigismember(&before, signal) } == 1;
    (1..32).filter(is_in).collect()
}

/// Both of ours to read.
#[test]
fn inherited_output_goes_where_ours_goes() {
    let Some(mut child) = again("inherited_output_goes_where_ours_goes") else {
        here(|| {
            let all = script().put(0, b"to one").put(6, b"to the other");
            let all = all.loaded(1).open(2, 1).open(3, 2);
            let second = send_all(3, span(6, 12));
            let all = all.call(send(2, 6), 6, None).call(second, 12, None);
            let machine = machine();
            let all = inherits(all.close(2).close(3).ended(1));
            assert_eq!(machine.run(all).unwrap().wait().unwrap(), DONE);
            // It's out already.
            print!("|");
            eprint!("|");
            io::stdout().flush().unwrap();
            machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
        })
    };
    let output = child.output().unwrap();
    let (out, err) = (&output.stdout[..], &output.stderr[..]);
    let (out, err) = (String::from_utf8_lossy(out), String::from_utf8_lossy(err));
    assert!(output.status.success(), "{err}");
    assert!(out.ends_with("to one|"), "{out}");
    assert_eq!(err, "to the other|");
}
fn inherits(script: Script) -> LaunchSpec {
    LaunchSpec {
        stdout: Stdio::Inherit,
        stderr: Stdio::Inherit,
        ..script.end()
    }
}

/// The embedder may put something else in the place of its standard output once the program is launched.
#[test]
fn a_program_keeps_what_it_was_lent() {
    let Some(mut child) = again("a_program_keeps_what_it_was_lent") else {
        here(|| {
            let all = script().put(0, b"for the old one").loaded(1);
            let all = all.ask(10, next_command()).ring().wait(1);
            let all = all.open(2, 1).call(send(2, 15), 15, None).close(2);
            let all = all.ended(1).loaded(2).ended(2);
            let machine = machine();
            let first = machine.run(LaunchSpec {
                stdout: Stdio::Inherit,
                ..all.end()
            });
            let nowhere = std::fs::File::create("/dev/null").unwrap();
            // SAFETY: standard output is nobody's in particular.
            assert_eq!(unsafe { libc::dup2(nowhere.as_raw_fd(), 1) }, 1);
            assert_eq!(machine.run(second()).unwrap().wait().unwrap(), DONE);
            assert_eq!(first.unwrap().wait().unwrap(), DONE);
        })
    };
    let output = child.output().unwrap();
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{said}");
    assert!(output.stdout.ends_with(b"for the old one"), "{output:?}");
}

/// So the kernel makes one stream of it, and what goes to both keeps its order.
#[test]
fn two_names_of_one_place_are_one_offer() {
    let Some(mut child) = again("two_names_of_one_place_are_one_offer") else {
        here(|| {
            let machine = machine();
            let program = machine.run(inherits(script().open(2, 1).open(3, 2).loaded(1).ended(1)));
            let Err(why) = program.unwrap().wait() else {
                panic!("somebody offers 2")
            };
            let why = why.to_string();
            assert!(why.contains("opens 2, which nobody offers"), "{why}");
        })
    };
    let (mut reader, writer) = io::pipe().unwrap();
    child.stdout(writer.try_clone().unwrap()).stderr(writer);
    let mut there = child.spawn().unwrap();
    drop(child);
    let mut said = String::new();
    reader.read_to_string(&mut said).unwrap();
    assert!(there.wait().unwrap().success(), "{said}");
}

/// Nobody reads our standard output. Another program goes on, and the machine stops all the same.
#[test]
fn a_slow_lent_descriptor_stops_nothing_else() {
    let Some(mut child) = again("a_slow_lent_descriptor_stops_nothing_else") else {
        here(|| {
            let all = script().loaded(1).open(2, 1);
            let all = all.ask(20, send(2, MUCH)).ring();
            let all = all.ask(10, next_command()).ring().wait(1);
            let all = all.loaded(2).open(3, 3).call(send(3, 5), 5, None);
            let all = all.close(3).ended(2);
            // The command to stop, and after that the answer to those bytes.
            let all = all.killed().ask(10, next_command()).ring().wait(2);
            let all = all.expect(20, 0, CLOSED);
            let all = all.step(Step::HALT, HaltCode::DONE.0, &[]);

            let before = threads();
            let machine = one_cpu();
            let (first, [mut reader, _]) = with_pipes_for_ours(|| {
                machine.run(LaunchSpec {
                    stdout: Stdio::Inherit,
                    ..piped(all)
                })
            });
            // The write has begun, and has far more than fits.
            reader.read_exact(&mut [0]).unwrap();
            let output = machine.run(script().end()).unwrap().wait_with_output();
            assert_eq!(output.unwrap().stdout.bytes.len(), 5);
            assert!(!guest_memory().is_empty(), "nobody sees the machine's");
            let (grace, start) = (Duration::from_millis(100), Instant::now());
            let why = machine.shutdown(grace, ANSWERS.time());
            let why = why.expect_err("nobody hears that a thread hangs");
            // The program has had it, and then whoever reads.
            assert!(start.elapsed() >= 2 * grace, "{:?}", start.elapsed());
            assert_eq!(
                why.to_string(),
                "the machine has stopped, but nobody has read our [Stdout] in time"
            );
            assert!(matches!(first.unwrap().wait(), Err(Error::Stopped)));
            only_the_hang_is_left("shutdown", &before);
            drop(reader);
        })
    };
    went_well(child.stdout(To::null()).spawn().unwrap());
}

/// The program's last line has gone to our own output. A child of it writes more to the same stream, and nobody reads
/// that. The program is over all the same, and whoever waits for it hears that.
#[test]
fn a_line_that_has_gone_waits_for_no_other() {
    let Some(mut child) = again("a_line_that_has_gone_waits_for_no_other") else {
        here(|| {
            // They lie around the end of their ring: the line, and then far more than any pipe holds.
            const LINE: u32 = 5;
            let (stream, ring) = (StreamId(2), span(0, MUCH));
            let send = |first: u32| Request::Send {
                stream,
                ring,
                first: first.into(),
            };
            let all = script().loaded(1).open(2, 1);
            let all = all.call(send(MUCH - LINE), LINE.into(), None);
            let all = all.ask(20, send(MUCH)).ring().ended(1);
            // The command to stop, and the answer to the rest.
            let all = all.ask(10, next_command()).ring().wait(2);
            let all = all.expect(20, 0, CLOSED);
            let all = inherits(all.step(Step::HALT, HaltCode::DONE.0, &[]));
            let machine = one_cpu();
            let (program, [mut reader, _]) = with_pipes_for_ours(|| machine.run(all));
            assert_eq!(program.unwrap().wait().unwrap(), DONE);
            reader.read_exact(&mut [0; LINE as usize + 1]).unwrap();
            machine
                .shutdown(Duration::ZERO, ANSWERS.time())
                .unwrap_err();
        })
    };
    went_well(child.stdout(To::null()).spawn().unwrap());
}

/// A write to our standard output hangs, and one to our standard error. However the machine ends, nobody waits for
/// those two, and nothing is left of it but their threads. These go once the writes are over.
#[test]
fn two_writes_that_hang_hold_up_nobody() {
    let Some(mut child) = again("two_writes_that_hang_hold_up_nobody") else {
        here(|| {
            type Ends = fn(Machine);
            let ends: [(&str, Ends); 3] = [
                ("shutdown", |machine| {
                    let why = machine
                        .shutdown(Duration::ZERO, ANSWERS.time())
                        .unwrap_err();
                    let words = "nobody has read our [Stdout, Stderr] in time";
                    assert!(why.to_string().contains(words), "{why}");
                }),
                ("give_up", |machine| drop(machine.give_up(ANSWERS.time()))),
                ("the last drop", drop),
            ];
            let before = threads();
            for (what, end) in ends {
                // If it hangs, this says which.
                eprintln!("{what}, beside two writes that hang:");
                let all = script().loaded(1).open(2, 1).open(3, 2);
                let all = all.ask(20, send(2, MUCH)).ask(21, send(3, MUCH)).ring();
                // The command to stop, and the answers to both.
                let all = all.killed().ask(10, next_command()).ring().wait(3);
                let all = all.expect(20, 0, CLOSED).expect(21, 0, CLOSED);
                let all = inherits(all.step(Step::HALT, HaltCode::DONE.0, &[]));
                let machine = one_cpu();
                let (program, mut readers) = with_pipes_for_ours(|| machine.run(all));
                let program = program.unwrap();
                for reader in &mut readers {
                    // Each write has begun, and has far more than fits.
                    reader.read_exact(&mut [0]).unwrap();
                }
                assert!(!guest_memory().is_empty(), "nobody sees the machine's");
                let waits = thread::spawn(|| program.wait_with_output());
                end(machine);
                waits.join().unwrap().unwrap_err();
                only_the_hang_is_left(what, &before);
                drop(readers);
                while threads() != before {
                    thread::yield_now();
                }
            }
        })
    };
    went_well(child.stdout(To::null()).spawn().unwrap());
}
/// Our standard output and error are pipes while this launches something, and then what they were before. So this
/// process can still say what is wrong.
fn with_pipes_for_ours<T>(launch: impl FnOnce() -> T) -> (T, [io::PipeReader; 2]) {
    let put = |files: [&dyn AsRawFd; 2]| {
        for (file, fd) in files.into_iter().zip([1, 2]) {
            // SAFETY: these two are nobody's in particular, and nobody else here writes to them.
            assert_eq!(unsafe { libc::dup2(file.as_raw_fd(), fd) }, fd);
        }
    };
    let own = [
        io::stdout().as_fd().try_clone_to_owned().unwrap(),
        io::stderr().as_fd().try_clone_to_owned().unwrap(),
    ];
    let [(out, its), (err, other)] = [(); 2].map(|()| io::pipe().unwrap());
    put([&its, &other]);
    let done = launch();
    put([&own[0], &own[1]]);
    (done, [out, err])
}

/// The machine has gone with all of its memory, and all the while a thread of ours was still in its write. If a pipe had
/// taken everything, that thread would have gone too, and nothing would be shown.
fn only_the_hang_is_left(what: &str, before: &Threads) {
    let left = guest_memory();
    assert!(
        left.is_empty(),
        "{what}: guest memory is still there: {left:x?}"
    );
    nothing_is_left(what);
    assert_ne!(threads(), *before, "{what}: nothing hangs");
}
/// Every piece of this process's memory that may be a machine's, from where to where. Whoever finds none after a machine
/// has to have found one before.
#[cfg(target_os = "linux")]
fn guest_memory() -> Vec<(u64, u64)> {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let piece = |line: &str| {
        let (from, to) = line.split(' ').next()?.split_once('-')?;
        let at = |hex| u64::from_str_radix(hex, 16).ok();
        Some((at(from)?, at(to)?))
    };
    let all = maps.lines().map(|line| piece(line).unwrap());
    all.filter(|(from, to)| to - from >= RAM).collect()
}
/// There others have pieces of that size too, such as the allocator. But a forked child gets those.
#[cfg(target_os = "macos")]
fn guest_memory() -> Vec<(u64, u64)> {
    /// `VM_REGION_BASIC_INFO_64`, in so many words. The third says what a child gets.
    const BASIC: i32 = 9;
    const WORDS: u32 = 9;
    const NOTHING: i32 = 2;
    /// `KERN_INVALID_ADDRESS`: nothing is there, or behind it.
    const NO_MORE: i32 = 1;
    unsafe extern "C" {
        fn mach_vm_region(
            task: libc::mach_port_t,
            at: *mut u64,
            len: *mut u64,
            what: i32,
            info: *mut i32,
            words: *mut u32,
            object: *mut libc::mach_port_t,
        ) -> libc::kern_return_t;
    }
    let (mut all, mut at) = (Vec::new(), 0);
    loop {
        let (mut len, mut info, mut words, mut object) = (0, [0; WORDS as usize], WORDS, 0);
        // SAFETY: it fills these in, and no more words than we say.
        let done = unsafe {
            #[expect(deprecated, reason = "libc wants another crate for this one number")]
            let me = libc::mach_task_self();
            let info = info.as_mut_ptr();
            mach_vm_region(me, &mut at, &mut len, BASIC, info, &mut words, &mut object)
        };
        if done == NO_MORE {
            return all;
        }
        assert_eq!((done, words), (0, WORDS), "at {at:#x}");
        if len >= RAM && info[2] == NOTHING {
            all.push((at, at + len));
        }
        at += len;
    }
}

/// Our standard output never blocks, and nobody reads it. The program's own pipe is full too, and nobody writes what it wants to read.
/// Nobody computes then
/// but this thread. Whoever doesn't sleep gets about as much of a CPU as it does, however slow or busy this computer
/// is, and what it took to get here doesn't count.
#[test]
fn whoever_waits_for_a_reader_sleeps() {
    let Some(mut child) = again("whoever_waits_for_a_reader_sleeps") else {
        here(|| {
            let recv = Request::Recv {
                stream: StreamId(4),
                ring: span(0, 16),
                first: 0,
                room: 16,
            };
            let all = script().loaded(1).open(4, 1).open(2, 2).open(3, 3);
            let all = all.ask(22, recv);
            let all = all.ask(20, send(2, MUCH)).ask(21, send(3, MUCH));
            // The pipe has room for some of it, and standard output too.
            let all = all.ring().wait(2).ask(20, send(2, 5)).ask(21, send(3, 5));
            let all = all.ask(10, next_command()).ring().wait(1).killed();
            // The second program is killed too, and nobody waits for whoever reads the first one's pipe.
            let all = all.ask(10, next_command()).ring().wait(2);
            // The command to stop, and the bytes for our standard output.
            let all = all.ask(10, next_command()).ring().wait(2);
            let all = all.step(Step::HALT, HaltCode::DONE.0, &[]);
            wait_for_the_other();
            let flags = libc::O_WRONLY | libc::O_NONBLOCK;
            // SAFETY: it sets a flag of a file that is open.
            assert_eq!(unsafe { libc::fcntl(1, libc::F_SETFL, flags) }, 0);
            let machine = one_cpu();
            let mut program = machine
                .run(LaunchSpec {
                    stdin: Stdin::Piped,
                    stdout: Stdio::Inherit,
                    ..piped(all)
                })
                .unwrap();
            let writes = program.take_stdin();
            // The kernel asks for this one once both are full, and more is to come.
            let other = machine.run(second()).unwrap();

            let (mine, all) = (
                libc::CLOCK_THREAD_CPUTIME_ID,
                libc::CLOCK_PROCESS_CPUTIME_ID,
            );
            let before = (cpu_time(mine), cpu_time(all));
            while cpu_time(mine) - before.0 < Duration::from_millis(200) {}
            let (mine, all) = (cpu_time(mine) - before.0, cpu_time(all) - before.1);
            // The second clock was read a little later, and each has steps of its own.
            let others = all.saturating_sub(mine);
            assert!(
                others < mine / 4,
                "somebody never sleeps: {others:?} of CPU time beside our {mine:?}"
            );
            let end = machine.shutdown(Duration::ZERO, ANSWERS.time());
            end.expect_err("nobody reads");
            drop((program, other, writes));
        })
    };
    let mut child = child.spawn().unwrap();
    let stdout = until_it_waits(&mut child);
    go_on(&mut child);
    went_well(child);
    drop(stdout);
}
/// Of this thread, or of this process with the machine's CPUs.
fn cpu_time(whose: libc::clockid_t) -> Duration {
    let mut now = MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: it fills it in.
    let now = unsafe {
        assert_eq!(libc::clock_gettime(whose, now.as_mut_ptr()), 0);
        now.assume_init()
    };
    Duration::new(now.tv_sec as u64, now.tv_nsec as u32)
}

/// Nobody reads until the machine should stop. What has been written still goes, because there is time.
#[test]
fn a_late_reader_gets_all_of_it() {
    reads_late("a_late_reader_gets_all_of_it", || {
        let all = script().put(0, b"stops").loaded(1).open(2, 1).open(3, 2);
        let all = all.ask(20, send(2, MUCH)).ring();
        // Its program is over, so that nobody waits for that. The next command is to stop.
        let all = all.ended(1).ask(10, next_command()).ring().wait(1);
        let all = says_so_and_all_is_read(all);
        let all = all.step(Step::HALT, HaltCode::DONE.0, &[]);
        wait_for_the_other();
        let machine = one_cpu();
        let program = machine.run(inherits(all)).unwrap();
        assert_eq!(program.wait().unwrap(), DONE);
        // What the kernel says if it was cut depends on how far it had come.
        let end = machine.shutdown(LIMIT.time() * 100, ANSWERS.time());
        end.expect("nobody had time to read the rest");
    })
}
/// Nobody reads until the program has been killed. Nobody knows how long the bytes would take, so they still go, and
/// its end waits for them.
#[test]
fn a_kill_loses_nothing_that_goes_to_our_own_output() {
    reads_late("a_kill_loses_nothing_that_goes_to_our_own_output", || {
        let all = script().put(0, b"stops").loaded(1).open(2, 1).open(3, 2);
        let all = all.ask(20, send(2, MUCH)).ring().killed();
        let all = all.ask(10, next_command()).ring();
        let all = says_so_and_all_is_read(all);
        let all = all.ended_and_stopped();
        wait_for_the_other();
        let machine = one_cpu();
        let program = machine.run(inherits(all)).unwrap();
        program.kill(ANSWERS.time()).unwrap();
        // What the kernel says if it was cut depends on how far it had come.
        let end = program.wait();
        assert_eq!(end.expect("the kill has cut its last bytes"), DONE);
        machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
    })
}
/// Whoever reads `stops` reads the rest too. So when the kernel looks, the answers to both can be there, and here they
/// always are.
fn says_so_and_all_is_read(all: Script) -> Script {
    let all = all.ask(9, send(3, 5)).ring();
    let all = all.step(Step::LATE, 2, &[]).wait(2);
    all.expect(9, 5, None).expect(20, MUCH.into(), None)
}
/// The test in a process of its own, whose standard output nobody reads until it says so on the other one.
fn reads_late(name: &str, test: impl FnOnce() + Send + 'static) {
    let Some(mut child) = again(name) else {
        here(test)
    };
    let mut child = child.spawn().unwrap();
    let mut stdout = until_it_waits(&mut child);
    go_on(&mut child);
    let mut word = [0; 5];
    let stderr = child.stderr.as_mut().unwrap();
    stderr.read_exact(&mut word).unwrap();
    if &word != b"stops" {
        // It has something else to say.
        went_well(child);
        panic!("it says {word:?}");
    }
    let mut all = Vec::new();
    stdout.read_to_end(&mut all).unwrap();
    went_well(child);
    assert_eq!(all.len(), MUCH as usize);
}

/// This process has forked, and the child still has all of our descriptors: both ends of each pipe. Nobody waits
/// for it.
#[test]
fn a_forked_child_holds_up_nobody() {
    let Some(mut child) = again("a_forked_child_holds_up_nobody") else {
        here(|| {
            type Ends = fn(Machine);
            let ends: [(&str, Ends); 3] = [
                ("shutdown", |machine| {
                    machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap()
                }),
                ("give_up", |machine| drop(machine.give_up(ANSWERS.time()))),
                ("the last drop", drop),
            ];
            // If one of these hangs, this says which.
            let next = |what: &str| eprintln!("{what}, beside a child:");
            let says = || script().put(0, b"hello").loaded(1).open(2, 1);
            let says = || says().call(send(2, 5), 5, None);
            let asks = |all: Script| all.ask(10, next_command()).ring().wait(1);

            for (what, end) in ends {
                next(what);
                let machine = machine();
                let program = machine.run(piped(good())).unwrap();
                assert_eq!(program.wait().unwrap(), DONE);
                beside_a_child(|| end(machine));
            }

            // The child is there before the program ends, so it has our end of the pipe.
            let ends_later = || asks(says()).loaded(2).close(2).ended(1).ended(2);
            next("the output of a program that is over");
            let machine = machine();
            let program = machine.run(piped(ends_later())).unwrap();
            beside_a_child(|| {
                assert_eq!(machine.run(second()).unwrap().wait().unwrap(), DONE);
                assert_eq!(program.wait().unwrap(), DONE);
                let output = program.wait_with_output().unwrap();
                assert_eq!(output.stdout, all_of(*b"hello"));
            });
            drop(machine);

            next("the output of a program that ends meanwhile");
            let machine = one_cpu();
            let program = machine.run(piped(ends_later())).unwrap();
            beside_a_child(|| {
                let waits = thread::spawn(|| program.wait_with_output().unwrap());
                assert_eq!(machine.run(second()).unwrap().wait().unwrap(), DONE);
                assert_eq!(waits.join().unwrap().stdout, all_of(*b"hello"));
            });
            drop(machine);

            for (what, end) in ends {
                next(&format!(
                    "the output of a program that never ends, and {what}"
                ));
                let machine = one_cpu();
                let all = asks(says().killed());
                let all = all.step(Step::HALT, HaltCode::DONE.0, &[]);
                let program = machine.run(piped(all)).unwrap();
                program.loaded().unwrap();
                beside_a_child(|| {
                    let waits = thread::spawn(|| program.wait_with_output());
                    end(machine);
                    waits.join().unwrap().unwrap_err();
                });
            }

            next("a program whose reader goes");
            let machine = one_cpu();
            let all = script().loaded(1).open(2, 1).ask(20, send(2, MUCH));
            let all = all.ring().wait(1).ask(21, send(2, 5));
            let all = all.ask(10, next_command()).ring().wait(2);
            let all = all.expect(21, 0, CLOSED).loaded(2).ended(2);
            let program = machine.run(piped(all)).unwrap();
            beside_a_child(|| {
                drop(program);
                assert_eq!(machine.run(second()).unwrap().wait().unwrap(), DONE);
            });
        })
    };
    went_well(child.stdout(To::null()).spawn().unwrap());
}
fn one_cpu() -> Machine {
    builder(KERNEL.clone())
        .cpus(1)
        .start(LIMIT.time() / 2)
        .unwrap()
}
/// It has forked before this, and the child lives until this is over.
fn beside_a_child<T>(test: impl FnOnce() -> T) -> T {
    let (stays, goes) = io::pipe().unwrap();
    // SAFETY: the child only makes system calls. It lives until we close our end.
    let child = unsafe {
        let child = libc::fork();
        if child == 0 {
            libc::close(goes.as_raw_fd());
            let mut byte = 0u8;
            libc::read(stays.as_raw_fd(), (&raw mut byte).cast(), 1);
            libc::_exit(0);
        }
        child
    };
    assert!(child > 0, "{}", io::Error::last_os_error());
    let done = test();
    drop(goes);
    // SAFETY: our own child.
    let gone = unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) };
    assert_eq!(gone, child);
    done
}

/// The embedder doesn't read a program's pipe. Its process does with the signal what every C program does.
#[test]
fn a_pipe_that_nobody_reads_ends_no_process() {
    let Some(mut child) = again("a_pipe_that_nobody_reads_ends_no_process") else {
        here(|| {
            handle(libc::SIGPIPE, libc::SIG_DFL);
            let all = script().loaded(1).open(2, 1);
            let all = all.ask(10, next_command()).ring().wait(1);
            let all = all.call(send(2, 5), 0, CLOSED).close(2);
            let all = all.loaded(2).ended(2).ended(1);
            let machine = machine();
            let mut first = machine.run(piped(all)).unwrap();
            drop(first.take_stdout());
            assert_eq!(machine.run(second()).unwrap().wait().unwrap(), DONE);
            assert_eq!(first.wait().unwrap(), DONE);
            machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
        })
    };
    went_well(child.stdout(To::null()).spawn().unwrap());
}
/// Nobody reads our standard output any more. The program hears of it. On a Mac the process does too, and that is
/// what `Stdio::Inherit` says.
#[test]
fn a_lent_pipe_that_nobody_reads() {
    const MAC: bool = cfg!(target_os = "macos");
    let Some(mut child) = again("a_lent_pipe_that_nobody_reads") else {
        here(|| {
            handle(libc::SIGPIPE, if MAC { count() } else { libc::SIG_DFL });
            let all = script().loaded(1).open(2, 1);
            let all = all.call(send(2, 5), 0, CLOSED).close(2).ended(1);
            wait_for_the_other();
            let machine = machine();
            let program = machine.run(LaunchSpec {
                stdout: Stdio::Inherit,
                ..all.end()
            });
            assert_eq!(program.unwrap().wait().unwrap(), DONE);
            machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
            // It's another thread that takes it.
            while MAC && HANDLED.load(Relaxed) == 0 {
                thread::yield_now();
            }
        })
    };
    let mut child = child.spawn().unwrap();
    drop(until_it_waits(&mut child));
    go_on(&mut child);
    went_well(child);
}

/// All of the embedder's threads block it. If one of ours didn't, that one would take it before it ends.
#[test]
fn no_signal_comes_to_our_threads() {
    const SIGNAL: i32 = libc::SIGUSR1;
    let Some(mut child) = again("no_signal_comes_to_our_threads") else {
        here(|| {
            handle(SIGNAL, count());
            // Our threads must not have it from whoever starts them.
            mask(libc::SIG_UNBLOCK, &[SIGNAL]);
            let before = mask(libc::SIG_BLOCK, &[]);
            let machine = machine();
            let all = script().loaded(1).open(2, 1).call(send(2, 5), 5, None);
            let program = machine.run(LaunchSpec {
                stdout: Stdio::Inherit,
                stderr: Stdio::Piped,
                ..all.wait(1).end()
            });
            program.as_ref().unwrap().loaded().unwrap();
            assert_eq!(mask(libc::SIG_BLOCK, &[SIGNAL]), before, "the caller's");
            // SAFETY: to this process, which handles it.
            let send = || assert_eq!(unsafe { libc::kill(libc::getpid(), SIGNAL) }, 0);
            send();
            // Whoever took it has handled it before it ends.
            drop(machine);
            assert_eq!(HANDLED.load(Relaxed), 0, "a thread of ours took it");
            mask(libc::SIG_UNBLOCK, &[SIGNAL]);
            if cfg!(target_os = "macos") {
                // There the first one waits for a thread that isn't this one, in a process without us too.
                send();
            }
            assert_eq!(HANDLED.load(Relaxed), 1, "it was for us");
        })
    };
    let block = || {
        mask(libc::SIG_BLOCK, &[SIGNAL]);
        Ok(())
    };
    // SAFETY: it only changes the mask, which every thread there is born with.
    unsafe { child.pre_exec(block) };
    went_well(child.stdout(To::null()).spawn().unwrap());
}

/// A CPU is kicked with this signal, whoever handles it by then. Only KVM needs one.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn a_handler_installed_later_never_runs_for_a_kick() {
    const SIGNAL: i32 = libc::SIGUSR2;
    let Some(mut child) = again("a_handler_installed_later_never_runs_for_a_kick") else {
        here(|| {
            let builder = || builder(KERNEL.clone()).kick_signal(SIGNAL);
            for _ in 0..50 {
                handle(SIGNAL, libc::SIG_DFL);
                let machine = builder().cpus(4).start(LIMIT.time() / 2).unwrap();
                handle(SIGNAL, count());
                let program = machine.run(script().loaded(1).wait(1).end()).unwrap();
                program.loaded().unwrap();
                machine.give_up(ANSWERS.time());
            }
            assert_eq!(HANDLED.load(Relaxed), 0);
            let why = builder().start(LIMIT.time() / 2).err();
            assert!(matches!(why, Some(Error::SignalInUse(SIGNAL))), "{why:?}");
            let why = builder()
                .kick_signal(libc::SIGKILL)
                .start(LIMIT.time() / 2)
                .err();
            assert!(matches!(why, Some(Error::Host(_))), "{why:?}");
        })
    };
    went_well(child.stdout(To::null()).spawn().unwrap());
}

/// Everything that a whole process shares.
#[derive(Debug, PartialEq)]
struct Shared {
    /// What is done with each signal, and what it blocks meanwhile. A Mac doesn't say it of two that nobody can
    /// change.
    handlers: Vec<Option<(usize, i32, Vec<bool>)>>,
    limits: Vec<Option<(u64, u64)>>,
    umask: libc::mode_t,
    directory: std::path::PathBuf,
    environment: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    /// What this thread blocks.
    mask: Vec<i32>,
}
impl Shared {
    fn now() -> Shared {
        let handlers = (1..32).map(|signal| {
            let mut now = MaybeUninit::<libc::sigaction>::uninit();
            // SAFETY: it only fills in what there is.
            let done = unsafe { libc::sigaction(signal, null(), now.as_mut_ptr()) };
            if [libc::SIGKILL, libc::SIGSTOP].contains(&signal) && done != 0 {
                return None;
            }
            assert_eq!(done, 0, "signal {signal}");
            // SAFETY: as it did.
            let now = unsafe { now.assume_init() };
            // SAFETY: a good set.
            let blocks = |other| unsafe { libc::sigismember(&now.sa_mask, other) } == 1;
            let blocks = (1..32).map(blocks).collect();
            Some((now.sa_sigaction, now.sa_flags, blocks))
        });
        let limits = (0..16).map(|which| {
            let mut now = MaybeUninit::<libc::rlimit>::uninit();
            // SAFETY: it only fills in what there is, if there is such a limit.
            let now = unsafe {
                let done = libc::getrlimit(which, now.as_mut_ptr());
                (done == 0).then(|| now.assume_init())
            };
            now.map(|now| (now.rlim_cur, now.rlim_max))
        });
        // SAFETY: nobody makes a file meanwhile, and the second call puts it back.
        let umask = unsafe {
            let now = libc::umask(0);
            libc::umask(now);
            now
        };
        Shared {
            handlers: handlers.collect(),
            limits: limits.collect(),
            umask,
            directory: env::current_dir().unwrap(),
            environment: env::vars_os().collect(),
            mask: mask(libc::SIG_BLOCK, &[]),
        }
    }
}
/// What each descriptor is, its flags, and whether it goes away with `exec`.
fn descriptors() -> BTreeMap<RawFd, ((libc::dev_t, libc::ino_t), i32, bool)> {
    let open = (0..1024).filter_map(|fd| {
        let mut it = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: these only say what there is, if there is such a descriptor.
        let (it, flags, own) = unsafe {
            if libc::fstat(fd, it.as_mut_ptr()) != 0 {
                return None;
            }
            let (flags, own) = (libc::F_GETFL, libc::F_GETFD);
            (
                it.assume_init(),
                libc::fcntl(fd, flags),
                libc::fcntl(fd, own),
            )
        };
        // A Mac sets this one itself when somebody writes, in a process without us too.
        const WAS_WRITTEN: i32 = 0x1_0000;
        let flags = if cfg!(target_os = "macos") {
            flags & !WAS_WRITTEN
        } else {
            flags
        };
        let which = (it.st_dev, it.st_ino);
        Some((fd, (which, flags, own & libc::FD_CLOEXEC != 0)))
    });
    open.collect()
}
/// What another process gets that is started here.
fn left_to_others() -> String {
    let mut sh = Command::new("/bin/sh");
    let output = sh.args(["-c", "echo /dev/fd/*"]).stdin(To::null()).output();
    let output = output.unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}
#[cfg(target_os = "linux")]
type Threads = Vec<String>;
#[cfg(target_os = "macos")]
type Threads = usize;
#[cfg(target_os = "linux")]
fn threads() -> Threads {
    let all = std::fs::read_dir("/proc/self/task").unwrap();
    // One that has just ended has no name any more.
    let names =
        all.filter_map(|one| std::fs::read_to_string(one.unwrap().path().join("comm")).ok());
    let mut names: Vec<_> = names.map(|name| name.trim_end().to_owned()).collect();
    names.sort();
    names
}
#[cfg(target_os = "macos")]
fn threads() -> Threads {
    let mut info = MaybeUninit::<libc::proc_taskinfo>::uninit();
    let len = size_of::<libc::proc_taskinfo>() as i32;
    // SAFETY: it fills in so many bytes, about this process.
    let info = unsafe {
        let me = libc::getpid();
        let done = libc::proc_pidinfo(me, libc::PROC_PIDTASKINFO, 0, info.as_mut_ptr().cast(), len);
        assert_eq!(done, len);
        info.assume_init()
    };
    info.pti_threadnum as usize
}

/// Other programs are started while images come and programs run. None of them gets a descriptor of ours, and each image is
/// there when its program begins.
#[test]
fn an_embedder_starts_children_while_an_image_is_mapped() {
    let Some(mut child) = again("an_embedder_starts_children_while_an_image_is_mapped") else {
        here(|| {
            let to_others = left_to_others();
            let machine = machine();
            let others = thread::spawn(move || {
                for n in 0..1000 {
                    assert_eq!(left_to_others(), to_others, "child {n}");
                }
            });
            // So many that a new one comes most of the time, and that all of them fit in. Only the newest stay open here: the
            // machine doesn't need the others' files any more, and a process on a Mac may have 256 files at first.
            const IMAGES: usize = 500;
            const OPEN: usize = 16;
            let mut images = VecDeque::new();
            for n in 1.. {
                if others.is_finished() {
                    break;
                }
                if n as usize <= IMAGES {
                    let [new, _] = carrick_bare::zeros(2 << 20);
                    images.push_front(Arc::new(new));
                    images.truncate(OPEN);
                }
                // Every second program has the newest, so that its image isn't mapped yet. The others share those that are open.
                let which = if n % 2 == 1 {
                    0
                } else {
                    n as usize % images.len()
                };
                let program = machine.run(LaunchSpec {
                    image: Some(images[which].clone()),
                    ..script().loaded(n).ended(n).end()
                });
                assert_eq!(program.unwrap().wait().unwrap(), DONE);
            }
            others.join().unwrap();
            machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
        })
    };
    went_well(child.stdout(To::null()).spawn().unwrap());
}

/// Not while a machine is there, and not after it.
#[test]
fn the_library_changes_nothing() {
    let Some(mut child) = again("the_library_changes_nothing") else {
        here(|| {
            // These are the first of their kind in this process, and may leave something behind.
            let to_others = left_to_others();
            let (shared, open, before) = (Shared::now(), descriptors(), threads());

            let machine = machine();
            let speaks = |job: u32, offers: u32, how| {
                let all = script().loaded(job).open(2, offers + 1).open(3, offers + 2);
                let all = all.call(send(2, 1), 1, None).call(send(3, 1), 1, None);
                LaunchSpec {
                    stdout: how,
                    stderr: how,
                    ..all.close(2).close(3).ended(job).end()
                }
            };
            // The second of a kind has the threads of the first.
            let all = [Stdio::Piped, Stdio::Inherit, PLENTY];
            for (n, how) in (0..6).zip(all.into_iter().cycle()) {
                let program = machine.run(speaks(1 + n, 2 * n, how)).unwrap();
                assert_eq!(program.wait().unwrap(), DONE);
                assert_eq!(Shared::now(), shared, "{how:?}");
            }
            // KVM has some of its own.
            #[cfg(target_os = "linux")]
            {
                let mut ours = threads();
                ours.retain(|name| name.starts_with("carrick"));
                let cpus = ["CPU 0", "CPU 1"].map(|its| format!("carrick {its}"));
                let others =
                    ["Stderr", "Stdout", "clock", "pipes"].map(|its| format!("carrick {its}"));
                assert_eq!(ours, [&cpus[..], &others].concat());
            }
            // While a program has both kinds. It ends once there is another.
            let both = script().loaded(7).ask(10, next_command()).ring().wait(1);
            let both = machine.run(LaunchSpec {
                stdout: Stdio::Inherit,
                stderr: Stdio::Piped,
                ..both.loaded(8).ended(8).ended(7).end()
            });
            both.as_ref().unwrap().loaded().unwrap();
            let mut now = descriptors();
            for (fd, was) in &open {
                assert_eq!(now.remove(fd).as_ref(), Some(was), "descriptor {fd}");
            }
            assert!(!now.is_empty(), "a machine without a descriptor of its own");
            let stays: Vec<_> = now.iter().filter(|(_, (.., goes))| !goes).collect();
            assert!(stays.is_empty(), "another program would get {stays:?}");

            assert_eq!(machine.run(second()).unwrap().wait().unwrap(), DONE);
            assert_eq!(both.unwrap().wait().unwrap(), DONE);

            // Others are started while pipes come and go. A Mac can't make a pipe that goes away with `exec`
            // from the start, so there nothing else happens meanwhile.
            let others = thread::spawn(move || {
                for n in 0..1000 {
                    assert_eq!(left_to_others(), to_others, "child {n}");
                }
            });
            for n in 8.. {
                if others.is_finished() {
                    break;
                }
                if cfg!(target_os = "macos") {
                    thread::yield_now();
                } else {
                    let program = machine.run(speaks(1 + n, 2 * n, Stdio::Piped));
                    assert_eq!(program.unwrap().wait().unwrap(), DONE);
                }
            }
            others.join().unwrap();

            machine.shutdown(Duration::ZERO, ANSWERS.time()).unwrap();
            assert_eq!(Shared::now(), shared);
            assert_eq!(descriptors(), open);
            // A thread that has been joined may still be there for a moment.
            while threads() != before {
                thread::yield_now();
            }
        })
    };
    went_well(child.stdout(To::null()).spawn().unwrap());
}
