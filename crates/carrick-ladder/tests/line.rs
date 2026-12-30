//! The whole line: a program in a kernel in a machine in this process, and its output here. Everything on the
//! way is what ships: `carrick`, `carrick-kernel` and a real CPU.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
/// A registry of our own, as the tests of `carrick-oci` have it.
#[path = "../../carrick-oci/tests/registry/mod.rs"]
#[expect(dead_code, reason = "the tests of `carrick-oci` use the rest of it")]
mod registry;

use carrick::{Counts, Error, Kept, LaunchSpec, Machine, Running, StartError, Stdio, System};
use carrick_bare::{HangLimit, build_kernel, step};
use carrick_elf::{Elf, Segment, SegmentKind};
use carrick_ladder::{
    programs::{TOY as PROGRAMS, TargetArch, committed_bytes},
    run::{ANSWERS, until, watched, within},
    toy::{AGAIN, MAX_CODE, TOY, TOY_WITH_A_CLOCK},
};
use carrick_linux::{About, Contents, Gid, Image, Mode, Packer, TreePath, Uid, WallTime};
use carrick_linux_abi::LINUX;
use carrick_machine::{CpuCount, GuestRam, HostFacts, KernelFile, RAM_BASE, Start};
use carrick_oci::{Digest, Limits, Platform, Reference, Step, Store, TreeLimits};
use carrick_wire::{Count, End, How, KERNEL_NEEDS, PersonalityName, bytes_of, index};
use registry::{Folder, Made, Registry, SETTINGS, blob, manifest};
use std::{
    fs::File,
    io::{self, PipeReader, Read},
    num::NonZeroU64,
    ops::{ControlFlow, Range},
    os::fd::AsRawFd,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU32, Ordering::Relaxed},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

static KERNEL: LazyLock<Vec<u8>> = LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));

const OURS: carrick_elf::Machine = if cfg!(target_arch = "x86_64") {
    carrick_elf::Machine::X86_64
} else {
    carrick_elf::Machine::AARCH64
};

/// Far longer than any test takes.
const LIMIT: HangLimit = HangLimit::secs(30);
fn alone(test: impl FnOnce() + Send + 'static) {
    // A build that waits for another one isn't what the test is timed for.
    LazyLock::force(&KERNEL);
    carrick_bare::alone(LIMIT, test)
}
fn machine() -> Machine {
    with_cpus(2)
}
fn with_cpus(cpus: u32) -> Machine {
    let kernel = System::from_kernel_file(KERNEL.clone());
    let machine = Machine::builder(kernel).cpus(cpus).memory(64 << 20);
    // Less than the whole test has. So a start that hangs always says so itself, and not now one, now the other.
    watched(machine.start(LIMIT.time() / 2).expect("a machine"))
}
fn program(name: &str) -> LaunchSpec {
    let spec = PROGRAMS.iter().find(|spec| spec.name == name);
    let host = TargetArch::host().expect("one of our two CPUs");
    let code = committed_bytes(spec.expect("a toy program"), host);
    LaunchSpec {
        // More than any of them prints that ever stops.
        stdout: Stdio::Captured { most: 1 << 20 },
        ..LaunchSpec::new(TOY, code.expect("its code"))
    }
}
/// Runs it, and wants exactly this output.
fn says(machine: &Machine, name: &str, wanted: &[u8]) {
    let running = machine.run(program(name)).expect("a launch");
    let output = running.wait_with_output().expect("it ends");
    is(&output.stdout.bytes, wanted);
    assert!(!output.stdout.cut, "it wrote more than that");
    assert_eq!((output.end, output.stderr), (EXITED, Kept::default()));
}
fn is(got: &[u8], wanted: &[u8]) {
    // Pages of numbers would help nobody.
    let (len, first) = (
        got.len(),
        String::from_utf8_lossy(&got[..got.len().min(40)]),
    );
    assert!(
        got == wanted,
        "the program's output is wrong: {len} bytes, {first:?}"
    );
}
fn says_hello(machine: &Machine) {
    says(machine, "toy_hello", b"hello from toy\n")
}
const EXITED: End = End {
    how: How::Exited,
    code: 0,
};
const KILLED: End = End {
    how: How::Killed,
    code: 0,
};
/// Nothing is left of its programs, or the kernel doesn't halt with `DONE`, and then this fails.
fn stop(machine: Machine) -> Counts {
    machine
        .shutdown_counted(Duration::ZERO, ANSWERS.time())
        .expect("both CPUs halt")
}
/// How many frames, pieces of the heap and kernel stacks are still out in the end.
fn left(counts: &Counts) -> [u64; 3] {
    [
        (Count::FrameOut, Count::FrameBack),
        (Count::PieceOut, Count::PieceBack),
        (Count::StackOut, Count::StackBack),
    ]
    .map(|(out, back)| counts.kernel[out as usize] - counts.kernel[back as usize])
}

const NOTHING: [u64; 3] = [0; 3];

#[test]
fn the_first_line() {
    alone(|| {
        for _ in 0..100 {
            let machine = machine();
            says_hello(&machine);
            let counts = stop(machine);
            let count = |what: Count| counts.kernel[what as usize];
            // Two for a command, `Open`, `Send`, `Close`, `Loaded` and `Ended`.
            assert_eq!(count(Count::Request), 7, "the kernel's requests");
            assert_eq!(count(Count::Reply), 7, "the host's replies");
            assert_eq!(count(Count::Doorbell), counts.doorbells);
            assert!(counts.doorbells <= 7, "it rings when there is nothing");
        }
    })
}
/// On one CPU nothing depends on who is faster. So this is how often the kernel goes to the host for one line,
/// and not once more: some of its seven requests go together.
#[test]
fn the_trips_of_one_line() {
    alone(|| {
        for _ in 0..20 {
            let machine = with_cpus(1);
            says_hello(&machine);
            let counts = stop(machine);
            assert_eq!(counts.kernel[Count::Request as usize], 7);
            assert_eq!(counts.doorbells, 5, "trips to the host");
        }
    })
}
#[test]
fn a_second_program_leaves_no_more_than_the_first() {
    alone(|| {
        let after = |programs| {
            let machine = machine();
            (0..programs).for_each(|_| says_hello(&machine));
            left(&stop(machine))
        };
        assert_eq!(
            after(1),
            after(2),
            "frames, pieces of the heap and kernel stacks"
        );
    })
}
/// A packed image with one file in its root folder.
fn image(bytes: &[u8]) -> Arc<File> {
    let about = About {
        user: Uid(0),
        group: Gid(0),
        mode: Mode(0o644),
        modified: WallTime(0),
    };
    let mut packer = Packer::new();
    let at = TreePath::new("/greeting").expect("a path");
    let file = packer.file(&at, about, Contents::Here(bytes.into()));
    file.expect("nobody has that name");
    let image = Image::of(packer).expect("room for a small file");
    Arc::new(image.file().try_clone().expect("a descriptor"))
}
/// It writes the first file of its image.
fn reads(image: &Arc<File>) -> LaunchSpec {
    LaunchSpec {
        image: Some(image.clone()),
        ..program("toy_image")
    }
}
/// The embedder's file is what the program reads, and each program has its own. One without an image finds nothing.
#[test]
fn a_program_reads_its_image() {
    alone(|| {
        let machine = machine();
        let says = |spec, wanted: &[u8], code| {
            let running = machine.run(spec).expect("a launch");
            let output = running.wait_with_output().expect("it ends");
            is(&output.stdout.bytes, wanted);
            assert_eq!((output.end.how, output.end.code), (How::Exited, code));
        };
        let (first, second) = (b"from the first image\n", b"and from another one\n");
        let images = [first, second].map(|bytes| image(bytes));
        for _ in 0..50 {
            says(reads(&images[0]), first, 0);
            says(reads(&images[1]), second, 0);
            says(program("toy_image"), b"", 1);
        }
        assert_eq!(left(&stop(machine)), NOTHING);
    })
}
/// A layer with one file in its root folder.
fn layer(name: &str, bytes: &[u8]) -> Vec<u8> {
    fn put(head: &mut [u8; 512], at: usize, text: &str) {
        head[at..at + text.len()].copy_from_slice(text.as_bytes());
    }
    let mut head = [0; 512];
    let size = format!("{:011o}", bytes.len());
    let fields = [
        (0, name),
        (100, "0000644"),
        (108, "0000000"),
        (116, "0000000"),
    ];
    let more = [
        (124, &*size),
        (136, "00000000000"),
        (148, "        "),
        (156, "0"),
    ];
    for (at, text) in fields.into_iter().chain(more).chain([(257, "ustar\x0000")]) {
        put(&mut head, at, text);
    }
    let sum: u32 = head.iter().map(|&byte| u32::from(byte)).sum();
    put(&mut head, 148, &format!("{sum:06o}\0 "));
    let mut all = [&head[..], bytes].concat();
    all.resize(all.len().next_multiple_of(512) + 1024, 0);
    all
}
/// An image goes all the way: out of a registry, into a store, into one file, and into a machine. Then it loses its name,
/// and a clean-up deletes the file. Nobody has read it until then, and a program still can.
#[test]
fn a_clean_up_leaves_a_machine_its_image() {
    alone(|| {
        let text = b"from a registry\n";
        let layer = layer("greeting", text);
        let settings = serde_json::json!({
            "architecture": "arm64", "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": [Digest::of(&layer).to_string()]},
        });
        let settings = settings.to_string().into_bytes();
        let tar = blob("application/vnd.oci.image.layer.v1.tar", &layer);
        let (registry, folder) = (Registry::new(), Folder::new());
        let made = Made {
            manifest: manifest(&blob(SETTINGS, &settings), &[tar]),
            blobs: vec![settings, layer],
        };
        registry.add("a", "1", &made);

        let mut on = |_: Step<'_>| ControlFlow::Continue(());
        let mut store = Store::open(folder.path()).expect("a store");
        let name: Reference = registry.name("a:1").parse().expect("a name");
        let image = store.pull(&name, Platform::Arm64, &Limits::default(), &mut on);
        let image = image.expect("an image");
        let packed = image.packed(&TreeLimits::default(), &mut on);
        let packed = packed.expect("a packed file");
        drop(image);
        let file = Arc::new(packed.file().try_clone().expect("a descriptor"));
        let machine = machine();
        let hello = LaunchSpec {
            image: Some(file.clone()),
            ..program("toy_hello")
        };
        let output = machine.run(hello).expect("a launch").wait_with_output();
        is(&output.expect("it ends").stdout.bytes, b"hello from toy\n");

        store.remove(&registry.name("a:1")).expect("it had a name");
        store.clean_up(&mut on).expect("nobody has it open");
        assert_eq!(folder.files("packed"), [""; 0]);
        let output = machine.run(reads(&file)).expect("a launch");
        let output = output.wait_with_output().expect("it ends");
        is(&output.stdout.bytes, text);
        assert_eq!(left(&stop(machine)), NOTHING);
    })
}
/// One CPU is in the middle of a program that never calls the kernel, and it goes on while the machine gets more and more
/// images. Each is there before a program on the other CPU can look. That CPU has to be free: nobody takes one away from a
/// program that computes.
#[test]
fn an_image_comes_while_programs_run() {
    alone(|| {
        let machine = machine();
        let computes = machine.run(program("toy_spins")).expect("a launch");
        computes.loaded().expect("it runs");
        for n in 0..20 {
            let text = format!("image number {n}\n");
            let running = machine.run(reads(&image(text.as_bytes())));
            let output = running.expect("a launch").wait_with_output();
            is(&output.expect("it ends").stdout.bytes, text.as_bytes());
        }
        computes.kill(ANSWERS.time()).expect("the kernel hears it");
        assert_eq!(computes.wait().expect("it was running"), KILLED);
        assert_eq!(left(&stop(machine)), NOTHING);
    })
}
/// Whoever reads the kernel file knows whose programs it runs. The names come from the file itself.
#[test]
fn each_name_in_the_note_is_a_personality() {
    alone(|| {
        let file = KernelFile::parse(&KERNEL, OURS).expect("a kernel file");
        let nobody = PersonalityName::of(b"");
        let names = file.note().personalities;
        let named: Vec<_> = names.into_iter().filter(|name| *name != nobody).collect();
        assert_eq!(
            named,
            [TOY, TOY_WITH_A_CLOCK, LINUX],
            "the order of `test_kernel.rs`"
        );
        let machine = machine();
        for personality in named {
            // Longer than a toy may be, and no program of Linux's.
            let nothing = LaunchSpec::new(personality, vec![0; MAX_CODE + 1]);
            let why = machine.run(nothing).expect("a launch").wait();
            let is_there = matches!(why, Err(Error::NotStarted(StartError::BadProgram)));
            assert!(
                is_there,
                "the kernel file names it, and the kernel has no such personality: {personality:?}, {why:?}"
            )
        }
        assert_eq!(left(&stop(machine)), NOTHING)
    })
}
/// Two launches that fail, each in a part of the kernel of its own. Both programs have two streams.
fn never_run(machine: &Machine) {
    let nobodys = LaunchSpec {
        personality: PersonalityName::of(b"nobody"),
        ..program("toy_hello")
    };
    let too_long = LaunchSpec {
        payload: vec![0; MAX_CODE + 1],
        ..program("toy_hello")
    };
    for (spec, wanted) in [
        (nobodys, StartError::NoPersonality),
        (too_long, StartError::BadProgram),
    ] {
        let stderr = Stdio::Captured { most: 1 };
        let running = machine.run(LaunchSpec { stderr, ..spec });
        match running.expect("the kernel takes it").wait() {
            Err(Error::NotStarted(why)) => assert_eq!(why, wanted),
            other => panic!("it should have failed with {wanted:?}: {other:?}"),
        }
    }
}
/// The host hears why, and the machine goes on.
#[test]
fn a_program_that_never_runs_is_reported() {
    alone(|| {
        let machine = machine();
        never_run(&machine);
        says_hello(&machine);
        assert_eq!(left(&stop(machine)), NOTHING);
    })
}
/// The host hears of a stream on one CPU, and of the failure perhaps on the other. It would stop the machine
/// if a stream was opened after that.
#[test]
fn many_programs_that_never_run() {
    alone(|| {
        let machine = machine();
        thread::scope(|all| {
            for _ in 0..8 {
                all.spawn(|| (0..200).for_each(|_| never_run(&machine)));
            }
        });
        assert_eq!(left(&stop(machine)), NOTHING);
    })
}
/// A program that has both and writes to one.
#[test]
fn standard_error_is_a_stream_of_its_own() {
    alone(|| {
        let machine = machine();
        let running = machine.run(LaunchSpec {
            stderr: Stdio::Captured { most: 100 },
            ..program("toy_hello")
        });
        let output = running.expect("a launch").wait_with_output();
        let output = output.expect("it ends");
        is(&output.stdout.bytes, b"hello from toy\n");
        assert_eq!((output.end, output.stderr), (EXITED, Kept::default()));
        let counts = stop(machine);
        // As in the first line, and one more `Open` and `Close`.
        assert_eq!(counts.kernel[Count::Request as usize], 9);
        assert_eq!(left(&counts), NOTHING);
    })
}

/// What `toy_pages` writes.
fn pages() -> Vec<u8> {
    let mut one = program("toy_pages").payload;
    one.resize(4096, 0);
    one.extend((0..512_u64).flat_map(|n| bytes_of(&n).to_vec()));
    one.truncate(8177);
    one.repeat(8 * AGAIN)
}
/// Much more than any pipe holds, and it comes out whole. Nobody reads before the pipe is full, so the program has to
/// wait, and goes on once somebody reads. `a_full_stream_makes_the_writer_wait` looks at each such wait.
#[test]
fn a_pipe_brings_everything() {
    alone(|| {
        let machine = machine();
        let (running, mut stdout) = full(&machine, "toy_pages");
        let mut all = Vec::new();
        stdout.read_to_end(&mut all).expect("all of it");
        is(&all, &pages());
        assert_eq!(running.wait().expect("it ends"), EXITED);
        assert_eq!(left(&stop(machine)), NOTHING);
    })
}
/// The program finds out at its next write, as it would on any system. It is in the middle of one, because everything
/// between the two is full. But it's never in the middle of a line, or it would hear only how much of that went
/// ([`LINE`]).
#[test]
fn a_reader_that_goes_ends_a_program_that_prints_for_ever() {
    alone(|| {
        let machine = machine();
        let (running, mut stdout) = full(&machine, "toy_endless");
        let mut first = [0; LINE.len()];
        stdout.read_exact(&mut first).expect("the first line");
        is(&first, LINE);
        drop(stdout);
        assert_eq!(running.wait().expect("it ends"), EXITED);
        says_hello(&machine);
        assert_eq!(left(&stop(machine)), NOTHING);
    })
}
/// Nobody wants the program's output any more. It hears of that, or it would go on for ever.
#[test]
fn a_closed_host_end_is_an_error_and_no_hang() {
    alone(|| {
        let machine = machine();
        let running = machine.run(program("toy_endless")).expect("a launch");
        running.loaded().expect("it runs");
        drop(running);
        // Longer than the test has. At the end of this time the kernel kills the program, and nobody would see that it hangs.
        let counts = machine
            .shutdown_counted(LIMIT.time() * 100, ANSWERS.time())
            .expect("both CPUs halt");
        assert_eq!(left(&counts), NOTHING);
    })
}
/// The host keeps only so much, and closes its end then. The program hears of that and ends, and the machine
/// goes on.
#[test]
fn a_program_that_prints_for_ever() {
    alone(|| {
        let machine = machine();
        let most = 10_000;
        let running = machine.run(LaunchSpec {
            stdout: Stdio::Captured { most },
            ..program("toy_endless")
        });
        let output = running.expect("a launch").wait_with_output();
        let output = output.expect("it ends");
        is(&output.stdout.bytes, &LINE.repeat(most)[..most]);
        assert!(output.stdout.cut, "it wrote more than that");
        assert_eq!(output.end, EXITED, "it heard that nobody takes more");
        says_hello(&machine);
        assert_eq!(left(&stop(machine)), NOTHING);
    })
}
/// One that waits for another program for ever, one that prints for ever, and one on each CPU that computes and
/// never calls the kernel. And one that was started when no CPU was left for it.
#[test]
fn a_kill_ends_any_program() {
    alone(|| {
        for _ in 0..20 {
            let machine = machine();
            let all = busy(&machine);
            let late = machine.run(program("toy_hello")).expect("a launch");
            for running in all.iter().chain([&late]) {
                running.kill(ANSWERS.time()).expect("the kernel hears it");
            }
            for running in all {
                let output = running.wait_with_output().expect("it was running");
                assert_eq!(output.end, KILLED);
            }
            // The CPUs had something else to do, or perhaps one of the others was gone already.
            let late = late.wait_with_output();
            let never_ran = matches!(late, Err(Error::NotStarted(StartError::Killed)));
            let ran = matches!(&late, Ok(output) if [KILLED, EXITED].contains(&output.end));
            assert!(never_ran || ran, "{late:?}");
            says_hello(&machine);
            assert_eq!(left(&stop(machine)), NOTHING);
        }
    })
}
/// What `toy_endless` writes, again and again. Everything on the way holds a whole number of these: the kernel's buffer
/// for a stream is a page, and a pipe has whole pages too. So whenever one of them is full, a line has just ended, and
/// the program hears of its reader's end at the start of a line, with nothing of that gone. With lines of 11 bytes a
/// part of one would have gone, and that is the answer then, as on any system.
const LINE: &[u8; 8] = b"forever\n";
const _: () = assert!(PAGE.is_multiple_of(LINE.len()));
/// It prints for ever, or at least more than a pipe and a stream hold. Nobody reads that, and it has [filled](fills) the pipe.
fn full(machine: &Machine, name: &str) -> (Running, PipeReader) {
    let running = machine.run(LaunchSpec {
        stdout: Stdio::Piped,
        ..program(name)
    });
    let mut running = running.expect("a launch");
    let reader = running.take_stdout().expect("a pipe");
    fills(machine, &reader, None);
    (running, reader)
}
/// How much is in this pipe.
fn in_there(reader: &PipeReader) -> usize {
    let mut len: libc::c_int = 0;
    // SAFETY: it fills in one number, about a file that is open.
    let done = unsafe { libc::ioctl(reader.as_raw_fd(), libc::FIONREAD, &raw mut len) };
    assert_eq!(done, 0, "{}", io::Error::last_os_error());
    usize::try_from(len).expect("a count")
}
/// So much fits into one place of a pipe of Linux's. The kernel's own buffer for a stream is as long.
const PAGE: usize = 4096;
/// Whoever writes to this pipe has filled it, or has written `rest`, which is all that is still to come. Nobody reads.
///
/// **Linux is asked for that: the writing end can't be written to any more.** How many bytes are in there doesn't say it. A pipe has room for
/// 16 pages, and a write that doesn't fit behind the last bytes begins a new page. So with writes of 3,000 bytes it's full at 48,000 of
/// 65,536. Once it's full, less than a page fits behind the last bytes, and it stays full until somebody reads.
#[cfg(target_os = "linux")]
fn fills(_: &Machine, reader: &PipeReader, rest: Option<usize>) {
    use std::os::unix::fs::OpenOptionsExt;
    // The same pipe, and its other end. It never waits, and nobody writes through it.
    let mut writes = File::options();
    writes.write(true).custom_flags(libc::O_NONBLOCK);
    let writes = writes.open(format!("/proc/self/fd/{}", reader.as_raw_fd()));
    let writes = writes.expect("the other end of a pipe");
    let has_room = || {
        let mut asks = libc::pollfd {
            fd: writes.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: there is one of them.
        let done = unsafe { libc::poll(&raw mut asks, 1, 0) };
        assert!(done >= 0, "{}", io::Error::last_os_error());
        asks.revents & libc::POLLOUT != 0
    };
    while has_room() && rest != Some(in_there(reader)) {
        thread::yield_now()
    }
}
/// The same on a Mac, which can't be asked. Once another program has printed far more than a pipe holds, and nothing has come in meanwhile,
/// this takes the pipe for full. That's likely, and nobody has said so.
#[cfg(target_os = "macos")]
fn fills(machine: &Machine, reader: &PipeReader, _: Option<usize>) {
    let mut before = 0;
    loop {
        says(machine, "toy_pages", &pages());
        let now = in_there(reader);
        if now > 0 && now == before {
            return;
        }
        before = now;
    }
}
/// The machine's only program so far is `toy_endless`, and its pipe is [full](fills). From here on some of what it has written is lost if
/// nobody reads.
///
/// A full pipe takes less than a page more. So once a whole page is on the way, it can't all get in. Each call before the latest has written
/// its line, and the kernel counts them. A page is also what the kernel's buffer takes before the program has to wait, so it gets there.
#[cfg(target_os = "linux")]
fn has_more_than_fits(machine: &Machine, reader: &PipeReader) {
    let is_written = || (machine.count_so_far(Count::Call) as usize).saturating_sub(1) * LINE.len();
    while is_written() < in_there(reader) + PAGE {
        thread::yield_now()
    }
}
/// On a Mac [`fills`] has made it likely.
#[cfg(target_os = "macos")]
fn has_more_than_fits(_: &Machine, _: &PipeReader) {}
/// It waits for a reader who never comes. That's over with the program.
#[test]
fn kill_then_wait_with_unread_output() {
    alone(|| {
        for _ in 0..5 {
            let machine = machine();
            let (running, mut reader) = full(&machine, "toy_endless");
            has_more_than_fits(&machine, &reader);
            running.kill(ANSWERS.time()).expect("the kernel hears it");
            assert_eq!(running.wait().expect("it was running"), KILLED);
            let output = running.wait_with_output().expect("it was running");
            assert!(output.stdout.cut, "nobody says that it is cut");
            let mut all = Vec::new();
            reader.read_to_end(&mut all).expect("all of it");
            assert_eq!(all.len() % LINE.len(), 0, "half a line");
            is(&all[..LINE.len()], LINE);
            says_hello(&machine);
            assert_eq!(left(&stop(machine)), NOTHING);
        }
    })
}
/// Reads in small pieces, until it has all of this or nothing more comes.
fn in_pieces(from: &mut impl Read, got: &mut Vec<u8>) {
    let mut piece = [0; 100];
    while let Ok(len @ 1..) = from.read(&mut piece) {
        got.extend_from_slice(&piece[..len])
    }
}
/// The kill comes while somebody reads its output, or while they stand still. In each round, less of it is left then:
/// from twice what a pipe holds down to nothing. So the program waits for the reader, or it has ended by itself and its
/// last bytes wait, or all of it is in the pipe. In any case, what came is what it wrote, and if some is missing, the
/// host says so.
///
/// The two wait for each other, so it doesn't matter how fast they are (#5491): whoever reads beside the kill has a third of
/// the rest before it, and takes the last third only once the kernel has heard it.
///
/// **Whoever stands still** does so until the program's end is told. The host tries once more to write what fits, after the kill and before
/// that. With a reader who goes on as soon as the kernel has heard the kill, all of it could still fit, and chance would say whether anything
/// is lost. The pipe is full before the kill, so what is behind it is lost for certain, and at least one round has to say so.
#[test]
fn a_kill_beside_a_reader() {
    alone(|| {
        let wanted = pages();
        let machine = machine();
        let mut are_cut = 0;
        for rest in (0..144_000).rev().step_by(2_000) {
            let running = machine.run(LaunchSpec {
                stdout: Stdio::Piped,
                ..program("toy_pages")
            });
            let mut running = running.expect("a launch");
            let mut reader = running.take_stdout().expect("a pipe");
            let mut got = vec![0; wanted.len() - rest];
            reader.read_exact(&mut got).expect("it writes that much");
            // Meanwhile it writes as much as it can.
            fills(&machine, &reader, Some(rest));
            let stands_still = rest / 2_000 % 2 == 0;
            let (reads, is_reading) = mpsc::channel();
            let (goes_on, may_go_on) = mpsc::channel();
            let reads = thread::spawn(move || {
                let third = if stands_still { 0 } else { rest as u64 / 3 };
                in_pieces(&mut reader.by_ref().take(third), &mut got);
                reads.send(()).expect("somebody waits for it");
                in_pieces(&mut reader.by_ref().take(third), &mut got);
                may_go_on.recv().expect("somebody says it");
                in_pieces(&mut reader, &mut got);
                got
            });
            is_reading.recv().expect("it gets there");
            running.kill(ANSWERS.time()).expect("the kernel hears it");
            if stands_still {
                running.wait().expect("it was running");
            }
            goes_on.send(()).expect("it waits");
            let output = running.wait_with_output().expect("it was running");
            let got = reads.join().expect("no panic");
            assert!(wanted.starts_with(&got), "something else came");
            let (all, cut) = (got.len() == wanted.len(), output.stdout.cut);
            assert!(!(all && cut), "nothing is missing, and it says so");
            assert!(
                all || cut || output.end == KILLED,
                "some is missing in silence"
            );
            assert!([EXITED, KILLED].contains(&output.end), "{:?}", output.end);
            are_cut += usize::from(stands_still && cut);
            eprintln!(
                "CASE {:?} cut={cut} all={all} stands_still={stands_still}",
                output.end.how
            );
        }
        eprintln!("the end of the output was lost in {are_cut} rounds");
        assert!(
            are_cut > 0,
            "no round has lost any output, or all did in silence"
        );
        assert_eq!(left(&stop(machine)), NOTHING);
    })
}
/// It hears nothing before its end, so it can't go by itself.
#[test]
fn a_stop_ends_a_program_whose_pipe_is_full() {
    alone(|| {
        for _ in 0..5 {
            let machine = machine();
            let (running, _reader) = full(&machine, "toy_endless");
            assert_eq!(left(&stop(machine)), NOTHING);
            assert_eq!(running.wait().expect("it was running"), KILLED);
        }
    })
}
/// The same programs, and nobody kills them. The machine is to stop at once.
#[test]
fn a_stop_ends_every_program() {
    alone(|| {
        for _ in 0..20 {
            let machine = machine();
            let all = busy(&machine);
            assert_eq!(left(&stop(machine)), NOTHING);
            for running in all {
                assert_eq!(running.wait().expect("it was running"), KILLED);
            }
        }
    })
}
/// Both CPUs compute from now on, and two more programs are there.
fn busy(machine: &Machine) -> [Running; 4] {
    ["toy_token", "toy_endless", "toy_spins", "toy_spins"].map(|name| {
        let running = machine.run(LaunchSpec {
            // More than it can print meanwhile.
            stdout: Stdio::Captured { most: 1 << 30 },
            ..program(name)
        });
        let running = running.expect("a launch");
        running.loaded().expect("it runs");
        running
    })
}
/// A program computes for ever, and the other CPU sleeps. Whoever gives up on the machine hears both, for how long nobody has noted
/// anything, and what the host still owes the kernel.
///
/// All of that comes true a moment after the program runs, and later on a busy host. So each machine has twice as long as the one before.
#[test]
fn whoever_gives_up_hears_how_it_stood() {
    /// Who hears it: a test that never ends, first of all and then from the CPUs, and whoever calls `give_up`.
    struct Heard {
        stood: String,
        cpus: String,
        wreck: String,
        /// How long the machine was left alone, and how old it was in the end.
        times: Range<Duration>,
    }
    let heard = |time| {
        let begin = Instant::now();
        let machine = machine();
        let running = machine.run(program("toy_spins")).expect("a launch");
        running.loaded().expect("it runs");
        #[expect(
            clippy::disallowed_methods,
            reason = "a CPU that goes to sleep tells nobody, and asking ends the machine"
        )]
        thread::sleep(time);
        let mut all = Vec::new();
        machine
            .watched()
            .gives_up(ANSWERS.time(), |said| all.push(said));
        let Ok([stood, cpus]) = <[_; 2]>::try_from(all) else {
            panic!("it says two things")
        };
        let times = time..begin.elapsed();
        let wreck = machine.give_up(ANSWERS.time()).to_string();
        Heard {
            stood,
            cpus,
            wreck,
            times,
        }
    };
    let lacks = |heard: &Heard| -> Option<String> {
        let nobody = |part: &str, all: &str| {
            (!all.contains(part)).then(|| format!("nobody says {part:?}: {all}"))
        };
        let owes = [
            "program 1: Loaded",
            "of program 1, to memory: open, and 0 pieces are being written",
            "the kernel asks for the next command",
            "we owe the kernel an answer in slot 0: NextCommand",
            "cpu 0: 0 requests that we haven't taken, 0 answers that it hasn't taken",
            "cpu 1: 0 requests that we haven't taken, 0 answers that it hasn't taken",
            " is in a program, by its last note",
            " sleeps, by its last note",
            " EnterUser(",
            " Idle(",
        ];
        let mut both = [&heard.stood, &heard.wreck].into_iter();
        let owes = both.find_map(|all| owes.iter().find_map(|part| nobody(part, all)));
        let bells = || {
            let numbers = heard
                .stood
                .split_once("the kernel rang ")
                .and_then(|(_, says)| {
                    let (rang, says) = says.split_once(" times, and we heard ")?;
                    Some((
                        rang.parse::<u64>().ok()?,
                        says.lines().next()?.parse::<u64>().ok()?,
                    ))
                });
            let all_heard = numbers.is_some_and(|(rang, heard)| rang == heard && rang > 0);
            (!all_heard)
                .then(|| format!("nobody says that we have heard each bell: {}", heard.stood))
        };
        // The last line of each thing that is said is for programs. The first one comes before any CPU is asked to leave.
        let mut both = [&heard.stood, &heard.cpus].into_iter();
        let json = || {
            both.find_map(|said| {
                let last = said.lines().last().unwrap_or_default();
                let json: serde_json::Value = serde_json::from_str(last).expect("it's JSON");
                let does = |cpu: usize| json["cpus"][cpu]["does"].as_str();
                let mut both = [does(0), does(1)];
                both.sort_unstable();
                let form = json["form"].as_u64();
                let bells = &json["requests"];
                let fits = (form, both) == (Some(1), [Some("program"), Some("sleep")])
                    && bells["rang"] == bells["heard"];
                (!fits).then(|| format!("the JSON says something else: {last}"))
            })
        };
        let owes = owes.or_else(bells).or_else(json);
        let age = heard.stood.split_once("the last note of all is ");
        let age = age.and_then(|(_, says)| says.split_once("us old")?.0.parse().ok());
        let age = Duration::from_micros(age.unwrap_or(u64::MAX));
        // It may note something after we begin to wait.
        let (least, most) = (heard.times.start / 2, heard.times.end);
        let young = || {
            let says = "nobody can say that the last note is as old as that";
            let fits = (least..=most).contains(&age);
            (!fits).then(|| format!("{says}: {age:?}, and not {least:?} to {most:?}"))
        };
        // Only KVM knows whether a CPU sleeps.
        let kvm = cfg!(target_arch = "x86_64");
        let mut both = [&heard.cpus, &heard.wreck].into_iter().filter(|_| kvm);
        let states = [" halted=0x0 ", " halted=0x1 "];
        let owes = owes.or_else(young);
        owes.or_else(|| both.find_map(|all| states.iter().find_map(|part| nobody(part, all))))
    };
    alone(move || {
        let mut last = String::new();
        for n in 0..9 {
            match lacks(&heard(Duration::from_millis(1 << n))) {
                Some(lacks) => last = lacks,
                None => return,
            }
        }
        panic!("{last}")
    })
}
#[test]
fn a_kill_for_a_program_that_is_over() {
    alone(|| {
        let machine = machine();
        // One for each. The board remembers a kill, so a second one for the same program says nothing new.
        let [first, second] = [(); 2].map(|()| {
            let running = machine.run(program("toy_hello")).expect("a launch");
            assert_eq!(running.wait().expect("it ends"), EXITED);
            running
        });
        first.kill(ANSWERS.time()).expect("it's over already");
        assert_eq!(left(&stop(machine)), NOTHING);
        // There is no kernel any more that could answer.
        second.kill(ANSWERS.time()).expect("it's over already");
        for running in [first, second] {
            assert_eq!(running.wait().expect("it has ended"), EXITED);
        }
    })
}
/// The machine is to stop once its program has ended, and that never does.
#[test]
fn a_kill_ends_the_grace() {
    alone(|| {
        let machine = machine();
        let running = machine.run(program("toy_token")).expect("a launch");
        // Or the kill may come first on a busy machine, and then it never started.
        running.loaded().expect("it has loaded");
        let other = machine.clone();
        let stops = thread::spawn(|| machine.shutdown_counted(LIMIT.time() * 100, ANSWERS.time()));
        // The kernel never sees this one, but the machine says when it takes no more.
        let too_long = || LaunchSpec::new(TOY, vec![0; 1 << 20]);
        until(&other, within(LIMIT.time() / 2), || {
            matches!(other.run(too_long()), Err(Error::Stopped))
        })
        .expect("it takes no more");
        running
            .kill(ANSWERS.time())
            .expect("it can still be killed");
        let counts = stops.join().expect("no panic").expect("both CPUs halt");
        assert_eq!(left(&counts), NOTHING);
        assert_eq!(running.wait().expect("it has loaded"), KILLED);
    })
}
/// Nobody wants the program's output, and it writes 16 times as much as a stream holds. It never hears of that,
/// and neither does the host.
#[test]
fn an_output_that_nobody_wants() {
    alone(|| {
        let machine = machine();
        for stderr in [Stdio::Null, Stdio::Captured { most: 1 }] {
            let running = machine.run(LaunchSpec {
                stdout: Stdio::Null,
                stderr,
                ..program("toy_pages")
            });
            let output = running.expect("a launch").wait_with_output();
            let output = output.expect("it ends");
            assert_eq!(output.end, EXITED, "each of its writes should be taken");
            assert_eq!((output.stdout, output.stderr), Default::default());
        }
        let counts = stop(machine);
        assert_eq!(left(&counts), NOTHING);
        // For each: a command, `Loaded` and `Ended`. The second has a stream as well: `Open` and `Close`. And
        // one more command.
        assert_eq!(counts.kernel[Count::Request as usize], 3 + 5 + 1);
    })
}
/// They end at any moment, and there is only one slot to say so.
#[test]
fn many_programs_side_by_side() {
    alone(|| {
        let machine = machine();
        thread::scope(|all| {
            for _ in 0..8 {
                all.spawn(|| (0..100).for_each(|_| says_hello(&machine)));
            }
        });
        let counts = stop(machine);
        assert_eq!(left(&counts), NOTHING);
        // For each: a command, `Open`, `Send`, `Close`, `Loaded` and `Ended`. And one more command.
        assert_eq!(counts.kernel[Count::Request as usize], 6 * 800 + 1);
    })
}

/// Starts one more like itself, waits for it, and ends with its code. So a chain of them grows until there is no
/// memory for the next.
#[cfg(target_arch = "x86_64")]
const CHAIN: [u8; 30] = [
    0x48, 0x8d, 0x3d, 0xf9, 0xff, 0xff, 0xff, // lea rdi, [rip - 7]
    0xbe, 30, 0, 0, 0, // mov esi, 30
    0xb8, 3, 0, 0, 0, // mov eax, 3
    0x0f, 0x05, // syscall
    0x89, 0xc7, // mov edi, eax
    0xb8, 2, 0, 0, 0, // mov eax, 2
    0x0f, 0x05, // syscall
    0x0f, 0x0b, // ud2
];
#[cfg(target_arch = "aarch64")]
const CHAIN: [u8; 28] = [
    0x00, 0x00, 0x00, 0x10, // adr x0, .
    0x81, 0x03, 0x80, 0xd2, // mov x1, #28
    0x68, 0x00, 0x80, 0xd2, // mov x8, #3
    0x01, 0x00, 0x00, 0xd4, // svc #0
    0x48, 0x00, 0x80, 0xd2, // mov x8, #2
    0x01, 0x00, 0x00, 0xd4, // svc #0
    0x00, 0x00, 0x20, 0xd4, // brk #0
];
/// This thread, and all that it starts, have to share this many of the host's CPUs. A Mac has nothing for that.
fn share_cpus(most: usize) {
    #[cfg(target_os = "linux")]
    // SAFETY: plain sets of bits, for this thread only.
    unsafe {
        let size = size_of::<libc::cpu_set_t>();
        let [mut may, mut some]: [libc::cpu_set_t; 2] = std::mem::zeroed();
        assert_eq!(libc::sched_getaffinity(0, size, &mut may), 0);
        let all = 0..libc::CPU_SETSIZE as usize;
        for cpu in all.filter(|&cpu| libc::CPU_ISSET(cpu, &may)).take(most) {
            libc::CPU_SET(cpu, &mut some)
        }
        assert_eq!(libc::sched_setaffinity(0, size, &some), 0);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = most;
}
/// Programs that print, fault, start others and lose their reader, from six threads at once, and the host has
/// fewer CPUs for them than the machine. So any CPU may be off its core at any moment, for long. And there are more
/// than 16, because both of our CPUs are told to wake in groups of that many.
#[test]
fn a_storm_on_more_cpus_than_the_host_has() {
    alone(|| {
        share_cpus(4);
        let host = thread::available_parallelism().expect("a number").get() as u32;
        let machine = with_cpus(20.max(host + 1));
        storm(|which, n| in_a_storm(&machine, which, n));
        // Whoever has lost its reader may still run, and has to end by itself.
        let counts = machine
            .shutdown_counted(LIMIT.time() * 100, ANSWERS.time())
            .expect("every CPU halts");
        assert_eq!(left(&counts), NOTHING);
    })
}
/// Six threads start programs of four kinds: 60 each, and then more until one of each kind has run. Without memory, a
/// launch may say so at any time, and a program may end of it, and those alone would be no storm. `run` says whether the program has run.
fn storm(run: impl Fn(usize, usize) -> bool + Sync) {
    let ended = [const { AtomicU32::new(0) }; 4];
    let all_have_run = || ended.iter().all(|kind| kind.load(Relaxed) > 0);
    thread::scope(|all| {
        for thread in 0..6 {
            let (run, ended) = (&run, &ended);
            all.spawn(move || {
                for n in 0.. {
                    if n >= 60 && all_have_run() {
                        break;
                    }
                    assert!(
                        n < 240,
                        "none of one kind has run after {n} on this thread: {ended:?}"
                    );
                    let which = (n * 7 + thread) % 4;
                    if run(which, n) {
                        ended[which].fetch_add(1, Relaxed);
                    }
                }
            });
        }
    })
}
/// Whether it has run, and somebody has seen how it ended.
fn in_a_storm(machine: &Machine, which: usize, n: usize) -> bool {
    let program = match which {
        0 => program("toy_hello"),
        1 => program("toy_pages"),
        2 => LaunchSpec::new(TOY, CHAIN.to_vec()),
        _ => program("toy_undefined"),
    };
    let running = machine.run(LaunchSpec {
        stdout: Stdio::Captured { most: 3000 },
        stderr: Stdio::Captured { most: 1 },
        ..program
    });
    let running = running.expect("a launch");
    if n.is_multiple_of(5) {
        drop(running);
        return false;
    }
    let output = running.wait_with_output();
    step();
    let output = match output {
        // The chains take all there is.
        Err(Error::NotStarted(StartError::NoMemory)) => return false,
        output => output.expect("it ends"),
    };
    let (end, bytes) = (output.end, output.stdout.bytes);
    // Or it began, and there was nothing left at the first touch of a page. Then it hasn't run either. Only this one
    // touches new pages once it has loaded.
    if which == 1 && end.how == How::OutOfMemory {
        return false;
    }
    match which {
        0 => assert_eq!((end, &bytes[..]), (EXITED, &b"hello from toy\n"[..])),
        1 => assert!(output.stdout.cut && bytes.len() == 3000, "{end:?}"),
        2 => assert_eq!((end.how, bytes.len()), (How::Exited, 0)),
        _ => assert_eq!((end.how, bytes.len()), (How::Faulted, 0)),
    }
    true
}
/// This kernel, but it takes `more` bytes of RAM behind everything else that it has.
fn longer(more: u64) -> Vec<u8> {
    let mut kernel = KERNEL.clone();
    let elf = Elf::parse(&kernel, OURS).expect("our kernel");
    let load = (elf.segments().zip(0..)).filter(|(s, _)| s.kind == SegmentKind::LOAD);
    let (last, nth) = load.max_by_key(|(s, _)| s.physical.0).expect("a segment");
    let at = index(elf.header().segments.0) + nth * size_of::<Segment>();
    let last = Segment {
        memory_len: last.memory_len + more,
        ..last
    };
    kernel[at..at + size_of::<Segment>()].copy_from_slice(bytes_of(&last));
    kernel
}
/// How much RAM is left over behind this kernel and what it needs.
fn left_over(ram: u64, cpus: u32) -> u64 {
    let start = Start {
        cpus: CpuCount::new(cpus).expect("a possible number"),
        facts: &HostFacts {
            counter_hz: NonZeroU64::MIN,
            max_ram: ram,
            images_base: RAM_BASE,
            images_len: 0,
            platform: [0; 4],
        },
        seed: [0; 32],
        wall: WallTime(0),
        own: 0,
    };
    let ram = GuestRam::new(RAM_BASE, ram).expect("RAM");
    let kernel = KernelFile::parse(&KERNEL, OURS).expect("our kernel");
    let record = kernel.load(&ram, &start).expect("room").record;
    record.ram_base + record.ram_len - record.free_base - KERNEL_NEEDS
}
/// A machine with a page too little is refused, and hears how much would do. With that page the kernel starts, and
/// it can run a program.
#[test]
fn a_machine_has_enough_memory_or_is_refused() {
    alone(|| {
        const RAM: u64 = 64 << 20;
        const BLOCK: u64 = 2 << 20;
        const PAGE: u64 = 4096;
        for cpus in [1, 2, 64] {
            let start = |kernel, memory| {
                let machine = Machine::builder(System::from_kernel_file(kernel));
                machine.cpus(cpus).memory(memory).start(LIMIT.time() / 2)
            };
            let least = |kernel, memory| match start(kernel, memory).err() {
                Some(Error::TooLittleMemory { least }) => least,
                other => panic!("{cpus} CPUs, {memory} bytes: {other:?}"),
            };
            let works = |kernel, memory| {
                let machine = start(kernel, memory).expect("enough memory");
                says_hello(&machine);
                stop(machine);
            };
            let full = left_over(RAM, cpus);
            works(longer(full), RAM);
            assert_eq!(least(longer(full + PAGE), RAM), RAM + BLOCK);
            works(longer(full + PAGE), RAM + BLOCK);

            // And the kernel as it is.
            let small = least(KERNEL.clone(), BLOCK);
            assert_eq!(least(KERNEL.clone(), small - BLOCK), small);
            works(KERNEL.clone(), small);
        }
    })
}

/// A failed start doesn't stand in line behind other streams.
#[test]
fn a_failed_start_doesnt_stand_in_line_behind_other_streams() {
    use std::{
        env,
        io::Write,
        os::fd::AsFd,
        process::{Command, Stdio as HostStdio},
    };
    const THERE: &str = "CARRICK_LINE_OF_ITS_OWN";
    if env::var_os(THERE).is_none() {
        LazyLock::force(&KERNEL);
        let output = Command::new(env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "a_failed_start_doesnt_stand_in_line_behind_other_streams",
                "--nocapture",
            ])
            .env(THERE, "1")
            .stdin(HostStdio::null())
            .stdout(HostStdio::null())
            .stderr(HostStdio::piped())
            .output()
            .expect("spawn child test");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{}: {stderr}", output.status);
        return;
    }

    alone(|| {
        let (mut pipe_reader, mut pipe_writer) = io::pipe().expect("stdout pipe");
        let raw = pipe_writer.as_raw_fd();
        // SAFETY: `F_GETFL` only inspects our newly opened pipe write end.
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
        assert!(flags >= 0, "F_GETFL: {}", io::Error::last_os_error());
        // SAFETY: `F_SETFL` sets `O_NONBLOCK` on our newly opened pipe write end.
        let set_nb = unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        assert_eq!(set_nb, 0, "set O_NONBLOCK: {}", io::Error::last_os_error());
        let chunk = [b'.'; 4096];
        let mut filled = 0usize;
        loop {
            match pipe_writer.write(&chunk) {
                Ok(0) => panic!("pipe took zero bytes"),
                Ok(n) => filled += n,
                Err(why) if why.kind() == io::ErrorKind::WouldBlock => break,
                Err(why) => panic!("fill pipe: {why}"),
            }
        }
        assert!(filled >= 4096, "pipe held only {filled} bytes");
        // SAFETY: restore blocking mode on our pipe write end before lending it.
        let clr_nb = unsafe { libc::fcntl(raw, libc::F_SETFL, flags) };
        assert_eq!(
            clr_nb,
            0,
            "clear O_NONBLOCK: {}",
            io::Error::last_os_error()
        );

        let with_stdout = |f: &dyn Fn() -> Running| -> Running {
            let saved = io::stdout()
                .as_fd()
                .try_clone_to_owned()
                .expect("dup stdout");
            // SAFETY: this child process owns fd 1 and restores it before returning.
            assert_eq!(unsafe { libc::dup2(raw, 1) }, 1);
            let running = f();
            // SAFETY: restore original fd 1.
            assert_eq!(unsafe { libc::dup2(saved.as_raw_fd(), 1) }, 1);
            running
        };

        let machine = with_cpus(1);
        let mut good = with_stdout(&|| {
            machine
                .run(LaunchSpec {
                    stdout: Stdio::Inherit,
                    stderr: Stdio::Piped,
                    ..program("toy_hello")
                })
                .expect("launch good")
        });
        // On one CPU, `toy_hello`'s stdout `Send` precedes its stderr `Close` in the outbox, so
        // stderr reaching EOF proves the stdout write is already in the host's line.
        let mut err = Vec::new();
        good.take_stderr()
            .expect("stderr pipe")
            .read_to_end(&mut err)
            .expect("wait for stderr EOF");
        assert!(err.is_empty(), "unexpected stderr: {err:?}");

        let bad = with_stdout(&|| {
            machine
                .run(LaunchSpec {
                    stdout: Stdio::Inherit,
                    ..LaunchSpec::new(TOY, vec![0; 1 << 19])
                })
                .expect("launch bad")
        });
        let got = bad.wait();
        assert!(
            matches!(got, Err(Error::NotStarted(StartError::BadProgram))),
            "expected NotStarted(BadProgram), got {got:?}"
        );

        let killed = with_stdout(&|| {
            machine
                .run(LaunchSpec {
                    stdout: Stdio::Inherit,
                    ..LaunchSpec::new(TOY, Vec::new())
                })
                .expect("launch waiting")
        });
        says_hello(&machine);
        killed.kill(ANSWERS.time()).expect("kill waiting");
        let got = killed.wait();
        assert!(
            matches!(got, Err(Error::NotStarted(StartError::Killed))),
            "expected NotStarted(Killed), got {got:?}"
        );

        drop(pipe_writer);
        let mut pad = vec![0u8; filled];
        pipe_reader.read_exact(&mut pad).expect("drain padding");
        let mut line = [0u8; b"hello from toy\n".len()];
        pipe_reader.read_exact(&mut line).expect("read good output");
        assert_eq!(&line, b"hello from toy\n");
        assert_eq!(good.wait().expect("good ends"), EXITED);
        assert_eq!(left(&stop(machine)), NOTHING);
        let mut extra = Vec::new();
        pipe_reader.read_to_end(&mut extra).expect("pipe EOF");
        assert!(extra.is_empty(), "unexpected trailing output: {extra:?}");
    })
}

/// Five programs that only compute share two CPUs by 3 ms time slices, so a sixth program launched beside them
/// still runs and finishes cleanly.
///
/// No mistake: `ASliceNeverEnds` is already caught by `carrick-kernel model::turns::two_bound_threads_share_their_cpu`.
#[test]
fn a_program_runs_beside_five_spinners_on_two_cpus() {
    alone(|| {
        let machine = with_cpus(2);
        let spinners: Vec<_> = (0..5)
            .map(|_| {
                let s = machine.run(program("toy_spins")).expect("a launch");
                s.loaded().expect("it runs");
                s
            })
            .collect();
        for _ in 0..5 {
            says_hello(&machine);
        }
        for s in spinners {
            s.kill(ANSWERS.time()).expect("the kernel hears it");
            assert_eq!(s.wait().expect("it was running"), KILLED);
        }
        assert_eq!(left(&stop(machine)), NOTHING);
    })
}
