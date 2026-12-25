//! Which files are programs that we run. The answers are compared with the rules, written down a second
//! time here, and with what real Linux does with the same file.
use carrick_arch::{PAGE, Rights, UserVa};
use carrick_elf::*;
use carrick_linux_abi::{BadProgram, Errno, Script};
use std::ops::Range;

mod build;
use build::*;

/// A page that ends the program with 7, if it starts at a multiple of 16.
fn code() -> Vec<u8> {
    #[cfg(target_arch = "aarch64")]
    // mov x0, 7; mov x8, 94; svc 0; nop
    let exit = b"\xe0\x00\x80\xd2\xc8\x0b\x80\xd2\x01\x00\x00\xd4\x1f\x20\x03\xd5";
    #[cfg(not(target_arch = "aarch64"))]
    // mov edi, 7; mov eax, 231; syscall; nop..
    let exit = b"\xbf\x07\x00\x00\x00\xb8\xe7\x00\x00\x00\x0f\x05\x90\x90\x90\x90";
    exit.repeat(PAGE / 16)
}

fn program(entry: u64, segments: &[Segment], pages: usize) -> Vec<u8> {
    file(
        &header(entry, segments.len()),
        segments,
        &code().repeat(pages),
    )
}

/// What a file should give.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Expected {
    entry: u64,
    parts: Vec<Place>,
    /// Where the path of its interpreter is. `tests/stack.rs` has what becomes of it.
    interpreter: Result<Option<Range<usize>>, Errno>,
}
impl Expected {
    /// Without another file.
    #[cfg(target_os = "linux")]
    fn runs_alone(&self) -> bool {
        self.interpreter == Ok(None)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Place {
    at: u64,
    bytes: Range<usize>,
    pages: Range<u64>,
    rights: Option<Rights>,
}
/// How far everything is moved in a program that can go anywhere.
const MOVED: u64 = 1 << 46;
/// The rules once more, in numbers that can't wrap.
fn rules(file: &[u8], ours: Machine) -> Result<Expected, BadProgram> {
    let elf = Elf::parse(file, ours).map_err(BadProgram::Elf)?;
    let header = elf.header();
    let segments: Vec<Segment> = elf.segments().collect();
    let moved = match header.kind.0 {
        2 => 0,
        3 => MOVED,
        _ => return Err(BadProgram::NotAProgram(header.kind)),
    };
    if segments.len() > 73 {
        return Err(BadProgram::TooMany);
    }
    let entry = u128::from(header.entry.0) + u128::from(moved);
    let mut found = Expected {
        entry: entry as u64,
        parts: Vec::new(),
        interpreter: match segments.iter().find(|s| s.kind.0 == 3) {
            None => Ok(None),
            Some(s) if s.file_len < 2 || s.file_len > 4096 => Err(Errno::ENOEXEC),
            Some(s) if s.offset.0 >= 1 << 63 => Err(Errno::EINVAL),
            Some(s) if s.offset.0 + s.file_len > file.len() as u64 => Err(Errno::EIO),
            Some(s) => Ok(Some(
                s.offset.0 as usize..(s.offset.0 + s.file_len) as usize,
            )),
        },
    };
    for s in segments {
        let empty = s.file_len == 0 && s.memory_len == 0;
        let start = u128::from(s.address.0) + u128::from(moved);
        // Any other number than a power of two is no alignment, and Linux forgets it.
        let nowhere = moved > 0 && s.align.is_power_of_two() && moved % s.align != 0;
        if s.kind.0 != 1 || empty && start < UserVa::END.into() && !nowhere {
            continue;
        }
        let wide = |start: u64, len: u64| u128::from(start)..u128::from(start) + u128::from(len);
        let from = match s.file_len {
            0 => 0..0,
            len => wide(s.offset.0, len),
        };
        let to = wide(s.address.0, s.memory_len);
        let to = to.start + u128::from(moved)..to.end + u128::from(moved);
        let page = P as u128;
        if from.end > file.len() as u128
            || s.file_len > s.memory_len
            || !from.is_empty() && from.start % page != to.start % page
        {
            return Err(BadProgram::BadPart(s));
        }
        // It isn't enough to look at the end, because a part may be empty.
        let user = 0x1_0000..(1 << 47) - page;
        if !user.contains(&to.start) || to.end > user.end || nowhere {
            return Err(BadProgram::OutOfReach(s));
        }
        let pages = (to.start / page) as u64..to.end.div_ceil(page) as u64;
        let mut before = found.parts.iter();
        if before.any(|p| p.pages.start < pages.end && pages.start < p.pages.end) {
            return Err(BadProgram::Overlaps(s));
        }
        found.parts.push(Place {
            at: to.start as u64,
            bytes: from.start as usize..from.end as usize,
            pages,
            rights: (s.flags.0 & 7 != 0).then_some(Rights {
                write: s.flags.0 & 2 != 0,
                execute: s.flags.0 & 1 != 0,
            }),
        });
    }
    if found.parts.is_empty() || entry >= u128::from(UserVa::END) {
        return Err(BadProgram::BadEntry(header.entry));
    }
    Ok(found)
}
/// Reads everything that there is in a program, and wants it to be as the rules say.
fn look(file: &[u8], ours: Machine) -> Result<Expected, BadProgram> {
    let got = parse(file, ours).map(|program| Expected {
        entry: program.entry.get(),
        interpreter: program.interpreter().map(|there| {
            let there = there?;
            let start = there.from().0 as usize;
            Some(start..start + there.len() as usize)
        }),
        parts: (program.parts())
            .map(|part| {
                let bytes = part.from.map_or(0..0, |from| {
                    let start = from.from().0 as usize;
                    start..start + from.len() as usize
                });
                let first = part.pages.start.get() / P;
                assert_eq!(part.pages.start.get() % P, 0);
                Place {
                    at: part.at.get(),
                    bytes,
                    pages: first..first + part.pages.pages.0 as u64,
                    rights: part.rights,
                }
            })
            .collect(),
    });
    let want = rules(file, ours);
    if got != want {
        panic!("the rules say {want:?}, and we {got:?}");
    }
    got
}

/// Numbers that look random, and are the same in every run.
struct Chance(u64);
impl Chance {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
    fn of<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len() as u64) as usize]
    }
}
/// How often each answer came. A test in which one never comes has shown nothing about it.
#[derive(Debug, Default)]
struct Seen {
    good: [u32; 4],
    /// Those among them that can go anywhere.
    moved: u32,
    unreadable: u32,
    not_a_program: u32,
    too_many: u32,
    bad_part: u32,
    out_of_reach: u32,
    overlaps: u32,
    bad_entry: u32,
}
impl Seen {
    fn count(&mut self, answer: &Result<Expected, BadProgram>) {
        self.moved += u32::from(answer.as_ref().is_ok_and(|program| program.entry >= MOVED));
        *match answer {
            Ok(program) => &mut self.good[program.parts.len().min(4) - 1],
            Err(BadProgram::Elf(_)) => &mut self.unreadable,
            Err(BadProgram::NotAProgram(_)) => &mut self.not_a_program,
            Err(BadProgram::TooMany) => &mut self.too_many,
            Err(BadProgram::BadPart(_)) => &mut self.bad_part,
            Err(BadProgram::OutOfReach(_)) => &mut self.out_of_reach,
            Err(BadProgram::Overlaps(_)) => &mut self.overlaps,
            Err(BadProgram::BadEntry(_)) => &mut self.bad_entry,
        } += 1;
    }
    fn least(&self) -> u32 {
        let others = [
            self.moved,
            self.unreadable,
            self.not_a_program,
            self.too_many,
            self.bad_part,
            self.out_of_reach,
            self.overlaps,
            self.bad_entry,
        ];
        *self.good.iter().chain(&others).min().unwrap()
    }
}

/// Mostly a good program. Now and then something is a little wrong with a number, or very wrong.
fn random(chance: &mut Chance) -> Vec<u8> {
    const PAGES: u64 = 4;
    let front = |segments: usize| ((HEADER + segments * SEGMENT) as u64).next_multiple_of(P);
    let count = match chance.below(64) {
        0 | 1 => 72 + chance.below(4) as usize,
        2 => 0,
        _ => 1 + chance.below(6) as usize,
    };
    let first = front(count);
    let end = first + PAGES * P;
    let movable = chance.one_in(4);
    let mut at = if movable { chance.of(&[P, P, AT]) } else { AT };
    let mut segments: Vec<Segment> = (0..count)
        .map(|_| {
            let inside = chance.of(&[0, 0, 0, 16, 0x800, P - 1]);
            let offset = first + chance.below(PAGES) * P + inside;
            let file_len = chance
                .of(&[0, 1, 16, 0x7f0, P, end - offset])
                .min(end - offset);
            let more = chance.of(&[0, 0, 1, 16, P - 1, P, 3 * P]);
            let flags = SegmentFlags(chance.of(&[5, 5, 5, 4, 6, 7, 0, 1, 2, 0xf0, 0xfff5]) as u32);
            let part = load(flags, offset, at + inside, file_len, file_len + more);
            // The next one begins on a later page, or on the same.
            let gap = chance.of(&[0, 0, 0, P, 9 * P]);
            at = (at + inside + file_len + more).next_multiple_of(P) + gap;
            if chance.one_in(4 * count as u64) {
                at -= P;
            }
            part
        })
        .collect();
    let edges = [
        0,
        1,
        P - 1,
        P,
        0xffff,
        0x1_0000,
        1 << 32,
        1 << 47,
        1 << 63,
        u64::MAX,
    ];
    let top = [UserVa::END, end, u64::MAX - end];
    let mut spoil = |n: &mut u64, one_in: u64| {
        if chance.one_in(one_in) {
            let near = chance.of(&edges).wrapping_add(chance.of(&[0, 0, 1, P]));
            let far = chance.of(&top).wrapping_sub(chance.below(3) * (P / 2));
            *n = chance.of(&[
                near,
                far,
                n.wrapping_add(1),
                n.wrapping_sub(1),
                n.wrapping_neg(),
            ]);
        }
    };
    let one_in = 50 * count.max(1) as u64;
    for s in &mut segments {
        spoil(&mut s.offset.0, one_in);
        spoil(&mut s.address.0, one_in);
        spoil(&mut s.file_len, one_in);
        spoil(&mut s.memory_len, one_in);
        spoil(&mut s.align, 9);
        spoil(&mut s.physical.0, 9);
    }
    let start = segments.iter().find(|s| s.flags.0 & 1 != 0);
    let mut entry = start.map_or(AT, |s| s.address.0);
    spoil(&mut entry, 20);
    for _ in 0..chance.below(3) {
        let (a, b) = (
            chance.below(count as u64 + 1),
            chance.below(count as u64 + 1),
        );
        if (a.max(b) as usize) < count {
            segments.swap(a as usize, b as usize);
        }
    }
    for s in &mut segments {
        if chance.one_in(one_in) {
            s.kind = SegmentKind(chance.of(&[0, 2, 3, 3, 4, 6, 0x6474_e551]));
        }
    }
    let mut header = header(entry, count);
    if movable {
        header.kind = FileKind::MOVABLE;
    }
    if chance.one_in(40) {
        header.kind = FileKind(chance.of(&[0, 1, 2, 3, 4]));
    }
    let mut file = file(&header, &segments, &code().repeat(PAGES as usize));
    if chance.one_in(40) {
        file.truncate(chance.below(file.len() as u64 + 1) as usize);
    }
    if chance.one_in(40) {
        let at = chance.below(HEADER.min(file.len().max(1)) as u64) as usize;
        if let Some(byte) = file.get_mut(at) {
            *byte = chance.below(256) as u8;
        }
    }
    file
}

/// Our own test programs, for both CPUs.
fn real() -> Vec<(String, Vec<u8>, Machine)> {
    let root = std::env::var("CARGO_MANIFEST_DIR").expect("run it with `cargo test`");
    let all = |machine, cpu: &str| {
        ["hello", "edges", "fault"].map(|name| {
            let name = format!("{name}.{cpu}");
            let file = std::fs::read(format!("{root}/../carrick-ladder/programs/{name}"));
            (name, file.expect("it's in the tree"), machine)
        })
    };
    let x86 = all(Machine::X86_64, "x86_64");
    [x86, all(Machine::AARCH64, "aarch64")].concat()
}

#[test]
fn a_damaged_program_is_refused_and_never_panics() {
    let mut seen = Seen::default();
    let mut chance = Chance(1);
    for _ in 0..300_000 {
        seen.count(&look(&random(&mut chance), OURS));
    }
    println!("{seen:?}");
    assert!(seen.least() > 1_000, "one answer hardly ever came");

    for (name, mut file, machine) in real() {
        look(&file, machine).expect(&name);
        let header = *Elf::parse(&file, machine).ok().unwrap().header();
        let front = HEADER + usize::from(header.segment_count) * SEGMENT;
        for len in 0..file.len() {
            // The last bytes may be of no use to it.
            look(&file[..len], machine).unwrap_or(Expected {
                entry: 0,
                parts: Vec::new(),
                interpreter: Ok(None),
            });
        }
        for at in 0..front {
            let before = file[at];
            for value in 0..=255 {
                file[at] = value;
                let _ = look(&file, machine);
            }
            file[at] = before;
        }
    }
}

#[test]
fn a_part_has_the_rights_that_the_file_asks_for() {
    let all = |write, execute| Some(Rights { write, execute });
    for (flags, rights) in [
        (0, None),
        (1, all(false, true)),
        (2, all(true, false)),
        (3, all(true, true)),
        (4, all(false, false)),
        (5, all(false, true)),
        (6, all(true, false)),
        (7, all(true, true)),
        (0xfff0, None),
        (0xfff4, all(false, false)),
    ] {
        let code = load(RX, P, AT, P, P);
        let part = load(SegmentFlags(flags), P, AT + P, P, P);
        let file = program(AT, &[code, part], 1);
        let program = parse(&file, OURS).ok().unwrap();
        let last = program.parts().last().unwrap();
        assert_eq!(last.rights, rights, "{flags}");
    }
}

/// What real Linux does with the same files. Each is a whole program that ends with 7.
/// Linux says the same: `an_interpreter_is_named_as_on_linux` in `tests/stack.rs`.
#[test]
fn the_first_interpreter_counts() {
    let named = |offset, len| Segment {
        kind: SegmentKind::INTERPRETER,
        ..load(SegmentFlags::READ, offset, 0, len, len)
    };
    let segments = [load(RX, P, AT + P, P, P), named(P, 9), named(P + 16, 5)];
    let file = program(AT + P, &segments, 1);
    let program = parse(&file, OURS).ok().expect("a good one");
    let there = program.interpreter().expect("no mistake");
    let there = there.map(|there| (there.from().0, there.len()));
    assert_eq!(there, Some((P, 9)), "where the name is");
}
/// Linux says the same: `a_first_line_is_read_as_on_linux` in `tests/stack.rs`. It looks at 256 bytes, and the last one can only end a
/// name.
#[test]
fn a_name_that_was_cut_off_runs_nothing() {
    let line = |letters: usize, end: &[u8]| [b"#!", &vec![b'x'; letters][..], end].concat();
    for (letters, runs) in [(252, true), (253, true), (254, false), (300, false)] {
        let file = line(letters, b" and more, up to the end of the line\n");
        let name = Script::read(&file).map(|script| script.map(|script| script.interpreter.len()));
        let want = if runs {
            Ok(Some(letters))
        } else {
            Err(Errno::ENOEXEC)
        };
        assert_eq!(name, want, "{letters} letters");
    }
}
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use carrick_wire::Writer;
    use std::os::unix::process::ExitStatusExt;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Linux {
        Runs,
        /// SIGSEGV or SIGBUS has ended it. Nobody can see whether it had started: Linux finds many mistakes only when the old
        /// program has gone, and ends the new one so.
        Dies,
        /// Linux refuses it, or it dies.
        Fails,
        Varies,
    }
    use Linux::{Dies, Fails, Runs, Varies};

    const R: SegmentFlags = SegmentFlags::READ;
    const RW: SegmentFlags = SegmentFlags(6);
    fn other(kind: SegmentKind) -> Segment {
        Segment {
            kind,
            ..load(R, 0, 0, 0, 0)
        }
    }

    fn ask(file: &[u8]) -> Linux {
        match run(file, &[c"p"], &[]) {
            Ok((ended, _)) if ended.code() == Some(7) => Runs,
            Ok((ended, _)) if matches!(ended.signal(), Some(libc::SIGSEGV | libc::SIGBUS)) => Dies,
            Ok(_) => Fails,
            // What Linux says of a file that it won't run, execve(2). The others are for a file that names an interpreter
            // behind its own end, or one that isn't there. Any other error isn't about the file.
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENOEXEC | libc::EIO | libc::EINVAL | libc::ENOENT)
                ) =>
            {
                Fails
            }
            Err(e) => panic!("Linux starts no process: {e}"),
        }
    }
    /// What Linux does with a program at an address to which a null pointer may point. Root may use them all,
    /// and for others the first one is a setting.
    fn so_low(at: u64) -> Linux {
        let how = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE;
        // SAFETY: it takes no place that something has, and goes away again.
        let may = unsafe {
            let at = libc::mmap(at as *mut _, PAGE, libc::PROT_NONE, how, -1, 0);
            at != libc::MAP_FAILED && libc::munmap(at, PAGE) == 0
        };
        if may { Runs } else { Fails }
    }

    #[test]
    fn a_program_runs_here_if_it_runs_on_linux() {
        let good = load(RX, P, AT, P, P);
        let one = |s: Segment, entry: u64| program(entry, &[s], 1);
        let with = |s: Segment| program(AT, &[good, s], 2);
        let aligned = |align: u64| Segment { align, ..good };
        // Their headers take up two pages.
        let many = |n: u64| {
            let part = |i| load(RX, 2 * P, AT + i * P, P, P);
            program(AT, &(0..n).map(part).collect::<Vec<_>>(), 1)
        };
        let crowd = |n: usize| {
            let mut all = vec![other(SegmentKind::NOTE); n];
            let first = (HEADER + n * SEGMENT).next_multiple_of(PAGE);
            all[n - 1] = load(RX, first as u64, AT, P, P);
            program(AT, &all, 1)
        };
        let kind = |kind: FileKind| {
            let header = FileHeader {
                kind,
                ..header(AT, 1)
            };
            file(&header, &[good], &code())
        };
        let part_of_movable = |part: Segment| {
            let header = FileHeader {
                kind: FileKind::MOVABLE,
                ..header(part.address.0, 1)
            };
            file(&header, &[part], &code())
        };
        let movable = |at: u64| part_of_movable(load(RX, P, at, P, P));
        let aligned_anywhere = |align: u64| {
            part_of_movable(Segment {
                align,
                ..load(RX, P, 0, P, P)
            })
        };
        let empty_part_wants = |align: u64| {
            let header = FileHeader {
                kind: FileKind::MOVABLE,
                ..header(AT, 2)
            };
            let empty = Segment {
                align,
                ..load(RW, 0, AT + 4 * P, 0, 0)
            };
            file(&header, &[good, empty], &code())
        };
        let named = |offset: u64| Segment {
            kind: SegmentKind::INTERPRETER,
            ..load(R, offset, 0, 16, 16)
        };
        let spoilt = |at: usize, value: u8| {
            let mut file = one(good, AT);
            file[at] = value;
            file
        };

        // What Linux does, whether we take it, and the file. `Varies` is for what depends on Linux's version,
        // or on how many bits of an address the CPU has.
        let table: Vec<(&str, Linux, bool, Vec<u8>)> = vec![
            ("one part", Runs, true, one(good, AT)),
            ("starts further in", Runs, true, one(good, AT + 0x7f0)),
            (
                "starts in a part's page, and not in the part",
                Runs,
                true,
                one(load(RX, P + 0x100, AT + 0x100, 0x100, 0x100), AT),
            ),
            (
                "writable code",
                Runs,
                true,
                one(load(SegmentFlags(7), P, AT, P, P), AT),
            ),
            (
                "begins and ends inside a page",
                Runs,
                true,
                one(load(RX, P + 0x110, AT + 0x110, 16, 16), AT + 0x110),
            ),
            (
                "zeros behind it",
                Runs,
                true,
                with(load(RW, P + 16, AT + P + 16, 16, 9 * P)),
            ),
            (
                "nothing but zeros",
                Runs,
                true,
                with(load(RW, 0, AT + P, 0, P)),
            ),
            (
                "nothing but zeros, elsewhere in its page",
                Runs,
                true,
                with(load(RW, 0x123, AT + P, 0, P)),
            ),
            (
                "nothing but zeros, behind the end of the file",
                Runs,
                true,
                with(load(RW, 1 << 40, AT + P, 0, P)),
            ),
            (
                "nothing may be done with it",
                Runs,
                true,
                with(load(SegmentFlags(0), P, AT + P, P, P)),
            ),
            (
                "a higher part first",
                Runs,
                true,
                program(AT, &[load(RW, P, AT + P, P, P), good], 1),
            ),
            // What UPX writes, for both CPUs: the same bytes twice, and more of them than the file has.
            (
                "the same bytes of the file twice",
                Runs,
                true,
                program(
                    AT + 6 * P,
                    &[
                        load(RW, 0, AT, P, 5 * P),
                        load(RX, 0, AT + 5 * P, 2 * P, 2 * P),
                    ],
                    1,
                ),
            ),
            // What GNU ld writes for a segment of a linker script that got no sections.
            ("an empty part", Runs, true, with(load(RW, 0xb0, 0, 0, 0))),
            (
                "an empty part at the last place there is",
                Runs,
                true,
                with(load(RW, 0, UserVa::END - 1, 0, 0)),
            ),
            (
                "an empty part where our user half ends",
                Varies,
                false,
                with(load(RW, 0, UserVa::END, 0, 0)),
            ),
            (
                "an empty part in the kernel's half",
                Fails,
                false,
                with(load(RW, 0, 1 << 63, 0, 0)),
            ),
            ("alignment 0", Runs, true, one(aligned(0), AT)),
            ("alignment 1", Runs, true, one(aligned(1), AT)),
            ("alignment 3", Runs, true, one(aligned(3), AT)),
            (
                "alignment 2 MiB, true only for a page",
                Runs,
                true,
                one(aligned(0x20_0000), AT),
            ),
            (
                "a table for a linker, and no interpreter",
                Runs,
                true,
                with(other(SegmentKind::DYNAMIC)),
            ),
            (
                "the lowest place there is",
                Runs,
                true,
                one(load(RX, P, 1 << 16, P, P), 1 << 16),
            ),
            ("73 parts", Runs, true, many(73)),
            ("74 parts", Varies, false, many(74)),
            ("73 segments and one part", Runs, true, crowd(73)),
            ("74 segments and one part", Varies, false, crowd(74)),
            ("1171 segments and one part", Fails, false, crowd(1171)),
            ("no headers", Fails, false, program(AT, &[], 1)),
            (
                "an interpreter without a name",
                Fails,
                false,
                with(other(SegmentKind::INTERPRETER)),
            ),
            (
                "an interpreter's name behind the end of the file",
                Fails,
                false,
                with(named(4 * P)),
            ),
            (
                "an interpreter's name where no file can have one",
                Fails,
                false,
                with(named(1 << 63)),
            ),
            ("it can go anywhere", Runs, true, kind(FileKind::MOVABLE)),
            ("it can go anywhere, and says 0", Runs, true, movable(0)),
            (
                "it can go anywhere, with alignment 2^46",
                Runs,
                true,
                aligned_anywhere(1 << 46),
            ),
            (
                "it can go anywhere, and an empty part at the last place there is",
                Varies,
                false,
                {
                    let header = FileHeader {
                        kind: FileKind::MOVABLE,
                        ..header(AT, 2)
                    };
                    let last = load(RW, 0, UserVa::END - P, 0, 0);
                    file(&header, &[good, last], &code())
                },
            ),
            (
                "it can go anywhere, and an empty part wants alignment 2^46",
                Runs,
                true,
                empty_part_wants(1 << 46),
            ),
            (
                "it can go anywhere, and an empty part wants alignment 2^63",
                Fails,
                false,
                empty_part_wants(1 << 63),
            ),
            // A CPU with more than 47 bits of them may have such a place.
            (
                "it can go anywhere, with alignment 2^47",
                Varies,
                false,
                aligned_anywhere(1 << 47),
            ),
            (
                "it can go anywhere, with alignment 2^63",
                Fails,
                false,
                aligned_anywhere(1 << 63),
            ),
            (
                "it can go anywhere, and its first part has nothing in the file",
                Varies,
                true,
                {
                    let mut file = with(good);
                    // The first part becomes this one, and the second is the code.
                    let first = load(RW, 0, AT - P, 0, P);
                    let header = FileHeader {
                        kind: FileKind::MOVABLE,
                        ..header(AT, 2)
                    };
                    let mut to = Writer::new(&mut file);
                    to.put(&header).unwrap();
                    to.put(&first).unwrap();
                    file
                },
            ),
            (
                "it can go anywhere, with an alignment that is none",
                Runs,
                true,
                aligned_anywhere(1 << 63 | 1),
            ),
            (
                "it can go anywhere, and says something just below the upper half",
                Runs,
                true,
                movable(MOVED - 2 * P),
            ),
            ("an object file", Fails, false, kind(FileKind(1))),
            ("a core dump", Fails, false, kind(FileKind(4))),
            (
                "elsewhere in its page",
                Fails,
                false,
                one(load(RX, P, AT + 0x10, 0x100, 0x100), AT + 0x10),
            ),
            (
                "elsewhere in its page, and alignment 16",
                Fails,
                false,
                one(
                    Segment {
                        align: 16,
                        ..load(RX, P, AT + 0x110, 0x100, 0x100)
                    },
                    AT + 0x110,
                ),
            ),
            (
                "more in the file than in memory",
                Fails,
                false,
                one(load(RX, P, AT, P, P / 2), AT),
            ),
            (
                "nothing in memory, but something in the file",
                Fails,
                false,
                with(load(RW, P, AT + P, 16, 0)),
            ),
            (
                "starts at the first byte behind it",
                Dies,
                true,
                one(good, AT + P),
            ),
            ("starts where nothing is", Dies, true, one(good, AT - P)),
            (
                "starts where a null pointer points",
                Dies,
                true,
                one(good, 0),
            ),
            (
                "starts in the kernel's half",
                Dies,
                false,
                one(good, 1 << 63),
            ),
            (
                "has no part",
                Dies,
                false,
                program(AT, &[other(SegmentKind::NOTE)], 1),
            ),
            (
                "starts where no code is",
                Dies,
                true,
                one(load(R, P, AT, P, P), AT),
            ),
            (
                "starts where nothing may be done",
                Dies,
                true,
                one(load(SegmentFlags(0), P, AT, P, P), AT),
            ),
            (
                "where a null pointer points",
                so_low(0),
                false,
                one(load(RX, P, 0, P, P), 0),
            ),
            (
                "where a null pointer points a little further",
                so_low(P),
                false,
                one(load(RX, P, P, P, P), P),
            ),
            (
                "the address wraps",
                Fails,
                false,
                with(load(RW, 0, u64::MAX - P + 1, 0, 2 * P)),
            ),
            (
                "the length wraps",
                Fails,
                false,
                with(load(RW, 0, AT + P, 0, u64::MAX - AT)),
            ),
            (
                "the offset wraps",
                Fails,
                false,
                with(load(RW, u64::MAX - P + 1, AT + 4 * P, 2 * P, 2 * P)),
            ),
            (
                "in the kernel's half",
                Fails,
                false,
                with(load(RW, P, 1 << 63, P, P)),
            ),
            // Linux runs these, and we don't.
            ("says that it is 32-bit", Runs, false, spoilt(4, 1)),
            ("says that it is big-endian", Runs, false, spoilt(5, 2)),
            (
                "two parts in one page",
                Runs,
                false,
                program(
                    AT,
                    &[
                        load(R, P + 0x800, AT + 0x800, 0x800, 0x800),
                        load(RX, P, AT, 0x800, 0x800),
                    ],
                    1,
                ),
            ),
            ("the same address twice", Runs, false, with(good)),
            (
                "the same address twice, the higher first",
                Runs,
                false,
                program(
                    AT,
                    &[load(RX, P + 0x800, AT + 0x800, 0x800, 0x800), good],
                    1,
                ),
            ),
            (
                "goes on behind the end of the file",
                Runs,
                false,
                one(load(RX, P, AT, 2 * P, 2 * P), AT),
            ),
            // There Linux also looks for a better place.
            (
                "it can go anywhere, but says that it's in the upper half of ours",
                Runs,
                false,
                movable(MOVED),
            ),
        ];
        let mut wrong = Vec::new();
        for (name, linux, ours, file) in &table {
            let got = look(file, OURS);
            let runs = got.as_ref().is_ok_and(Expected::runs_alone);
            if runs != *ours {
                wrong.push(format!("{name}: we say {got:?}"));
            }
            let says = ask(file);
            if ![says, Varies].contains(linux) && (*linux, says) != (Fails, Dies) {
                wrong.push(format!("{name}: Linux says {says:?}, and not {linux:?}"));
            }
        }
        assert!(
            wrong.is_empty(),
            "{} rows are wrong:\n{}",
            wrong.len(),
            wrong.join("\n")
        );
    }

    /// Ends the program with the byte that is at `at`.
    fn ends_with(at: u64) -> Vec<u8> {
        let mut page = vec![0; PAGE];
        let mut to = Writer::new(&mut page);
        #[cfg(target_arch = "aarch64")]
        {
            // movz x0, low; movk x0, high, lsl 16; ldrb w0, [x0]; mov x8, 94; svc 0
            let half = |shift: u32| (at >> shift & 0xffff) as u32;
            for word in [
                0xd280_0000 | half(0) << 5,
                0xf2a0_0000 | half(16) << 5,
                0x3940_0000,
                0xd280_0bc8,
                0xd400_0001,
            ] {
                to.put(&word).unwrap()
            }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            // movzx edi, byte [at]; mov eax, 231; syscall
            to.bytes(b"\x0f\xb6\x3c\x25").unwrap();
            to.put(&(at as u32)).unwrap();
            to.bytes(b"\xb8\xe7\x00\x00\x00\x0f\x05").unwrap();
        }
        page
    }
    /// A part is whole pages of the file. Only where the program may write, and wants more than the file has, are there zeros
    /// up to the end of the last of them. `load.rs` in `carrick-guest-linux` does the same, and its tests have these rows too.
    #[test]
    fn what_is_around_a_parts_bytes() {
        const THERE: u64 = AT + P;
        let within = |flags, memory| load(flags, 2 * P + 0x100, THERE + 0x100, 0x100, memory);
        let mut wrong = Vec::new();
        for (name, part, at, there) in [
            ("its own bytes", within(RW, 0x100), 0x1ff, b'x'),
            ("before it", within(RW, 0x100), 0xff, b'x'),
            ("before it, only read", within(R, 0x100), 0xff, b'x'),
            ("behind it", within(RW, 0x100), 0x200, b'x'),
            ("behind it, only read", within(R, 0x100), 0x200, b'x'),
            ("one zero is wanted", within(RW, 0x101), 0x200, 0),
            ("and the rest of the page", within(RW, 0x101), P - 1, 0),
            ("before those zeros", within(RW, 0x101), 0xff, b'x'),
            ("zeros are wanted, only read", within(R, 0x101), 0x200, b'x'),
            ("two pages of zeros", within(RW, 2 * P), 0x200, 0),
            ("the second of them", within(RW, 2 * P), P + 0x200, 0),
            ("the second, only read", within(R, 2 * P), P + 0x200, 0),
        ] {
            let code = load(RX, P, AT, P, P);
            let pages = [ends_with(THERE + at), vec![b'x'; PAGE]].concat();
            let file = file(&header(AT, 2), &[code, part], &pages);
            look(&file, OURS).expect(name);
            let (ended, _) = run(&file, &[c"p"], &[]).expect("Linux runs it");
            if ended.code() != Some(there.into()) {
                wrong.push(format!("{name}: {ended:?}, and not {there}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Whether it starts with [`code`] that is all there and may be run. What isn't is zero for us, and Linux may show
    /// what the file has there.
    fn has_code(program: &Expected, file: &[u8]) -> bool {
        let entry = program.entry;
        program.parts.iter().any(|part| {
            let into = entry.checked_sub(part.at).unwrap_or(u64::MAX) as usize;
            let here = file[part.bytes.clone()].get(into..);
            let runs = part.rights.is_some_and(|rights| rights.execute);
            runs && entry.is_multiple_of(16)
                && here.is_some_and(|here| here.starts_with(&code()[..12]))
        })
    }

    /// Whether its first part has nothing in the file.
    fn begins_with_nothing(file: &[u8]) -> bool {
        let elf = Elf::parse(file, OURS).ok().unwrap();
        let first = elf.segments().find(|s| s.kind == SegmentKind::LOAD);
        first.is_some_and(|s| s.file_len == 0)
    }

    /// Whatever we run, Linux runs. And whatever it runs, we do too. But for the choices that `program.rs`
    /// lists.
    #[test]
    fn a_random_program_runs_here_if_it_runs_on_linux() {
        let (mut both, mut neither, mut linux_only) = (0, 0, 0);
        let mut chance = Chance(2);
        for _ in 0..3_000 {
            let file = random(&mut chance);
            let end = file.len() as u128;
            let ours = look(&file, OURS);
            let movable = || {
                let elf = Elf::parse(&file, OURS).ok().unwrap();
                elf.header().kind == FileKind::MOVABLE
            };
            let choice = match &ours {
                Err(BadProgram::BadPart(s)) => {
                    u128::from(s.offset.0) + u128::from(s.file_len) > end
                }
                Err(BadProgram::OutOfReach(s)) => {
                    // Some CPUs have more than 47 bits of them, for both architectures.
                    let end = s.address.0.saturating_add(s.memory_len);
                    let far = (UserVa::END..1 << 56).contains(&end);
                    // Linux puts the lowest part where it likes, and we add the same to every address.
                    s.address.0 < 1 << 16 || far || movable()
                }
                Err(BadProgram::Overlaps(_) | BadProgram::TooMany) => true,
                // It doesn't look whether they are 64-bit and little-endian.
                Err(BadProgram::Elf(BadElf::NotElf64)) => file.starts_with(b"\x7fELF"),
                Err(BadProgram::Elf(_) | BadProgram::NotAProgram(_) | BadProgram::BadEntry(_))
                | Ok(_) => false,
            };
            let ends = ours.as_ref().is_ok_and(|program| has_code(program, &file));
            let runs = ours.as_ref().is_ok_and(Expected::runs_alone);
            match (runs, ask(&file)) {
                (true, Runs) => both += 1,
                // It runs, and its own code is what fails, or there is none.
                (true, Fails | Dies) if !ends => {}
                // See `program.rs`.
                (true, Fails | Dies) if movable() && begins_with_nothing(&file) => {}
                (false, Fails | Dies) => neither += 1,
                (false, Runs) if choice => linux_only += 1,
                (_, linux) => panic!("Linux says {linux:?}, and we {ours:?}"),
            }
        }
        println!("{both} run on both, {neither} on neither, {linux_only} on Linux only");
        assert!(both > 1_000 && neither > 100 && linux_only > 100);
    }
}
