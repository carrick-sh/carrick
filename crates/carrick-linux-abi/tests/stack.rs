//! What a program finds on its first stack. It's read as a program reads it, and compared with what real
//! Linux gives to the same program. So here are scripts and interpreters too: what becomes of the arguments, and who hears what.
use carrick_arch::{PAGE, UserVa};
use carrick_elf::*;
#[cfg(target_arch = "aarch64")]
use carrick_linux_abi::Aarch64 as HostCpu;
#[cfg(not(target_arch = "aarch64"))]
use carrick_linux_abi::X86_64 as HostCpu;
use carrick_linux_abi::{AuxKey, Cpu, CpuCan, Ends, FirstStack, Told, Word};
#[cfg(target_os = "linux")]
use carrick_linux_abi::{Errno, Script, ThreadName, path_of_interpreter};
use carrick_wire::{Cursor, Racy};
use std::{
    collections::BTreeMap,
    ffi::{CStr, CString},
};

mod build;
use build::*;

const PLATFORM: &CStr = if cfg!(target_arch = "aarch64") {
    c"aarch64"
} else {
    c"x86_64"
};
/// Where a program without a stack of its own keeps its `sp`, and where it began. See [`dumps`].
const NOTE: u64 = 0x50_0000;

/// A stack, from `sp` to its end.
struct Stack {
    sp: u64,
    bytes: Vec<u8>,
}
/// What a program can read there.
#[derive(Debug, PartialEq, Eq)]
struct Found {
    args: Vec<CString>,
    env: Vec<CString>,
    /// By the key's number.
    aux: BTreeMap<u64, u64>,
}
impl Stack {
    fn from(&self, at: u64) -> Cursor<'_> {
        let into = at.checked_sub(self.sp).expect("it points below the stack");
        Cursor::starting(&self.bytes, into as usize).expect("it points behind the stack")
    }
    fn text(&self, at: u64) -> CString {
        self.from(at).text().expect("it ends").to_owned()
    }
    /// Follows every pointer, and wants the strings to lie end to end in this order, because some programs
    /// write a new title over all of them. The path is the last, and behind it there are 8 zeros up to the end of a page.
    fn read(&self) -> Found {
        let mut at = self.from(self.sp);
        let count: u64 = at.take().unwrap();
        let mut next = None;
        let mut list = |at: &mut Cursor<'_>| {
            let mut all = Vec::new();
            loop {
                let there: u64 = at.take().unwrap();
                if there == 0 {
                    return all;
                }
                let text = self.text(there);
                assert_eq!(there, *next.get_or_insert(there), "a gap between strings");
                next = Some(there + text.as_bytes_with_nul().len() as u64);
                all.push(text);
            }
        };
        let (args, env) = (list(&mut at), list(&mut at));
        assert_eq!(args.len() as u64, count);
        let mut aux = BTreeMap::new();
        loop {
            // An `Aux`, but nobody else ever wants to know its number.
            let (key, value): (AuxKey, u64) = (at.take().unwrap(), at.take().unwrap());
            if key == AuxKey::NULL {
                let path = aux[&AuxKey::EXECFN.0];
                assert_eq!(path, next.unwrap_or(path), "a gap before the path");
                let mut behind = self.from(path);
                behind.text().expect("it ends");
                assert_eq!(behind.rest(), [0; 8], "behind the path");
                let end = self.sp + self.bytes.len() as u64;
                assert_eq!(end % P, 0, "something is above it");
                return Found { args, env, aux };
            }
            assert_eq!(aux.insert(key.0, value), None, "{key:?} is there twice");
        }
    }
}

/// A program's memory, and where the strings come from.
struct Memory<'a> {
    strings: &'a [u8],
    /// No more than so many at once.
    pieces: usize,
    sp: u64,
    /// `None` if nobody has written there yet.
    bytes: Vec<Option<u8>>,
}
impl Ends for Memory<'_> {
    type Error = ();
    fn next(&mut self, into: &mut [u8]) -> Result<usize, ()> {
        let n = into.len().min(self.pieces).min(self.strings.len());
        let (now, later) = self.strings.split_at(n);
        into[..n].copy_from_slice(now);
        self.strings = later;
        Ok(n)
    }
    fn put(&mut self, to: UserVa, piece: &Racy<'_>) -> Result<(), ()> {
        let mut bytes = vec![0; piece.len()];
        piece.copy_to(&mut bytes);
        let from = to.get().checked_sub(self.sp).expect("below the stack") as usize;
        let there = self.bytes.get_mut(from..from + bytes.len());
        for (there, byte) in there.expect("behind the stack").iter_mut().zip(bytes) {
            assert_eq!(there.replace(byte), None, "it's written twice");
        }
        Ok(())
    }
}
const PATH: &CStr = c"/bin/a path";
const RANDOM: [u8; 16] = *b"sixteen of these";
/// The stack that we make for a CPU that `can` do this, if `strings` come where `told` was said.
fn made(file: &[u8], told: Told, strings: &[u8], pieces: usize, can: CpuCan) -> Stack {
    made_with(Word::ZERO, file, told, strings, pieces, can)
}
/// The same for a program whose interpreter is so far from where its file says.
fn made_with(
    base: Word,
    file: &[u8],
    told: Told,
    strings: &[u8],
    pieces: usize,
    can: CpuCan,
) -> Stack {
    let program = parse(file, OURS).ok().unwrap();
    let min_sig_stack = Word::from(HostCpu::LONGEST_FRAME as u64);
    let first =
        FirstStack::new(told, PATH, &program, PLATFORM, can, min_sig_stack, RANDOM).unwrap();
    // It ends where a page does.
    let sp = 0x7000_0000 - first.len() as u64;
    let mut memory = Memory {
        strings,
        pieces,
        sp,
        bytes: vec![None; first.len()],
    };
    let at = UserVa::new(sp).unwrap();
    assert_eq!(first.write(at, base, &mut memory), Ok(()));
    let bytes: Option<Vec<u8>> = memory.bytes.into_iter().collect();
    let bytes = bytes.expect("some of it is never written");
    Stack { sp, bytes }
}
/// The stack that we make for a CPU that `can` do this.
fn ours(file: &[u8], args: &[&CStr], env: &[&CStr], can: CpuCan) -> Stack {
    let strings = args.iter().chain(env);
    let strings: Vec<u8> = strings
        .flat_map(|text| text.to_bytes_with_nul())
        .copied()
        .collect();
    let told = Told {
        args: args.len(),
        env: env.len(),
        bytes: strings.len(),
    };
    let stack = made(file, told, &strings, usize::MAX, can);
    for pieces in [1, 100] {
        let same = made(file, told, &strings, pieces, can);
        assert!(same.bytes == stack.bytes, "in pieces of {pieces}");
    }
    stack
}

/// A program that writes its `sp` and where its first instruction is, and then everything from `sp` on, up to the end of each
/// page, until Linux finds nothing to write. It runs anywhere, if somebody has the page at [`NOTE`]. Asked for more than there can be, Linux writes nothing at all if the stack is close
/// to the end of the user half, and one in a thousand is.
fn dumps() -> Vec<u8> {
    #[cfg(target_arch = "aarch64")]
    // adr x2, .; mov x1, NOTE; str x2, [x1, 8]; mov x2, sp; str x2, [x1]; mov x0, 1; mov x2, 16; mov x8, 64; svc 0;
    // mov x1, sp;
    // 2: mov x0, 1; orr x2, x1, -4096; neg x2, x2; mov x8, 64; svc 0; add x1, x1, x0; cmp x0, 0; b.gt 2b;
    // mov x0, 0; mov x8, 94; svc 0
    let code = b"\x02\x00\x00\x10\x01\x0a\xa0\xd2\x22\x04\x00\xf9\
        \xe2\x03\x00\x91\x22\x00\x00\xf9\x20\x00\x80\xd2\
        \x02\x02\x80\xd2\x08\x08\x80\xd2\x01\x00\x00\xd4\xe1\x03\x00\x91\
        \x20\x00\x80\xd2\x22\xcc\x74\xb2\xe2\x03\x02\xcb\x08\x08\x80\xd2\x01\x00\x00\xd4\
        \x21\x00\x00\x8b\x1f\x00\x00\xf1\x2c\xff\xff\x54\
        \x00\x00\x80\xd2\xc8\x0b\x80\xd2\x01\x00\x00\xd4";
    #[cfg(not(target_arch = "aarch64"))]
    // lea rax, [rip - 7]; mov [NOTE + 8], rax; mov [NOTE], rsp; mov edi, 1; mov esi, NOTE; mov edx, 16; mov eax, 1;
    // syscall; mov rsi, rsp;
    // 2: mov edi, 1; mov edx, esi; or edx, -4096; neg edx; mov eax, 1; syscall; add rsi, rax; test rax, rax;
    // jg 2b; xor edi, edi; mov eax, 231; syscall
    let code = b"\x48\x8d\x05\xf9\xff\xff\xff\x48\x89\x04\x25\x08\x00\x50\x00\
        \x48\x89\x24\x25\x00\x00\x50\x00\xbf\x01\x00\x00\x00\xbe\x00\x00\x50\x00\
        \xba\x10\x00\x00\x00\xb8\x01\x00\x00\x00\x0f\x05\x48\x89\xe6\
        \xbf\x01\x00\x00\x00\x89\xf2\x81\xca\x00\xf0\xff\xff\xf7\xda\xb8\x01\x00\x00\x00\x0f\x05\
        \x48\x01\xc6\x48\x85\xc0\x7f\xe2\
        \x31\xff\xb8\xe7\x00\x00\x00\x0f\x05";
    let mut page = code.to_vec();
    page.resize(PAGE, 0);
    page
}
/// The program that [`dumps`]. Its headers begin in page `first` of the file, 0 or 2, and `more` says where
/// they are in memory.
fn dumper(first: u64, more: &[Segment]) -> Vec<u8> {
    let own = [
        load(RX, P, AT + P, P, P),
        load(SegmentFlags(6), 0, NOTE, 0, P),
    ];
    let segments = [&own, more].concat();
    let mut header = header(AT + P, segments.len());
    header.segments.0 += first * P;
    let mut file = file(&header, &segments, &dumps());
    // The table is on both pages.
    file.extend_from_within(..PAGE);
    file
}
/// Whatever the strings are, a program can read them, and the rest is where its own keys say.
#[test]
fn a_program_can_read_its_first_stack() {
    let texts: Vec<CString> = (0..40)
        .map(|n| CString::new(vec![b'a' + n as u8 % 26; n * n % 37]).unwrap())
        .collect();
    let file = dumper(0, &[load(SegmentFlags::READ, 0, AT, P, P)]);
    for args in 0..20 {
        for env in 0..20 {
            let args: Vec<&CStr> = texts[..args].iter().map(|t| &**t).collect();
            let env: Vec<&CStr> = texts[20..20 + env].iter().map(|t| &**t).collect();
            let says = [(2, 0x1234_5678_9abc), (3, 0)];
            let says = says.map(|(n, can)| env.len().is_multiple_of(n).then_some(can));
            let [first, second] = says.map(|can| can.map(Word::from));
            let can = CpuCan { first, second };
            let stack = ours(&file, &args, &env, can);
            assert_eq!(stack.bytes.len() % 16, 0);
            let found = stack.read();
            let empty = [c""];
            let args = if args.is_empty() { &empty } else { &args[..] };
            assert!(found.args.iter().map(|t| &**t).eq(args.iter().copied()));
            assert!(found.env.iter().map(|t| &**t).eq(env.iter().copied()));
            let aux = |key: AuxKey| found.aux[&key.0];
            assert_eq!(stack.from(aux(AuxKey::RANDOM)).bytes(16), Some(&RANDOM[..]));
            assert_eq!(&*stack.text(aux(AuxKey::PLATFORM)), PLATFORM);
            assert_eq!(&*stack.text(aux(AuxKey::EXECFN)), PATH);
            let headers = AT + HEADER as u64;
            assert_eq!(aux(AuxKey::PHDR), headers, "where its headers are");
            assert_eq!(
                aux(AuxKey::MINSIGSTKSZ),
                HostCpu::LONGEST_FRAME as u64,
                "minimum signal stack size"
            );
            let can = [AuxKey::HWCAP, AuxKey::HWCAP2].map(|key| found.aux.get(&key.0).copied());
            assert_eq!(can, says);
        }
    }
}
/// A program that calls `execve` can change its strings after they have been counted. Whatever comes then, and however much
/// of it: nothing is written anywhere else or twice, or left as it was, and each pointer leads to a string that ends.
/// [`Stack::from`] and [`Memory`] look for all that.
#[test]
fn strings_that_change_meanwhile_do_no_harm() {
    let file = dumper(0, &[]);
    let three = |n: usize| (0..6).map(move |i| [0, b'a', b'b'][n / 3usize.pow(i) % 3]);
    let changed = (0..3usize.pow(6)).map(three);
    for strings in changed {
        let strings: Vec<u8> = strings.collect();
        for (args, env) in (0..16).map(|n| (n / 4, n % 4)) {
            for bytes in args + env..=9 {
                let told = Told { args, env, bytes };
                if args + env == 0 && bytes > 0 {
                    continue; // No string has a byte.
                }
                let first = env.is_multiple_of(2).then_some(Word::from(1u64));
                let can = CpuCan {
                    first,
                    second: None,
                };
                let stack = made(&file, told, &strings, 4, can);
                let mut at = stack.from(stack.sp);
                let count: u64 = at.take().unwrap();
                assert_eq!(count, args.max(1) as u64);
                for n in [args.max(1), env] {
                    for _ in 0..n {
                        let there: u64 = at.take().unwrap();
                        assert_ne!(there, 0, "{told:?} of {strings:?}");
                        stack.text(there);
                    }
                    assert_eq!(at.take::<u64>(), Some(0), "{told:?} of {strings:?}");
                }
            }
        }
    }
}

/// From these it works out how far it was moved, and then it changes the addresses in its own memory.
#[test]
fn a_moved_program_hears_where_it_is() {
    let whole = load(RX, 0, 0, 2 * P, 2 * P);
    let mut header = header(P, 1);
    let mut look = |kind| {
        header.kind = kind;
        let file = file(&header, &[whole], &dumps());
        let program = parse(&file, OURS).map(|program| program.entry.get());
        let entry = program.ok()?;
        let aux = ours(&file, &[], &[], CpuCan::default()).read().aux;
        assert_eq!(aux[&AuxKey::ENTRY.0], entry, "its first instruction");
        let headers = entry - P + HEADER as u64;
        assert_eq!(aux[&AuxKey::PHDR.0], headers, "its headers");
        // That's for an interpreter, and it has none.
        assert_eq!(aux[&AuxKey::BASE.0], 0);
        Some(entry - P)
    };
    assert_eq!(look(FileKind::MOVABLE), Some(1 << 46));
    assert_eq!(look(FileKind::FIXED), None, "it would be at 0");
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use carrick_wire::bytes_of;
    use std::{
        env, fs,
        io::{self, Write},
        os::{
            fd::AsRawFd,
            unix::{ffi::OsStrExt, fs::symlink, process::ExitStatusExt},
        },
        path::Path,
        process,
    };

    fn on_linux(file: &[u8], args: &[&CStr], env: &[&CStr]) -> Stack {
        starts(file, args, env).expect("Linux starts it").1
    }
    /// Where the first instruction was, and then the stack.
    fn starts(file: &[u8], args: &[&CStr], env: &[&CStr]) -> io::Result<(u64, Stack)> {
        let (ended, wrote) = run(file, args, env)?;
        assert!(ended.success(), "{ended}");
        let mut at = Cursor::new(&wrote);
        let sp = at.take().expect("it writes its sp first");
        let began = at.take().expect("and then where it began");
        let bytes = at.rest().to_vec();
        Ok((began, Stack { sp, bytes }))
    }

    /// Programs whose headers are in memory once, twice, in part or not at all.
    fn dumpers() -> Vec<(&'static str, Vec<u8>)> {
        let headers = |offset, at, len| load(SegmentFlags::READ, offset, at, len, P);
        let (early, late) = (headers(0, AT, P), headers(2 * P, AT, P));
        let low = headers(0, AT - 4 * P, P);
        vec![
            ("in one part", dumper(0, &[early])),
            ("nowhere", dumper(0, &[])),
            ("in two parts, the lower one last", dumper(0, &[early, low])),
            ("the first of them only", dumper(0, &[headers(0, AT, 0x60)])),
            (
                "where the file has none",
                dumper(0, &[headers(0, AT, 0x40)]),
            ),
            ("further back in the file", dumper(2, &[late])),
            ("in a copy that nobody named", dumper(0, &[late])),
        ]
    }
    /// What Linux says and we don't: see [`FirstStack`]. A Linux may leave some of them out too, but if it says
    /// anything else, the test fails.
    const LEFT_OUT: &[(u64, &str)] = &[
        #[cfg(target_arch = "x86_64")]
        (26, "AT_HWCAP2"),
        (27, "AT_RSEQ_FEATURE_SIZE"),
        (28, "AT_RSEQ_ALIGN"),
        (29, "AT_HWCAP3"),
        (30, "AT_HWCAP4"),
        (33, "AT_SYSINFO_EHDR"),
    ];
    /// What the kernel tells our programs.
    fn this_cpu_can() -> CpuCan {
        #[cfg(target_arch = "x86_64")]
        return CpuCan {
            first: Some(u64::from(std::arch::x86_64::__cpuid(1).edx).into()),
            second: None,
        };
        #[cfg(not(target_arch = "x86_64"))]
        carrick_linux_abi::arm64_can()
    }
    /// The same program, with the same strings, finds the same.
    fn compare(name: &str, file: &[u8], args: &[&CStr], env: &[&CStr]) {
        let real = on_linux(file, args, env);
        let ours = ours(file, args, env, this_cpu_can());
        assert_eq!([real.sp % 16, ours.sp % 16], [0, 0], "{name}");
        let (linux, we) = (real.read(), ours.read());
        assert_eq!((&we.args, &we.env), (&linux.args, &linux.env), "{name}");
        for (&key, &value) in &we.aux {
            let theirs = *linux.aux.get(&key).expect("Linux has it too");
            match AuxKey(key) {
                AuxKey::RANDOM => assert!(real.from(theirs).bytes(16).is_some()),
                AuxKey::PLATFORM => assert_eq!(ours.text(value), real.text(theirs)),
                AuxKey::EXECFN => {
                    assert_eq!(&*ours.text(value), PATH);
                    // As `run` has written it. A file without a name has a path all the same.
                    let theirs = real.text(theirs);
                    assert!(
                        theirs.as_bytes().starts_with(b"/proc/self/fd/"),
                        "{theirs:?}"
                    )
                }
                // On Linux it's whoever runs this test, and here it's root.
                AuxKey::UID | AuxKey::EUID | AuxKey::GID | AuxKey::EGID => assert_eq!(value, 0),
                // On arm64 it's the same on every host, and this one may have more. `tests/arm64_cpu.rs` has the bits.
                key @ (AuxKey::HWCAP | AuxKey::HWCAP2) if cfg!(target_arch = "aarch64") => {
                    assert_eq!(value & !theirs, 0, "{name}: {key:?} is {theirs:#x}")
                }
                // Carrick exposes a fixed vector feature set (x87/SSE/AVX on x86-64, FPSIMD on arm64), while the host
                // Linux may have AVX-512 or SVE and report a larger AT_MINSIGSTKSZ.
                AuxKey::MINSIGSTKSZ => {
                    assert!(
                        value.is_multiple_of(16) && value <= theirs,
                        "{name}: AT_MINSIGSTKSZ {value} vs Linux {theirs}"
                    )
                }
                key => assert_eq!(value, theirs, "{name}: {key:?}"),
            }
        }
        for (key, _) in LEFT_OUT {
            assert!(!we.aux.contains_key(key), "{key} isn't left out any more");
        }
        let named = |key: &u64| LEFT_OUT.iter().any(|(left, _)| left == key);
        let mut missing = linux.aux.keys().filter(|key| !we.aux.contains_key(key));
        assert_eq!(missing.find(|key| !named(key)), None, "nobody named it");
    }
    #[test]
    fn a_program_finds_what_linux_gives_it() {
        for (name, file) in dumpers() {
            compare(name, &file, &[c"program", c"one"], &[c"A=1"]);
        }
        let (_, file) = dumpers().remove(0);
        let long = CString::new(vec![b'x'; 100_000]).unwrap();
        let many = vec![c"many"; 5_000];
        let some: [&[&CStr]; 8] = [
            &[],
            &[c""],
            &[c"p"],
            &[c"", c""],
            &[c"p", c"", c"three"],
            &[c"p", c"2", c"3", c"4"],
            &[c"p", &long],
            &many,
        ];
        for args in some {
            for env in some {
                compare("in one part", &file, args, env);
            }
        }
    }

    /// Linux takes no string that is longer than 32 pages with its zero, execve(2). That is a rule for a
    /// program that starts another one. A launch comes from outside, and may have a longer one.
    #[test]
    fn a_launch_may_have_a_longer_string_than_execve() {
        let (_, file) = dumpers().remove(0);
        let long = |len| CString::new(vec![b'x'; len]).unwrap();
        let most = 32 * PAGE - 1;
        compare("the longest", &file, &[c"p", &long(most)], &[]);
        let one_more = long(most + 1);
        let linux = run(&file, &[c"p", &one_more], &[]);
        assert_eq!(linux.unwrap_err().raw_os_error(), Some(libc::E2BIG));
        let can = CpuCan::default();
        let found = ours(&file, &[c"p", &one_more], &[], can).read();
        assert_eq!(found.args, [c"p", &one_more]);
    }

    /// Whether a program may run what is on its stack. It jumps to the first byte there, and that is no
    /// instruction. So it ends in one way if it may, and in another if it may not.
    #[test]
    fn a_stack_runs_only_if_the_file_says_so() {
        // mov x0, sp; br x0. The first 4 bytes there are how many arguments there are.
        #[cfg(target_arch = "aarch64")]
        let code = b"\xe0\x03\x00\x91\x00\x00\x1f\xd6";
        // push 0x0b0f; jmp rsp. That is `ud2`.
        #[cfg(not(target_arch = "aarch64"))]
        let code = b"\x68\x0f\x0b\x00\x00\xff\xe4";
        let mut page = code.to_vec();
        page.resize(PAGE, 0);
        let stack = |flags| Segment {
            kind: SegmentKind(0x6474_e551),
            ..load(SegmentFlags(flags), 0, 0, 0, 0)
        };
        for (says, runs) in [
            (&[] as &[u32], false),
            (&[0], false),
            (&[6], false),
            (&[7], true),
            (&[1], true),
            (&[6, 7], true),
            (&[7, 6], false),
        ] {
            let mut segments = vec![load(RX, P, AT, P, P)];
            segments.extend(says.iter().map(|&flags| stack(flags)));
            let file = file(&header(AT, segments.len()), &segments, &page);
            let (ended, _) = run(&file, &[c"p"], &[]).expect("Linux starts it");
            let linux = match ended.signal() {
                Some(libc::SIGILL) => true,
                Some(libc::SIGSEGV) => false,
                _ => panic!("{ended}, with {says:?}"),
            };
            assert_eq!(linux, runs, "Linux, with {says:?}");
            let program = parse(&file, OURS).ok().unwrap();
            assert!(program.stack().write);
            assert_eq!(program.stack().execute, runs, "we, with {says:?}");
        }
    }

    /// A program that wants these interpreters, one behind the other. Each is as long as it is here, with a zero or without.
    fn wants(interpreters: &[&[u8]]) -> Vec<u8> {
        let mut file = dumper(0, &wanted(interpreters));
        interpreters.iter().for_each(|path| file.extend(*path));
        file
    }
    /// [`dumper`] has a page of headers, and its code twice.
    fn wanted(interpreters: &[&[u8]]) -> Vec<Segment> {
        let mut at = 3 * P;
        let mut one = |len: u64| {
            let from = at;
            at += len;
            Segment {
                kind: SegmentKind::INTERPRETER,
                ..load(SegmentFlags::READ, from, 0, len, len)
            }
        };
        interpreters
            .iter()
            .map(|path| one(path.len() as u64))
            .collect()
    }
    /// A file that ends with this code.
    fn ends(code: u8) -> Vec<u8> {
        #[cfg(target_arch = "aarch64")]
        // mov x0, code; mov x8, 94; svc 0
        let bytes = [
            &[code << 5, code >> 3, 0x80, 0xd2][..],
            b"\xc8\x0b\x80\xd2\x01\x00\x00\xd4",
        ];
        #[cfg(not(target_arch = "aarch64"))]
        // mov edi, code; mov eax, 231; syscall
        let bytes = [
            &[0xbf, code][..],
            b"\x00\x00\x00\xb8\xe7\x00\x00\x00\x0f\x05",
        ];
        let mut page = bytes.concat();
        page.resize(PAGE, 0);
        let at = 0x60_0000;
        file(&header(at, 1), &[load(RX, P, at, P, P)], &page)
    }
    /// What we say of the interpreter that a file names.
    fn named(file: &[u8]) -> Result<Vec<u8>, Errno> {
        let program = parse(file, OURS).ok().unwrap();
        let there = program.interpreter()?.expect("it names one");
        let from = there.from().0 as usize;
        path_of_interpreter(&file[from..][..there.len() as usize]).map(<[u8]>::to_vec)
    }
    /// Whoever made an image wrote these, so there may be anything.
    #[test]
    fn an_interpreter_is_named_as_on_linux() {
        let files = [ends(8), ends(9)].map(|bytes| nameless(&bytes));
        let paths = files.each_ref().map(path_of);
        let [eight, nine] = paths.each_ref().map(|path| path.as_bytes_with_nul());
        let no_zero = &nine[..nine.len() - 1];
        let slashes = |len: usize| [vec![b'/'; len - nine.len()], nine.to_vec()].concat();
        let anywhere = |offset, len| {
            let named = Segment {
                kind: SegmentKind::INTERPRETER,
                ..load(SegmentFlags::READ, offset, 0, len, len)
            };
            dumper(0, &[named])
        };
        let mut wrong = Vec::new();
        for (name, file, linux) in [
            ("a good one", wants(&[nine]), Ok(9)),
            ("no zero", wants(&[no_zero]), Err(libc::ENOEXEC)),
            ("no byte", wants(&[b""]), Err(libc::ENOEXEC)),
            ("a zero", wants(&[b"\0"]), Err(libc::ENOEXEC)),
            ("a letter", wants(&[b"x"]), Err(libc::ENOEXEC)),
            // That is the folder where the caller is.
            ("two zeros", wants(&[b"\0\0"]), Err(libc::EACCES)),
            ("a zero in it", wants(&[&[nine, b"x\0"].concat()]), Ok(9)),
            (
                "a zero in it, and none behind",
                wants(&[&[nine, b"x"].concat()]),
                Err(libc::ENOEXEC),
            ),
            ("4096 bytes", wants(&[&slashes(4096)]), Ok(9)),
            ("4097 bytes", wants(&[&slashes(4097)]), Err(libc::ENOEXEC)),
            (
                "it isn't there",
                wants(&[b"/there is/nothing\0"]),
                Err(libc::ENOENT),
            ),
            ("two", wants(&[nine, eight]), Ok(9)),
            ("two the other way round", wants(&[eight, nine]), Ok(8)),
            ("the second has no zero", wants(&[nine, no_zero]), Ok(9)),
            (
                "the first has no zero",
                wants(&[no_zero, nine]),
                Err(libc::ENOEXEC),
            ),
            (
                "the first isn't there",
                wants(&[b"/there is/nothing\0", nine]),
                Err(libc::ENOENT),
            ),
            ("behind the end", anywhere(9 * P, 9), Err(libc::EIO)),
            (
                "half behind the end",
                anywhere(3 * P - 4, 9),
                Err(libc::EIO),
            ),
            ("at 2^63", anywhere(1 << 63, 9), Err(libc::EINVAL)),
            (
                "around the end of all numbers",
                anywhere(u64::MAX - 3, 9),
                Err(libc::EINVAL),
            ),
            (
                "too long, and behind the end",
                anywhere(9 * P, 2 * P),
                Err(libc::ENOEXEC),
            ),
            (
                "too long, at 2^63",
                anywhere(1 << 63, 2 * P),
                Err(libc::ENOEXEC),
            ),
        ] {
            let real = run(&file, &[c"p"], &[]);
            let real = real.map(|(ended, _)| ended.code().unwrap_or(-1));
            let real = real.map_err(|why| why.raw_os_error().unwrap());
            if real != linux {
                wrong.push(format!("{name}: Linux says {real:?}"))
            }
            let ours = named(&file);
            let fits = match (&ours, linux) {
                (Ok(path), Ok(code)) => path.ends_with(no_zero) == (code == 9),
                (Ok(path), Err(why)) => {
                    let empty = path.is_empty() && why == libc::EACCES;
                    empty || path == b"/there is/nothing" && why == libc::ENOENT
                }
                (Err(why), Err(libc::ENOEXEC)) => *why == Errno::ENOEXEC,
                (Err(why), Err(libc::EIO)) => *why == Errno::EIO,
                (Err(why), Err(libc::EINVAL)) => *why == Errno::EINVAL,
                (Err(_), _) => false,
            };
            if !fits {
                wrong.push(format!("{name}: we say {ours:?}"))
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Whoever looks for one needs the right to run it. And what isn't a program for this CPU is one of two errors: which, goes
    /// by whether it is at least as long as an ELF file's header.
    #[test]
    fn what_an_interpreter_may_be() {
        let good = ends(9);
        let mut other_cpu = good.clone();
        other_cpu[18] ^= 1;
        let long_script = [&b"#!/there is/nothing\n"[..], &[b'#'; 100]].concat();
        let of = |file: &std::fs::File| wants(&[path_of(file).as_bytes_with_nul()]);
        let nobodys = |bytes: &[u8]| {
            let file = nameless(bytes);
            // SAFETY: our own file.
            assert_eq!(unsafe { libc::fchmod(file.as_raw_fd(), 0o644) }, 0);
            file
        };
        // Its own interpreter isn't there, and nobody looks for that.
        let dynamic = {
            let at = 0x60_0000;
            let name = b"/there is/nothing\0";
            let mut file = ends(9);
            file.extend(name);
            let named = Segment {
                kind: SegmentKind::INTERPRETER,
                ..load(
                    SegmentFlags::READ,
                    2 * P,
                    0,
                    name.len() as u64,
                    name.len() as u64,
                )
            };
            let mut to = carrick_wire::Writer::new(&mut file);
            to.put(&header(at, 2)).unwrap();
            to.put(&load(RX, P, at, P, P)).unwrap();
            to.put(&named).unwrap();
            file
        };
        // Its head, which nobody may execute, and then a page of code. Its first step is `entry` behind its beginning.
        let starts = |kind, at: u64, entry: u64| {
            let parts = [
                load(SegmentFlags::READ, 0, at, P, P),
                load(RX, P, at + P, P, P),
            ];
            let header = FileHeader {
                kind,
                ..header(at + entry, parts.len())
            };
            nameless(&file(&header, &parts, &good[PAGE..]))
        };
        let (fixed, movable) = (FileKind::FIXED, FileKind::MOVABLE);
        const DIES: Result<i32, i32> = Ok(-libc::SIGSEGV);
        let mut wrong = Vec::new();
        for (name, interpreter, linux) in [
            ("a good one", nameless(&good), Ok(9)),
            ("one in two parts", starts(fixed, 0x60_0000, P), Ok(9)),
            ("one that goes anywhere", starts(movable, 0, P), Ok(9)),
            (
                "one that starts at its head",
                starts(fixed, 0x60_0000, 0),
                DIES,
            ),
            (
                "the same, and it goes anywhere",
                starts(movable, 0, 0),
                DIES,
            ),
            (
                "one that starts behind its code",
                starts(fixed, 0x60_0000, 2 * P),
                DIES,
            ),
            // Carrick doesn't start this one: `docs/linux.md`.
            (
                "one that starts far outside itself",
                starts(movable, 0, 1 << 30),
                DIES,
            ),
            ("one that wants another", nameless(&dynamic), Ok(9)),
            ("one that nobody may run", nobodys(&good), Err(libc::EACCES)),
            (
                "nothing that nobody may run",
                nobodys(b""),
                Err(libc::EACCES),
            ),
            ("nothing", nameless(b""), Err(libc::EIO)),
            ("63 bytes", nameless(&good[..63]), Err(libc::EIO)),
            (
                "64 bytes of text",
                nameless(&[b'x'; 64]),
                Err(libc::ELIBBAD),
            ),
            (
                "a script",
                nameless(b"#!/there is/nothing\n"),
                Err(libc::EIO),
            ),
            ("a long script", nameless(&long_script), Err(libc::ELIBBAD)),
            (
                "one for another CPU",
                nameless(&other_cpu),
                Err(libc::ELIBBAD),
            ),
        ] {
            let real = run(&of(&interpreter), &[c"p"], &[]);
            let real = real.map(|(ended, _)| ended.code().or(ended.signal().map(|its| -its)));
            let real = real.map(|end| end.expect("it has ended"));
            let real = real.map_err(|why| why.raw_os_error().unwrap());
            if real != linux {
                wrong.push(format!("{name}: {real:?}"))
            }
        }
        // A script and its interpreter are looked for before what that one wants. So the first mistake on the way counts.
        let missing = wants(&[b"/there is/nothing\0"]);
        let missing = nobodys(&missing);
        let script = [b"#!", path_of(&missing).as_bytes(), b"\n"].concat();
        let real = run(&script, &[c"p"], &[]).map(|(ended, _)| ended);
        let real = real.map_err(|why| why.raw_os_error().unwrap());
        assert_eq!(
            real,
            Err(libc::EACCES),
            "nobody may run it, and it wants what isn't there"
        );
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Five scripts can run each other. Of the sixth Linux still looks for the interpreter, and only then says ELOOP.
    #[test]
    fn scripts_can_run_each_other() {
        let line = |file: &std::fs::File| [b"#!", path_of(file).as_bytes(), b"\n"].concat();
        let nobodys = |bytes: &[u8]| {
            let file = nameless(bytes);
            // SAFETY: our own file.
            assert_eq!(unsafe { libc::fchmod(file.as_raw_fd(), 0o644) }, 0);
            file
        };
        // The last one of so many scripts has this line.
        let ends_with = |last: &[u8], scripts: usize| {
            let mut files = vec![nameless(last)];
            while files.len() < scripts {
                files.push(nameless(&line(files.last().unwrap())))
            }
            files
        };
        let program = nameless(&ends(9));
        let nobody_runs = nobodys(&ends(9));
        let nobodys_script = nobodys(b"#!/there is/nothing\n");
        let text = nameless(&[b'x'; 64]);
        let itself = nameless(b"");
        let its_line = line(&itself);
        (&itself).write_all(&its_line).unwrap();
        let mut wrong = Vec::new();
        for (name, last, scripts, linux) in [
            ("one", line(&program), 1, Ok(9)),
            ("two", line(&program), 2, Ok(9)),
            ("five", line(&program), 5, Ok(9)),
            ("six", line(&program), 6, Err(libc::ELOOP)),
            ("seven", line(&program), 7, Err(libc::ELOOP)),
            ("itself", its_line.clone(), 1, Err(libc::ELOOP)),
            (
                "six, and then nothing",
                b"#!/there is/nothing\n".to_vec(),
                6,
                Err(libc::ENOENT),
            ),
            (
                "six, and then one that nobody may run",
                line(&nobody_runs),
                6,
                Err(libc::EACCES),
            ),
            (
                "seven, and then nothing",
                b"#!/there is/nothing\n".to_vec(),
                7,
                Err(libc::ELOOP),
            ),
            ("a folder", b"#!/proc/self\n".to_vec(), 1, Err(libc::EACCES)),
            ("a device", b"#!/dev/null\n".to_vec(), 1, Err(libc::EACCES)),
            ("text", line(&text), 1, Err(libc::ENOEXEC)),
            (
                "a script that nobody may run, which wants nothing that is there",
                line(&nobodys_script),
                1,
                Err(libc::EACCES),
            ),
        ] {
            // `run` makes the first one itself.
            let others = ends_with(&last, scripts);
            let first = match others.len() {
                1 => last,
                _ => line(&others[others.len() - 2]),
            };
            let real = run(&first, &[c"p"], &[]);
            let real = real.map(|(ended, _)| ended.code().unwrap_or(-1));
            let real = real.map_err(|why| why.raw_os_error().unwrap());
            if real != linux {
                wrong.push(format!("{name}: {real:?}"))
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// A path without a `/` in front begins where the caller is, for a script's interpreter as for a program's.
    #[test]
    fn a_relative_interpreter_is_where_the_caller_is() {
        let all = env::temp_dir().join(format!("carrick-relative-{}", process::id()));
        let folder = |name| all.join(name);
        let programs = [ends(8), ends(9)].map(|bytes| nameless(&bytes));
        for (name, program) in ["one", "two"].into_iter().zip(&programs) {
            fs::create_dir_all(folder(name)).unwrap();
            // A link, so that nobody writes to a program that has a name.
            let to = path_of(program).into_string().unwrap();
            symlink(to, folder(name).join("who")).unwrap();
        }
        let mut real = Vec::new();
        for (kind, file) in [
            ("a script", b"#!who\n".to_vec()),
            ("a program", wants(&[b"who\0"])),
        ] {
            for place in ["one", "two", ""] {
                let end = run_in(&folder(place), &file, &[c"p"], &[]);
                let end = end.map(|(ended, _)| ended.code().unwrap_or(-1));
                let end = end.map_err(|why| why.raw_os_error().unwrap());
                real.push((kind, place, end))
            }
        }
        fs::remove_dir_all(&all).unwrap();
        let linux = [("one", Ok(8)), ("two", Ok(9)), ("", Err(libc::ENOENT))];
        let want: Vec<_> = ["a script", "a program"]
            .into_iter()
            .flat_map(|kind| linux.map(|(place, end)| (kind, place, end)))
            .collect();
        assert_eq!(real, want);
    }

    /// What Linux calls the first thread of a program that has this path. Whoever has ended keeps its name until somebody waits
    /// for it.
    fn called(path: &Path) -> String {
        let mut child = process::Command::new(path).spawn().expect("it runs");
        let id = child.id();
        // SAFETY: zeros are one, and it's our own child, which nobody has waited for.
        let ended = unsafe {
            let mut news: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(libc::P_PID, id, &mut news, libc::WEXITED | libc::WNOWAIT)
        };
        assert_eq!(ended, 0, "{}", io::Error::last_os_error());
        let name = fs::read_to_string(format!("/proc/{id}/comm")).expect("its name");
        assert_eq!(child.wait().expect("it has ended").code(), Some(9));
        String::from(name.strip_suffix('\n').expect("a line"))
    }
    /// By the path that somebody has run, and not by what is there: these are all links to one program, or to a script for it.
    #[test]
    fn a_program_is_called_by_its_path() {
        let all = env::temp_dir().join(format!("carrick-called-{}", process::id()));
        fs::create_dir_all(&all).unwrap();
        let program = nameless(&ends(9));
        let line = [b"#!", path_of(&program).as_bytes(), b"\n"].concat();
        let script = nameless(&line);
        for (to, name) in [
            (&program, "short"),
            (&program, "fifteen letters"),
            (&program, "sixteen letters!"),
            (&program, "more than sixteen letters, by far"),
            (&program, "a.b-c"),
            (&script, "a script"),
        ] {
            symlink(path_of(to).into_string().unwrap(), all.join(name)).unwrap();
        }
        let mut real = Vec::new();
        for (path, is) in [
            ("short", "short"),
            ("fifteen letters", "fifteen letters"),
            ("sixteen letters!", "sixteen letters"),
            ("more than sixteen letters, by far", "more than sixte"),
            ("a.b-c", "a.b-c"),
            ("a script", "a script"),
            (".//short", "short"),
        ] {
            let path = all.join(path);
            let ours = CString::new(path.as_os_str().as_bytes()).unwrap();
            let mut want = [0; 16];
            want[..is.len()].copy_from_slice(is.as_bytes());
            let ours = bytes_of(&ThreadName::of_program(&ours)) == want;
            real.push((is, called(&path), ours))
        }
        fs::remove_dir_all(&all).unwrap();
        for (is, linux, ours) in real {
            assert_eq!(linux, is, "Linux");
            assert!(ours, "we don't say {is}")
        }
    }

    /// The strings that a script puts in front count like the others, and what the first argument took is free again. That comes
    /// before anybody looks for the interpreter.
    #[test]
    fn a_scripts_strings_count_too() {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: it writes only there.
        let done = unsafe { libc::getrlimit(libc::RLIMIT_STACK, &mut limit) };
        assert_eq!(done, 0);
        let most = (limit.rlim_cur / 4).clamp(128 << 10, 6 << 20) as usize;
        let program = nameless(&ends(9));
        let line = |rest: &[u8]| [b"#!", path_of(&program).as_bytes(), rest, b"\n"].concat();
        let (plain, argument) = (line(b""), line(b" with an argument"));
        let mut wrong = Vec::new();
        for (name, script, fits) in [
            ("a script", plain, Ok(9)),
            ("with an argument", argument, Ok(9)),
            (
                "whose interpreter isn't there",
                b"#!/there is/nothing\n".to_vec(),
                Err(libc::ENOENT),
            ),
        ] {
            let path = path_of(&program).as_bytes_with_nul().len();
            let line_has = script.len() - "#!\n".len() + 1;
            let zero = c"zero".count_bytes() + 1;
            let long = CString::new(vec![b'x'; 100_000]).unwrap();
            let many = (most - 20_000) / 100_001;
            let pointers = (many + 2) * size_of::<usize>();
            let used = path + pointers + zero + many * 100_001 + (path + line_has - zero);
            for (more, want) in [(0, fits), (1, Err(libc::E2BIG))] {
                // With its zero it's as long as what is left.
                let last = CString::new(vec![b'y'; most - used - 1 + more]).unwrap();
                let mut args = vec![&*long; many + 2];
                args[0] = c"zero";
                args[many + 1] = &last;
                let real = run(&script, &args, &[]);
                let real = real.map(|(ended, _)| ended.code().unwrap_or(-1));
                let real = real.map_err(|why| why.raw_os_error().unwrap());
                if real != want {
                    wrong.push(format!("{name}, and {more} more: {real:?}"))
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// What an interpreter hears is about the program. Only `AT_BASE` is about itself: how far it is from where its file says.
    #[test]
    fn an_interpreter_hears_of_the_program() {
        // Where the interpreter's parts are in its file, and whether that is where they have to be.
        let interpreter = |kind, at: u64| {
            let parts = [
                load(SegmentFlags::READ, 0, at, P, P),
                load(RX, P, at + P, P, P),
            ];
            file(
                &FileHeader {
                    kind,
                    ..header(at + P, 2)
                },
                &parts,
                &dumps(),
            )
        };
        let anywhere = |file: &mut Vec<u8>| {
            let header = FileHeader {
                kind: FileKind::MOVABLE,
                ..Cursor::new(file).take::<FileHeader>().unwrap()
            };
            carrick_wire::Writer::new(file).put(&header).unwrap()
        };
        for (name, interpreter, moves) in [
            (
                "one that goes anywhere",
                interpreter(FileKind::MOVABLE, 0),
                true,
            ),
            (
                "one with a place",
                interpreter(FileKind::FIXED, 0x70_0000),
                false,
            ),
        ] {
            let there = nameless(&interpreter);
            let path = path_of(&there);
            let program = wants(&[path.as_bytes_with_nul()]);
            let (began, real) = starts(&program, &[c"p", c"one"], &[c"A=1"]).expect(name);
            let real = real.read();
            assert_eq!((real.args.len(), real.env.len()), (2, 1), "{name}");
            let base = real.aux[&AuxKey::BASE.0];
            assert_eq!(base != 0, moves, "{name}: Linux says {base:#x}");

            let ours = parse(&interpreter, OURS).ok().unwrap();
            assert_eq!(ours.room().is_some(), moves, "{name}");
            // On arm64 Linux has 48 bits for a program, and carrick has 47 on both CPUs. So it may lie there where nothing can be here, and
            // ours goes to a place of its own.
            let place = if moves { 0x5555_0000_0000 } else { 0 };
            let ours = if moves {
                ours.moved_to(UserVa::new(place).unwrap()).unwrap()
            } else {
                ours
            };
            assert_eq!(ours.moved(), Word::from(place), "{name}");
            let begins = ours.entry.get() - place;
            assert_eq!(begins, began - base, "{name}: where it begins");

            let told = Told {
                args: 2,
                env: 1,
                bytes: 10,
            };
            let stack = made_with(
                ours.moved(),
                &program,
                told,
                b"p\0one\0A=1\0",
                100,
                this_cpu_can(),
            );
            let stack = stack.read();
            for key in [AuxKey::PHDR, AuxKey::PHENT, AuxKey::PHNUM, AuxKey::ENTRY] {
                assert_eq!(stack.aux[&key.0], real.aux[&key.0], "{name}: {key:?}");
            }
            assert_eq!(stack.aux[&AuxKey::BASE.0], place, "{name}: where it is");
            assert_eq!(
                real.aux[&AuxKey::ENTRY.0],
                AT + P,
                "{name}: the program's own"
            );
        }
        // Nobody has to look for the program's own parts if both go anywhere.
        let there = nameless(&interpreter(FileKind::FIXED, 0x70_0000));
        let mut program = wants(&[path_of(&there).as_bytes_with_nul()]);
        let (one, _) = starts(&program, &[c"p"], &[]).expect("it starts");
        anywhere(&mut program);
        assert_eq!(one, 0x70_1000);
    }

    /// Lines that only look alike at first, and some thousands that nobody would write.
    #[test]
    fn a_first_line_is_read_as_on_linux() {
        let whoever = nameless(&dumper(0, &[]));
        let whoever = path_of(&whoever).into_bytes();
        let line = |parts: &[&[u8]]| [b"#!", &parts.concat()[..]].concat();
        // It ends after so many bytes.
        let long = |len: usize, end: &[u8]| {
            let slashes = vec![b'/'; len - 2 - whoever.len()];
            line(&[&slashes, &whoever, end])
        };
        let mut all = vec![
            line(&[&whoever, b"\n"]),
            line(&[&whoever, b"\nmore\n"]),
            line(&[&whoever]),
            line(&[&whoever, b" "]),
            line(&[&whoever, b" x"]),
            line(&[&whoever, b" \n"]),
            line(&[&whoever, b" x \t y \t\n"]),
            line(&[b" \t", &whoever, b"\tx\n"]),
            line(&[&whoever, b"\0x\n"]),
            line(&[&whoever, b" \0x\n"]),
            line(&[&whoever, b" x\0y\n"]),
            line(&[&whoever, b"\r\n"]),
            line(&[&whoever, b" x\r\n"]),
            line(&[b"\n"]),
            line(&[b" \n"]),
            line(&[b" "]),
            line(&[]),
            line(&[b"\0", &whoever, b"\n"]),
            line(&[b" \0", &whoever, b"\n"]),
            line(&[&[b' '; 300], &whoever, b"\n"]),
            [b" #!", &whoever[..], b"\n"].concat(),
            [b"#", &whoever[..], b"\n"].concat(),
            b"#".to_vec(),
            b"".to_vec(),
        ];
        for len in 252..259 {
            for end in [
                &b""[..],
                b"\n",
                b" ",
                b" \n",
                b" x\n",
                b"\0",
                b" xxxxxxxx\n",
                b"/\n",
            ] {
                all.push(long(len, end));
            }
            let blanks = vec![b' '; len - 2 - whoever.len()];
            all.push(line(&[&whoever, &blanks, b"x\n"]));
            let letters = vec![b'x'; len - 3 - whoever.len()];
            all.push(line(&[&whoever, b" ", &letters, b"y\n"]));
        }
        let mut chance = 1u64;
        let mut below = |n: usize| {
            chance ^= chance << 13;
            chance ^= chance >> 7;
            chance ^= chance << 17;
            (chance % n as u64) as usize
        };
        for _ in 0..3_000 {
            let mut one = b"#!".to_vec();
            for _ in 0..below(9) {
                let some = [&whoever[..], b" ", b"\t", b"\n", b"\0", b"x", b"/", b"#!"];
                let some = some[[below(8), 0, 1][below(3)]];
                let near = 240usize.saturating_sub(one.len());
                let often = if below(9) == 0 && some.len() == 1 {
                    near + below(20)
                } else {
                    1
                };
                (0..often).for_each(|_| one.extend(some));
            }
            all.push(one);
        }
        let mut seen = BTreeMap::new();
        for file in all {
            let real = starts(&file, &[c"zero", c"one"], &[]);
            let real = real.map(|(_, stack)| {
                let found = stack.read();
                let path = stack.text(found.aux[&AuxKey::EXECFN.0]);
                (found, path)
            });
            let real = real.map_err(|why| why.raw_os_error().unwrap());
            let ours = Script::read(&file);
            let shown = file.escape_ascii();
            let Ok(Some(script)) = ours else {
                assert!(ours.is_ok() || ours == Err(Errno::ENOEXEC), "{shown}");
                assert_eq!(real, Err(libc::ENOEXEC), "{shown}: we say {ours:?}");
                *seen
                    .entry(if ours.is_ok() { "no script" } else { "nobody" })
                    .or_insert(0) += 1;
                continue;
            };
            let path = CString::new(script.interpreter).unwrap();
            let slashes = path.as_bytes().strip_suffix(&whoever[..]);
            if slashes.is_some_and(|rest| rest.iter().all(|byte| *byte == b'/')) {
                let (found, started_as) =
                    real.unwrap_or_else(|why| panic!("{shown}: Linux says {why}"));
                let itself = found.args.iter().rev().nth(1).expect("the script").clone();
                let argument = script.argument.map(|arg| CString::new(arg).unwrap());
                let which = if argument.is_some() {
                    "an argument"
                } else {
                    "no argument"
                };
                let args = [
                    Some(path),
                    argument,
                    Some(itself.clone()),
                    Some(c"one".into()),
                ];
                assert_eq!(
                    found.args,
                    args.into_iter().flatten().collect::<Vec<_>>(),
                    "{shown}"
                );
                *seen.entry(which).or_insert(0) += 1;
                assert_eq!(started_as, itself, "{shown}");
                // Not the interpreter's.
                let bytes = itself.as_bytes();
                assert!(
                    bytes.starts_with(b"/proc/self/fd/") && bytes != whoever,
                    "{shown}"
                );
                continue;
            }
            // Something else is there, or nothing. An empty path is the folder where the caller is.
            let why = match fs::metadata(std::path::Path::new(path.to_str().unwrap())) {
                _ if path.is_empty() => libc::EACCES,
                Ok(_) => libc::EACCES,
                Err(why) => why.raw_os_error().unwrap(),
            };
            assert_eq!(
                real.map(|_| "it starts"),
                Err(why),
                "{shown}: we say {script:?}"
            );
            *seen.entry("somebody else").or_insert(0) += 1;
        }
        println!("{seen:?}");
        assert!(seen.len() == 5 && seen.values().all(|n| *n > 3), "{seen:?}");
    }
}
