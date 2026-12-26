//! What a program finds on its first stack. It's read as a program reads it, and compared with what real
//! Linux gives to the same program.
use carrick_arch::{PAGE, UserVa};
use carrick_elf::*;
#[cfg(target_arch = "aarch64")]
use carrick_linux_abi::Aarch64 as HostCpu;
#[cfg(not(target_arch = "aarch64"))]
use carrick_linux_abi::X86_64 as HostCpu;
use carrick_linux_abi::{AuxKey, Cpu, CpuCan, Ends, FirstStack, Program, Told, Word};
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
/// Where a program without a stack of its own keeps its `sp`. See [`dumps`].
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
    let program = Program::parse(file, OURS).ok().unwrap();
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
    assert_eq!(first.write(UserVa::new(sp).unwrap(), &mut memory), Ok(()));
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

/// A program that writes its `sp`, and then everything from there on, up to the end of each page, until Linux
/// finds nothing to write. Asked for more than there can be, Linux writes nothing at all if the stack is close
/// to the end of the user half, and one in a thousand is.
fn dumps() -> Vec<u8> {
    #[cfg(target_arch = "aarch64")]
    // mov x1, NOTE; mov x2, sp; str x2, [x1]; mov x0, 1; mov x2, 8; mov x8, 64; svc 0; mov x1, sp;
    // 2: mov x0, 1; orr x2, x1, -4096; neg x2, x2; mov x8, 64; svc 0; add x1, x1, x0; cmp x0, 0; b.gt 2b;
    // mov x0, 0; mov x8, 94; svc 0
    let code = b"\x01\x0a\xa0\xd2\xe2\x03\x00\x91\x22\x00\x00\xf9\x20\x00\x80\xd2\
        \x02\x01\x80\xd2\x08\x08\x80\xd2\x01\x00\x00\xd4\xe1\x03\x00\x91\
        \x20\x00\x80\xd2\x22\xcc\x74\xb2\xe2\x03\x02\xcb\x08\x08\x80\xd2\x01\x00\x00\xd4\
        \x21\x00\x00\x8b\x1f\x00\x00\xf1\x2c\xff\xff\x54\
        \x00\x00\x80\xd2\xc8\x0b\x80\xd2\x01\x00\x00\xd4";
    #[cfg(not(target_arch = "aarch64"))]
    // mov [NOTE], rsp; mov edi, 1; mov esi, NOTE; mov edx, 8; mov eax, 1; syscall; mov rsi, rsp;
    // 2: mov edi, 1; mov edx, esi; or edx, -4096; neg edx; mov eax, 1; syscall; add rsi, rax; test rax, rax;
    // jg 2b; xor edi, edi; mov eax, 231; syscall
    let code = b"\x48\x89\x24\x25\x00\x00\x50\x00\xbf\x01\x00\x00\x00\xbe\x00\x00\x50\x00\
        \xba\x08\x00\x00\x00\xb8\x01\x00\x00\x00\x0f\x05\x48\x89\xe6\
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
        let program = Program::parse(&file, OURS).map(|program| program.entry.get());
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
    use std::os::unix::process::ExitStatusExt;

    fn on_linux(file: &[u8], args: &[&CStr], env: &[&CStr]) -> Stack {
        let (ended, wrote) = run(file, args, env).expect("Linux starts it");
        assert!(ended.success(), "{ended}");
        let mut at = Cursor::new(&wrote);
        Stack {
            sp: at.take().expect("it writes its sp first"),
            bytes: at.rest().to_vec(),
        }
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
            let program = Program::parse(&file, OURS).ok().unwrap();
            assert!(program.stack().write);
            assert_eq!(program.stack().execute, runs, "we, with {says:?}");
        }
    }
}
