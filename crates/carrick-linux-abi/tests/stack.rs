//! What a program finds on its first stack. It's read as a program reads it, and compared with what real
//! Linux gives to the same program.
use carrick_arch::{PAGE, UserVa};
use carrick_elf::*;
use carrick_linux_abi::{Aux, AuxKey, FirstStack, Payload, Program};
use carrick_wire::Cursor;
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
    /// write a new title over all of them.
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
            let Aux { key, value } = at.take().unwrap();
            if key == AuxKey::NULL {
                return Found { args, env, aux };
            }
            assert_eq!(aux.insert(key.0, value), None, "{key:?} is there twice");
        }
    }
}

/// The stack that we make, at `sp`.
fn ours(file: &[u8], args: &[&CStr], env: &[&CStr], random: [u8; 16], sp: u64) -> Stack {
    let mut payload = vec![0; Payload::len(args, env, file).unwrap()];
    Payload::write(args, env, file, &mut payload).unwrap();
    let payload = Payload::read(&payload).unwrap();
    let program = Program::parse(payload.program, OURS).ok().unwrap();
    let first = FirstStack::new(&payload, &program, PLATFORM, random).unwrap();
    let mut bytes = Vec::new();
    let write = first.write(UserVa::new(sp).unwrap(), |piece| {
        bytes.extend_from_slice(piece);
        Ok::<_, ()>(())
    });
    assert_eq!(write, Ok(()));
    assert_eq!(bytes.len(), first.len(), "`len` and `write` don't agree");
    Stack { sp, bytes }
}

/// A program that writes its `sp`, and then everything from there to the end of its stack.
fn dumps() -> Vec<u8> {
    #[cfg(target_arch = "aarch64")]
    // mov x1, NOTE; mov x2, sp; str x2, [x1]; mov x0, 1; mov x2, 8; mov x8, 64; svc 0;
    // mov x1, sp; mov x2, 16 MiB; mov x0, 1; mov x8, 64; svc 0; mov x0, 0; mov x8, 94; svc 0
    let code = b"\x01\x0a\xa0\xd2\xe2\x03\x00\x91\x22\x00\x00\xf9\x20\x00\x80\xd2\
        \x02\x01\x80\xd2\x08\x08\x80\xd2\x01\x00\x00\xd4\
        \xe1\x03\x00\x91\x02\x20\xa0\xd2\x20\x00\x80\xd2\x08\x08\x80\xd2\x01\x00\x00\xd4\
        \x00\x00\x80\xd2\xc8\x0b\x80\xd2\x01\x00\x00\xd4";
    #[cfg(not(target_arch = "aarch64"))]
    // mov [NOTE], rsp; mov edi, 1; mov esi, NOTE; mov edx, 8; mov eax, 1; syscall;
    // mov rsi, rsp; mov edi, 1; mov edx, 16 MiB; mov eax, 1; syscall; xor edi, edi; mov eax, 231; syscall
    let code = b"\x48\x89\x24\x25\x00\x00\x50\x00\xbf\x01\x00\x00\x00\xbe\x00\x00\x50\x00\
        \xba\x08\x00\x00\x00\xb8\x01\x00\x00\x00\x0f\x05\
        \x48\x89\xe6\xbf\x01\x00\x00\x00\xba\x00\x00\x00\x01\xb8\x01\x00\x00\x00\x0f\x05\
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
    let random = *b"sixteen of these";
    let texts: Vec<CString> = (0..40)
        .map(|n| CString::new(vec![b'a' + n as u8 % 26; n * n % 37]).unwrap())
        .collect();
    let file = dumper(0, &[load(SegmentFlags::READ, 0, AT, P, P)]);
    for args in 0..20 {
        for env in 0..20 {
            let args: Vec<&CStr> = texts[..args].iter().map(|t| &**t).collect();
            let env: Vec<&CStr> = texts[20..20 + env].iter().map(|t| &**t).collect();
            let stack = ours(&file, &args, &env, random, 0x7000_0000);
            assert_eq!(stack.bytes.len() % 16, 0);
            let found = stack.read();
            let empty = [c""];
            let args = if args.is_empty() { &empty } else { &args[..] };
            assert!(found.args.iter().map(|t| &**t).eq(args.iter().copied()));
            assert!(found.env.iter().map(|t| &**t).eq(env.iter().copied()));
            let aux = |key: AuxKey| found.aux[&key.0];
            assert_eq!(stack.from(aux(AuxKey::RANDOM)).bytes(16), Some(&random[..]));
            assert_eq!(&*stack.text(aux(AuxKey::PLATFORM)), PLATFORM);
            assert_eq!(aux(AuxKey::PHDR), AT + HEADER as u64);
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        fs::File,
        io::{Read, Seek},
        iter::once,
        os::{fd::AsRawFd, unix::process::ExitStatusExt},
        process::ExitStatus,
        ptr::{null, null_mut},
    };

    /// Runs a file with exactly these arguments, which may be none at all. Returns how it ended, and what it
    /// wrote.
    fn run(file: &[u8], args: &[&CStr], env: &[&CStr]) -> (ExitStatus, Vec<u8>) {
        let program = nameless(file);
        let mut out: File = nameless(&[]);
        let path = CString::new(format!("/proc/self/fd/{}", program.as_raw_fd())).unwrap();
        let list = |of: &[&CStr]| -> Vec<*mut libc::c_char> {
            of.iter()
                .map(|t| t.as_ptr().cast_mut())
                .chain(once(null_mut()))
                .collect()
        };
        let (args, env) = (list(args), list(env));
        let mut status = 0;
        // SAFETY: every pointer is to something that lives until the program has ended, and both lists end
        // with a null.
        unsafe {
            let mut actions = std::mem::zeroed();
            assert_eq!(libc::posix_spawn_file_actions_init(&raw mut actions), 0);
            let done = libc::posix_spawn_file_actions_adddup2(&raw mut actions, out.as_raw_fd(), 1);
            assert_eq!(done, 0);
            let mut pid = 0;
            let done = libc::posix_spawn(
                &raw mut pid,
                path.as_ptr(),
                &raw const actions,
                null(),
                args.as_ptr(),
                env.as_ptr(),
            );
            assert_eq!(done, 0, "Linux doesn't start it");
            assert_eq!(libc::waitpid(pid, &raw mut status, 0), pid);
            libc::posix_spawn_file_actions_destroy(&raw mut actions);
        }
        let mut wrote = Vec::new();
        out.rewind().unwrap();
        out.read_to_end(&mut wrote).unwrap();
        (ExitStatus::from_raw(status), wrote)
    }
    fn on_linux(file: &[u8], args: &[&CStr], env: &[&CStr]) -> Stack {
        let (ended, wrote) = run(file, args, env);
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
    /// What Linux says and we don't: see [`FirstStack`].
    const LEFT_OUT: [(u64, &str); 9] = [
        (16, "AT_HWCAP"),
        (26, "AT_HWCAP2"),
        (27, "AT_RSEQ_FEATURE_SIZE"),
        (28, "AT_RSEQ_ALIGN"),
        (29, "AT_HWCAP3"),
        (30, "AT_HWCAP4"),
        (31, "AT_EXECFN"),
        (33, "AT_SYSINFO_EHDR"),
        (51, "AT_MINSIGSTKSZ"),
    ];
    /// The same program, with the same strings, finds the same.
    fn compare(name: &str, file: &[u8], args: &[&CStr], env: &[&CStr]) {
        let real = on_linux(file, args, env);
        let ours = ours(file, args, env, [7; 16], 0x7000_0000);
        assert_eq!([real.sp % 16, ours.sp % 16], [0, 0], "{name}");
        let (linux, we) = (real.read(), ours.read());
        assert_eq!((&we.args, &we.env), (&linux.args, &linux.env), "{name}");
        for (&key, &value) in &we.aux {
            let theirs = *linux.aux.get(&key).expect("Linux has it too");
            match AuxKey(key) {
                AuxKey::RANDOM => assert!(real.from(theirs).bytes(16).is_some()),
                AuxKey::PLATFORM => assert_eq!(ours.text(value), real.text(theirs)),
                // On Linux it's whoever runs this test, and here it's root.
                AuxKey::UID | AuxKey::EUID | AuxKey::GID | AuxKey::EGID => assert_eq!(value, 0),
                key => assert_eq!(value, theirs, "{name}: {key:?}"),
            }
        }
        let known = |key: &u64| we.aux.contains_key(key) || LEFT_OUT.iter().any(|(k, _)| k == key);
        for key in linux.aux.keys().filter(|key| !known(key)) {
            println!("this Linux has a new key: {key}");
        }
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
            let (ended, _) = run(&file, &[c"p"], &[]);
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
