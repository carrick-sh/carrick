//! Files that are programs, made from their headers.
use carrick_arch::PAGE;
use carrick_elf::*;
use carrick_linux_abi::{BadProgram, HEAD, Parsed, Program};
use carrick_wire::Writer;
#[cfg(target_os = "linux")]
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{self, Read, Seek, Write},
    iter,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::process::{CommandExt, ExitStatusExt},
    },
    path::Path,
    process::{Command, ExitStatus},
    ptr,
};

pub const P: u64 = PAGE as u64;
pub const HEADER: usize = size_of::<FileHeader>();
pub const SEGMENT: usize = size_of::<Segment>();
pub const RX: SegmentFlags = SegmentFlags(5);
pub const OURS: Machine = if cfg!(target_arch = "aarch64") {
    Machine::AARCH64
} else {
    Machine::X86_64
};
/// Where most programs are.
pub const AT: u64 = 0x40_0000;

pub fn header(entry: u64, segments: usize) -> FileHeader {
    FileHeader {
        ident: Ident::ELF64,
        kind: FileKind::FIXED,
        machine: OURS,
        version: 1,
        entry: Address(entry),
        segments: FileOffset(HEADER as u64),
        sections: FileOffset(0),
        flags: 0,
        own_len: HEADER as u16,
        segment_len: SEGMENT as u16,
        segment_count: segments as u16,
        section_len: 0,
        section_count: 0,
        section_names: 0,
    }
}
pub fn load(flags: SegmentFlags, offset: u64, at: u64, file_len: u64, memory_len: u64) -> Segment {
    Segment {
        kind: SegmentKind::LOAD,
        flags,
        offset: FileOffset(offset),
        address: Address(at),
        physical: Address(at),
        file_len,
        memory_len,
        align: P,
    }
}
/// The headers with zeros behind them, up to a whole page, and then the code.
pub fn file(header: &FileHeader, segments: &[Segment], code: &[u8]) -> Vec<u8> {
    let front = (HEADER + segments.len() * SEGMENT).next_multiple_of(PAGE);
    let mut file = vec![0; front];
    let mut to = Writer::new(&mut file);
    to.put(header).unwrap();
    segments.iter().for_each(|s| to.put(s).unwrap());
    file.extend(code);
    file
}

/// Reads a file as the kernel does: its beginning, and the segments' headers if they are elsewhere.
pub fn parse(file: &[u8], ours: Machine) -> Result<Program<'_>, BadProgram> {
    let head = &file[..file.len().min(HEAD)];
    match Program::parse(head, file.len() as u64, ours)? {
        Parsed::Program(program) => Ok(program),
        Parsed::More(more) => {
            let there = more.range();
            let from = there.from().0 as usize;
            more.parse(&file[from..][..there.len() as usize])
        }
    }
}

/// A file without a name, which anybody may run.
#[cfg(target_os = "linux")]
pub fn nameless(bytes: &[u8]) -> File {
    // SAFETY: the name ends with a zero, and nobody else has the new descriptor.
    let mut file = unsafe {
        let fd = libc::memfd_create(c"program".as_ptr(), libc::MFD_CLOEXEC);
        assert!(fd >= 0, "{}", io::Error::last_os_error());
        File::from_raw_fd(fd)
    };
    file.write_all(bytes).unwrap();
    file
}
/// It has a path all the same, for as long as it's open. All of them are of one length.
#[cfg(target_os = "linux")]
pub fn path_of(file: &File) -> CString {
    CString::new(format!("/proc/self/fd{:/>9}", file.as_raw_fd())).unwrap()
}
/// Runs a file with exactly these arguments, which may be none at all. Returns how it ended and what it wrote,
/// or why Linux doesn't start it.
///
/// The file has no name. So it may be run while it is open for writing. One with a name may not, and then a
/// process that another test starts at that moment would be in the way.
#[cfg(target_os = "linux")]
pub fn run(file: &[u8], args: &[&CStr], env: &[&CStr]) -> io::Result<(ExitStatus, Vec<u8>)> {
    run_in(Path::new("."), file, args, env)
}
/// The same for a caller who is in this folder.
#[cfg(target_os = "linux")]
pub fn run_in(
    folder: &Path,
    file: &[u8],
    args: &[&CStr],
    env: &[&CStr],
) -> io::Result<(ExitStatus, Vec<u8>)> {
    let (program, mut out) = (nameless(file), nameless(&[]));
    let path = path_of(&program);

    /// Pointers to strings, and then a null.
    struct List(Vec<*const libc::c_char>);
    // SAFETY: the strings live until `run` returns, and nobody writes there.
    unsafe impl Send for List {}
    // SAFETY: as above.
    unsafe impl Sync for List {}
    let list = |of: &[&CStr]| {
        let all = of.iter().map(|text| text.as_ptr());
        List(all.chain(iter::once(ptr::null())).collect())
    };
    let lists = [list(args), list(env)];
    let mut command = Command::new("the file");
    command.current_dir(folder);
    command.stdout(out.try_clone().unwrap());
    // SAFETY: these only ask Linux for something, which is all that a new process may do before it runs another
    // file. The alarm goes on after the exec, so a program that never ends is noticed. And `Command` itself would
    // give a file that isn't a program to a shell.
    unsafe {
        command.pre_exec(move || {
            let [args, env] = &lists;
            libc::alarm(60);
            if libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) != 0 {
                libc::_exit(1); // `follow` says so.
            }
            libc::execve(path.as_ptr(), args.0.as_ptr(), env.0.as_ptr());
            Err(io::Error::last_os_error())
        })
    };
    let ended = follow(command.spawn()?.id() as libc::pid_t);
    assert_ne!(ended.signal(), Some(libc::SIGALRM), "it never ends");
    let mut wrote = Vec::new();
    out.rewind().unwrap();
    out.read_to_end(&mut wrote).unwrap();
    Ok((ended, wrote))
}
/// Many of these programs crash, and a machine may give each core dump to another program. A thousand of
/// them take minutes. So we trace them, ptrace(2): a program stops at a signal before it gets it, and there
/// we end it. Returns how it ended, or would have.
#[cfg(target_os = "linux")]
fn follow(program: libc::pid_t) -> ExitStatus {
    let next = || {
        let mut status = 0;
        // SAFETY: it writes only there.
        assert_eq!(unsafe { libc::waitpid(program, &mut status, 0) }, program);
        status
    };
    let stopped_by = |status| libc::WIFSTOPPED(status).then(|| libc::WSTOPSIG(status));
    let mut status = next();
    // It has stopped, or Linux has killed it while it started it.
    assert!(!libc::WIFEXITED(status), "we can't trace it");
    // The first signal only says that it has started.
    if stopped_by(status) == Some(libc::SIGTRAP) {
        // SAFETY: our own child, which has stopped.
        unsafe { libc::ptrace(libc::PTRACE_CONT, program, 0, 0) };
        status = next();
    }
    let Some(signal) = stopped_by(status) else {
        return ExitStatus::from_raw(status);
    };
    // SAFETY: as above, and nobody has waited for its end yet.
    unsafe { libc::kill(program, libc::SIGKILL) };
    assert!(!libc::WIFSTOPPED(next()));
    ExitStatus::from_raw(signal)
}
