//! What a program passes in its registers, and what we make of it. The numbers and the answers are those of
//! `edges` and `limits` in the ladder, which run on real Linux on both CPUs.
use carrick_arch::{UserRegs, UserVa};
use carrick_guest_linux::{Arg, LinuxRegs};
use carrick_linux_abi::{Call, Errno, WriteCount};
use carrick_mem::UserRange;

type X86 = carrick_cpu_x86::Regs;
type Arm = carrick_cpu_arm64::Regs;
/// In no register that a call has anything to do with.
const OTHER: u64 = 0xbad_0bad_0bad;

fn x86(call: u64, [a, b, c, d, e, f]: [u64; 6]) -> X86 {
    X86 {
        rax: call,
        rdi: a,
        rsi: b,
        rdx: c,
        r10: d,
        r8: e,
        r9: f,
        rbx: OTHER,
        rcx: OTHER,
        rbp: OTHER,
        r11: OTHER,
        r12: OTHER,
        rsp: OTHER,
        rip: OTHER,
        ..X86::default()
    }
}
fn arm(call: u64, args: [u64; 6]) -> Arm {
    let nowhere = UserVa::new(0).unwrap();
    let mut regs = Arm::start(nowhere, nowhere);
    regs.general.fill(OTHER);
    regs.general[..6].copy_from_slice(&args);
    regs.general[8] = call;
    regs
}
/// The same on both CPUs. `call` has a number for each.
fn both(call: [u64; 2], args: [u64; 6]) -> [(Call, [Arg; 6]); 2] {
    [x86(call[0], args).call(), arm(call[1], args).call()]
}
const WRITE: [u64; 2] = [1, 64];
const EXIT_GROUP: [u64; 2] = [231, 94];

#[test]
fn each_argument_has_its_own_register() {
    for (call, args) in both(WRITE, [10, 11, 12, 13, 14, 15]) {
        assert_eq!(call, Call::Write);
        let numbers = args.map(|arg| arg.fd().unwrap().get());
        assert_eq!(numbers, [10, 11, 12, 13, 14, 15]);
    }
    for (call, [code, ..]) in both(EXIT_GROUP, [1 << 32 | 263, 0, 0, 0, 0, 0]) {
        assert_eq!(call, Call::ExitGroup);
        assert_eq!(code.exit_code().get(), 7);
    }
    // Both number their calls themselves.
    assert_eq!(
        both([64, 1], [0; 6]).map(|(call, _)| call),
        [Call::Unknown(64), Call::Unknown(1)]
    );
}
#[test]
fn an_answer_changes_one_register() {
    let answers = [
        (WriteCount::new(12).unwrap().into(), 12),
        (Errno::EFAULT.into(), 14u64.wrapping_neg()),
    ];
    for (answer, number) in answers {
        let args = [1, 2, 3, 4, 5, 6];
        let (mut x, mut a) = (x86(1, args), arm(64, args));
        x.answer(answer);
        a.answer(answer);
        assert_eq!(x, x86(number, args));
        assert_eq!(a, arm(64, [number, 2, 3, 4, 5, 6]));
    }
}

#[test]
fn a_descriptor_is_the_low_half() {
    const NONE: Result<u32, Errno> = Err(Errno::EBADF);
    for (number, fd) in [
        (0, Ok(0)),
        (1, Ok(1)),
        (0x7fff_ffff, Ok(0x7fff_ffff)),
        (u64::MAX, NONE),
        (0xffff_ffff, NONE),
        (0x8000_0000, NONE),
        (1 | 1 << 31, NONE),
        (1 | 1 << 32, Ok(1)),
        (1 | 1 << 63, Ok(1)),
    ] {
        for (_, [arg, ..]) in both(WRITE, [number, 0, 0, 0, 0, 0]) {
            assert_eq!(arg.fd().map(|fd| fd.get()), fd, "{number:#x}");
        }
    }
}
#[test]
fn a_buffer_is_all_in_the_user_half() {
    const TOP: u64 = 0x7fff_ffff_f000;
    assert_eq!(TOP, UserVa::END);
    let (some, kernel) = (0x40_0000, 0xffff_ffff_ffff_f000);
    for (at, len, good) in [
        (some, 8192, true),
        // Whether anything is there comes later.
        (0, 0, true),
        (0, 1, true),
        (0xdead_beef, 1, true),
        (kernel, 0, false),
        (kernel, 1, false),
        (some, u64::MAX, false),
        (some, 1 << 63, false),
        (some, i64::MAX as u64, false),
        // Up to the very top, and one byte further.
        (some, TOP - some, true),
        (some, TOP - some + 1, false),
        (TOP - 1, 1, true),
        (TOP, 0, true),
        (TOP, 1, false),
        // On arm64 Linux takes the first four of these, and we don't: our programs have 47 bits on both CPUs.
        (TOP + 1, 0, false),
        ((1 << 47) - 1, 0, false),
        (1 << 47, 0, false),
        (1 << 48, 0, false),
        (u64::MAX, 0, false),
        (u64::MAX, 1, false),
        (1, u64::MAX, false),
    ] {
        for (_, [_, buffer, count, ..]) in both(WRITE, [1, at, len, 0, 0, 0]) {
            let want = good.then(|| UserRange::new(at, len as usize).unwrap());
            let want = want.ok_or(Errno::EFAULT);
            assert_eq!(buffer.buffer(count), want, "{len:#x} bytes at {at:#x}");
        }
    }
}

/// A program finds the CPU's name on its first stack, and uname(2) will tell it the same.
#[cfg(target_os = "linux")]
#[test]
fn the_cpu_has_the_name_that_linux_gives_it() {
    use std::{ffi::CStr, mem::MaybeUninit};
    #[cfg(target_arch = "x86_64")]
    type Ours = X86;
    #[cfg(target_arch = "aarch64")]
    type Ours = Arm;

    let mut uname = MaybeUninit::<libc::utsname>::uninit();
    // SAFETY: it fills in all of it, or says that it didn't.
    let uname = unsafe {
        assert_eq!(libc::uname(uname.as_mut_ptr()), 0);
        uname.assume_init()
    };
    // SAFETY: text that ends with a zero, in both places. The first stack stays as long as we do.
    let names = unsafe {
        let platform = libc::getauxval(libc::AT_PLATFORM) as *const libc::c_char;
        [platform, uname.machine.as_ptr()].map(|name| CStr::from_ptr(name))
    };
    assert_eq!(names, [Ours::PLATFORM; 2]);
}
