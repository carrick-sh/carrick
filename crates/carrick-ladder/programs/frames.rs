#![no_std]
#![no_main]

//! What a program finds in a signal frame on each CPU: `AT_MINSIGSTKSZ`, the layout reachable from the handler's arguments, the
//! CPU's vector and floating point state on entry and after `rt_sigreturn`, and editing the saved context.
//!
//! - `frames` checks everything that holds across CPUs of the same architecture, including fixed CPU feature sets.
//! - `frames sizes` prints the host machine's exact `AT_MINSIGSTKSZ`, frame distances, and extended state sizes.

use core::{
    arch::asm,
    ffi::CStr,
    mem::offset_of,
    panic::{Location, PanicInfo},
    sync::atomic::{AtomicU64, Ordering},
};

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let line = info.location().map_or(0, |at| at.line().into());
    say(b"this program is wrong in line ", line);
    exit(99)
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov rdi, rsp",
    "call {begin}",
    begin = sym begin,
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl _start",
    "_start:",
    "mov x0, sp",
    "bl {begin}",
    begin = sym begin,
);

const AT_NULL: u64 = 0;
const AT_MINSIGSTKSZ: u64 = 51;

static MINSIGSTKSZ_FOUND: AtomicU64 = AtomicU64::new(0);
static MINSIGSTKSZ_VALUE: AtomicU64 = AtomicU64::new(0);

extern "C" fn begin(stack: *const u64) -> ! {
    // SAFETY: Linux puts argc, argv, null, envp, null, auxv on the initial stack.
    let part = unsafe {
        let count = *stack as usize;
        let argv = stack.add(1);
        let part = if count == 2 {
            CStr::from_ptr(*argv.add(1) as *const _).to_bytes()
        } else {
            b""
        };
        let mut p = argv.add(count + 1);
        while *p != 0 {
            p = p.add(1);
        }
        p = p.add(1);
        while *p != AT_NULL {
            if *p == AT_MINSIGSTKSZ {
                MINSIGSTKSZ_FOUND.store(1, Ordering::Relaxed);
                MINSIGSTKSZ_VALUE.store(*p.add(1), Ordering::Relaxed);
            }
            p = p.add(2);
        }
        part
    };
    run(part);
    exit(0)
}

const fn number(x86: u64, arm: u64) -> u64 {
    if cfg!(target_arch = "x86_64") {
        x86
    } else {
        arm
    }
}

const WRITE: u64 = number(1, 64);
const RT_SIGACTION: u64 = number(13, 134);
const RT_SIGPROCMASK: u64 = number(14, 135);
const GETPID: u64 = number(39, 172);
const KILL: u64 = number(62, 129);
const GETTID: u64 = number(186, 178);
const EXIT_GROUP: u64 = number(231, 94);
#[cfg(target_arch = "aarch64")]
const TGKILL: u64 = 131;

#[cfg(target_arch = "x86_64")]
const ARCH_PRCTL: u64 = 158;
#[cfg(target_arch = "x86_64")]
const ARCH_SET_FS: u64 = 0x1002;
#[cfg(target_arch = "x86_64")]
const ARCH_GET_FS: u64 = 0x1003;

const SIGUSR1: u64 = 10;
const SIGUSR2: u64 = 12;
const SIGCONT: u64 = 18;
const SA_SIGINFO: u64 = 4;
const SA_RESTORER: u64 = 0x0400_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;
const DEFAULT: u64 = 0;

const BLOCK: u64 = 0;
const SET: u64 = 2;
const SET_LEN: u64 = 8;

const fn only(signal: u64) -> u64 {
    1 << (signal - 1)
}

fn call<const N: usize>(n: u64, args: [u64; N]) -> i64 {
    let arg = |which: usize| args.get(which).copied().unwrap_or(0);
    let answer;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: each caller passes valid pointers or zero.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") n => answer,
            in("rdi") arg(0),
            in("rsi") arg(1),
            in("rdx") arg(2),
            in("r10") arg(3),
            in("r8") arg(4),
            in("r9") arg(5),
            lateout("rcx") _,
            lateout("r11") _,
        )
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: each caller passes valid pointers or zero.
    unsafe {
        asm!(
            "svc #0",
            in("x8") n,
            inlateout("x0") arg(0) => answer,
            in("x1") arg(1),
            in("x2") arg(2),
            in("x3") arg(3),
            in("x4") arg(4),
            in("x5") arg(5),
        )
    }
    answer
}

fn exit(code: u64) -> ! {
    call(EXIT_GROUP, [code]);
    loop {}
}

#[track_caller]
fn stop(why: &[u8], answer: i64) -> ! {
    say(
        b"this program can't go on. It has come to line ",
        Location::caller().line().into(),
    );
    say(why, answer);
    exit(1)
}

#[track_caller]
fn must(answer: i64) -> u64 {
    if answer < 0 {
        stop(b"  a call that it needs has answered ", answer)
    }
    answer as u64
}

const LINE: usize = 128;
fn write(line: &[u8]) {
    let len = line.len() as u64;
    if call(WRITE, [1, line.as_ptr() as u64, len]) != len as i64 {
        exit(1)
    }
}

fn title(words: &[u8]) {
    let mut line = [b'\n'; LINE];
    line[..words.len()].copy_from_slice(words);
    write(&line[..words.len() + 1])
}

fn say(words: &[u8], number: i64) {
    let mut line = [0; LINE];
    let mut at = line.len() - 1;
    line[at] = b'\n';
    let mut rest = number.unsigned_abs();
    loop {
        at -= 1;
        line[at] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    if number < 0 {
        at -= 1;
        line[at] = b'-';
    }
    at -= words.len();
    line[at..][..words.len()].copy_from_slice(words);
    write(&line[at..])
}

#[track_caller]
fn blocked() -> u64 {
    let mut set = 0u64;
    must(call(
        RT_SIGPROCMASK,
        [BLOCK, 0, &raw mut set as u64, SET_LEN],
    ));
    set
}

#[track_caller]
fn block_only(set: u64) {
    must(call(
        RT_SIGPROCMASK,
        [SET, &raw const set as u64, 0, SET_LEN],
    ));
}

#[track_caller]
fn send(signal: u64) {
    let me = must(call(GETPID, []));
    must(call(KILL, [me, signal]));
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Action {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}
impl Action {
    #[track_caller]
    fn set(&self, signal: u64) {
        must(call(
            RT_SIGACTION,
            [signal, &raw const *self as u64, 0, SET_LEN],
        ));
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SigStack {
    at: u64,
    flags: u32,
    gap: u32,
    size: u64,
}

unsafe extern "C" {
    fn back();
}
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(".globl back", "back:", "mov eax, 15", "syscall", "ud2");
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(".globl back", "back:", "mov x8, #139", "svc #0", "brk #1");

const fn pattern(which: usize) -> u64 {
    0x0123_4567_89ab_cdef ^ (which as u64 + 1).wrapping_mul(0x0101_0101_0101_0101)
}

#[cfg(target_arch = "x86_64")]
mod arch {
    use super::*;

    #[repr(C)]
    struct UContext {
        flags: u64,
        link: u64,
        stack: SigStack,
        general: [u64; 15],
        rsp: u64,
        rip: u64,
        eflags: u64,
        segments: [u16; 4],
        err: u64,
        trapno: u64,
        oldmask: u64,
        cr2: u64,
        fpstate: u64,
        reserved: [u64; 8],
        mask: u64,
    }
    const _: () = {
        assert!(size_of::<UContext>() == 304);
        assert!(offset_of!(UContext, general) == 40);
        assert!(offset_of!(UContext, rsp) == 160);
        assert!(offset_of!(UContext, rip) == 168);
        assert!(offset_of!(UContext, eflags) == 176);
        assert!(offset_of!(UContext, segments) == 184);
        assert!(offset_of!(UContext, oldmask) == 208);
        assert!(offset_of!(UContext, fpstate) == 224);
        assert!(offset_of!(UContext, mask) == 296);
    };

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FpxSwBytes {
        magic1: u32,
        extended_size: u32,
        xfeatures: u64,
        xstate_size: u32,
        padding: [u32; 7],
    }

    #[repr(C, align(64))]
    struct EntryState {
        rflags: u64,
        rdi: u64,
        rsi: u64,
        rdx: u64,
        rax: u64,
        rsp: u64,
        ret_addr: u64,
        mxcsr: u32,
        fcw: u16,
        fsw: u16,
        ymm: [[u64; 4]; 16],
    }
    const _: () = {
        assert!(offset_of!(EntryState, rflags) == 0);
        assert!(offset_of!(EntryState, rdi) == 8);
        assert!(offset_of!(EntryState, rsi) == 16);
        assert!(offset_of!(EntryState, rdx) == 24);
        assert!(offset_of!(EntryState, rax) == 32);
        assert!(offset_of!(EntryState, rsp) == 40);
        assert!(offset_of!(EntryState, ret_addr) == 48);
        assert!(offset_of!(EntryState, mxcsr) == 56);
        assert!(offset_of!(EntryState, fcw) == 60);
        assert!(offset_of!(EntryState, fsw) == 62);
        assert!(offset_of!(EntryState, ymm) == 64);
    };

    #[repr(C)]
    struct SeenFrame {
        uc_flags: u64,
        uc_link: u64,
        uc_rsp: u64,
        uc_rip: u64,
        uc_eflags: u64,
        uc_cs: u16,
        uc_ss: u16,
        uc_oldmask: u64,
        uc_mask: u64,
        uc_fpstate: u64,
        sw: FpxSwBytes,
        magic2: u32,
        fs_ok: u64,
        redzone_bad: u64,
    }

    #[repr(C, align(64))]
    struct RunState {
        saved_rsp: u64,
        pre_rsp: u64,
        pre_gprs: [u64; 15],
        post_gprs: [u64; 15],
        post_rflags: u64,
        post_st0: u64,
        pre_mxcsr: u32,
        post_mxcsr: u32,
        default_mxcsr: u32,
        clobber_mxcsr: u32,
        pre_fcw: u16,
        post_fcw: u16,
        post_fsw: u16,
        clobber_fcw: u16,
        redzone_init: [u8; 128],
        post_redzone: [u8; 128],
        pre_ymm: [[u64; 4]; 16],
        post_ymm: [[u64; 4]; 16],
        clobber_ymm: [[u64; 4]; 16],
    }

    #[unsafe(no_mangle)]
    static mut X86_ENTRY: EntryState = EntryState {
        rflags: 0,
        rdi: 0,
        rsi: 0,
        rdx: 0,
        rax: 0,
        rsp: 0,
        ret_addr: 0,
        mxcsr: 0,
        fcw: 0,
        fsw: 0,
        ymm: [[0; 4]; 16],
    };

    static mut X86_SEEN: SeenFrame = SeenFrame {
        uc_flags: 0,
        uc_link: 0,
        uc_rsp: 0,
        uc_rip: 0,
        uc_eflags: 0,
        uc_cs: 0,
        uc_ss: 0,
        uc_oldmask: 0,
        uc_mask: 0,
        uc_fpstate: 0,
        sw: FpxSwBytes {
            magic1: 0,
            extended_size: 0,
            xfeatures: 0,
            xstate_size: 0,
            padding: [0; 7],
        },
        magic2: 0,
        fs_ok: 0,
        redzone_bad: 0,
    };

    #[unsafe(no_mangle)]
    static mut X86_RUN: RunState = RunState {
        saved_rsp: 0,
        pre_rsp: 0,
        pre_gprs: [0; 15],
        post_gprs: [0; 15],
        post_rflags: 0,
        post_st0: 0,
        pre_mxcsr: 0x5f81,
        post_mxcsr: 0,
        default_mxcsr: 0x1f80,
        clobber_mxcsr: 0x3f82,
        pre_fcw: 0x0f7f,
        post_fcw: 0,
        post_fsw: 0,
        clobber_fcw: 0x0b7f,
        redzone_init: [0; 128],
        post_redzone: [0; 128],
        pre_ymm: [[0; 4]; 16],
        post_ymm: [[0; 4]; 16],
        clobber_ymm: [[0xeeee_eeee_eeee_eeee; 4]; 16],
    };

    static MODE: AtomicU64 = AtomicU64::new(0);
    static PRE_FS_BASE: AtomicU64 = AtomicU64::new(0);

    unsafe extern "C" {
        fn x86_handler_entry();
        fn x86_send_with_state(pid: u64, tid: u64, sig: u64) -> i64;
        static X86_AFTER_SYSCALL: u8;
    }

    core::arch::global_asm!(
        ".globl x86_handler_entry",
        "x86_handler_entry:",
        "pushfq",
        "pop qword ptr [rip + X86_ENTRY]",
        "cld",
        "mov qword ptr [rip + X86_ENTRY + 8], rdi",
        "mov qword ptr [rip + X86_ENTRY + 16], rsi",
        "mov qword ptr [rip + X86_ENTRY + 24], rdx",
        "mov qword ptr [rip + X86_ENTRY + 32], rax",
        "mov qword ptr [rip + X86_ENTRY + 40], rsp",
        "mov rax, qword ptr [rsp]",
        "mov qword ptr [rip + X86_ENTRY + 48], rax",
        "stmxcsr dword ptr [rip + X86_ENTRY + 56]",
        "fnstcw word ptr [rip + X86_ENTRY + 60]",
        "fnstsw word ptr [rip + X86_ENTRY + 62]",
        "lea rax, [rip + X86_ENTRY + 64]",
        ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
        "vmovdqu ymmword ptr [rax + 32 * \\n], ymm\\n",
        ".endr",
        "sub rsp, 8",
        "call {inspect}",
        "lea rax, [rip + X86_RUN + {clobber_ymm}]",
        ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
        "vmovdqu ymm\\n, ymmword ptr [rax + 32 * \\n]",
        ".endr",
        "ldmxcsr dword ptr [rip + X86_RUN + {clobber_mxcsr}]",
        "fldcw word ptr [rip + X86_RUN + {clobber_fcw}]",
        "add rsp, 8",
        "ret",

        ".globl x86_send_with_state",
        "x86_send_with_state:",
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        // Align rsp to 64 bytes so `pre_sp - entry_sp` does not vary with ASLR mod 64.
        "mov qword ptr [rip + X86_RUN + {saved_rsp}], rsp",
        "and rsp, -64",
        "mov qword ptr [rip + X86_RUN + {pre_rsp}], rsp",
        "fninit",
        "fldcw word ptr [rip + X86_RUN + {pre_fcw}]",
        "fld1",
        "ldmxcsr dword ptr [rip + X86_RUN + {pre_mxcsr}]",
        "lea rax, [rip + X86_RUN + {pre_ymm}]",
        ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
        "vmovdqu ymm\\n, ymmword ptr [rax + 32 * \\n]",
        ".endr",
        // Set CF(0) | ALWAYS(1) | SF(7) | IF(9) | DF(10) = 0x683 before filling red zone.
        "push 0x683",
        "popfq",
        // Fill 128-byte red zone with mov only (no flag changes, no stack pushes).
        "lea rax, [rip + X86_RUN + {redzone_init}]",
        ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
        "mov rcx, qword ptr [rax + 8 * \\n]",
        "mov qword ptr [rsp - 128 + 8 * \\n], rcx",
        ".endr",
        // Load general registers (order: r8..r15, rdi, rsi, rbp, rbx, rdx, rax, rcx).
        "lea rax, [rip + X86_RUN + {pre_gprs}]",
        "mov r8,  qword ptr [rax + 0]",
        "mov r9,  qword ptr [rax + 8]",
        "mov r10, qword ptr [rax + 16]",
        "mov r12, qword ptr [rax + 32]",
        "mov r13, qword ptr [rax + 40]",
        "mov r14, qword ptr [rax + 48]",
        "mov r15, qword ptr [rax + 56]",
        "mov rbp, qword ptr [rax + 80]",
        "mov rbx, qword ptr [rax + 88]",
        "mov eax, 234",
        "syscall",
        ".globl X86_AFTER_SYSCALL",
        "X86_AFTER_SYSCALL:",
        // Save post GPRs without touching flags or red zone.
        "mov qword ptr [rip + X86_RUN + {post_gprs} + 104], rax",
        "lea rax, [rip + X86_RUN + {post_gprs}]",
        "mov qword ptr [rax + 0], r8",
        "mov qword ptr [rax + 8], r9",
        "mov qword ptr [rax + 16], r10",
        "mov qword ptr [rax + 24], r11",
        "mov qword ptr [rax + 32], r12",
        "mov qword ptr [rax + 40], r13",
        "mov qword ptr [rax + 48], r14",
        "mov qword ptr [rax + 56], r15",
        "mov qword ptr [rax + 64], rdi",
        "mov qword ptr [rax + 72], rsi",
        "mov qword ptr [rax + 80], rbp",
        "mov qword ptr [rax + 88], rbx",
        "mov qword ptr [rax + 96], rdx",
        "mov qword ptr [rax + 112], rcx",
        // Copy red zone out before pushfq touches [rsp - 8].
        "lea rax, [rip + X86_RUN + {post_redzone}]",
        ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
        "mov rcx, qword ptr [rsp - 128 + 8 * \\n]",
        "mov qword ptr [rax + 8 * \\n], rcx",
        ".endr",
        "pushfq",
        "pop qword ptr [rip + X86_RUN + {post_rflags}]",
        "cld",
        "stmxcsr dword ptr [rip + X86_RUN + {post_mxcsr}]",
        "fnstcw word ptr [rip + X86_RUN + {post_fcw}]",
        "fnstsw word ptr [rip + X86_RUN + {post_fsw}]",
        "fstp qword ptr [rip + X86_RUN + {post_st0}]",
        "lea rax, [rip + X86_RUN + {post_ymm}]",
        ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
        "vmovdqu ymmword ptr [rax + 32 * \\n], ymm\\n",
        ".endr",
        "fninit",
        "ldmxcsr dword ptr [rip + X86_RUN + {default_mxcsr}]",
        "mov rax, qword ptr [rip + X86_RUN + {post_gprs} + 104]",
        "mov rsp, qword ptr [rip + X86_RUN + {saved_rsp}]",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "ret",
        inspect = sym x86_inspect,
        saved_rsp = const offset_of!(RunState, saved_rsp),
        pre_rsp = const offset_of!(RunState, pre_rsp),
        pre_gprs = const offset_of!(RunState, pre_gprs),
        post_gprs = const offset_of!(RunState, post_gprs),
        post_rflags = const offset_of!(RunState, post_rflags),
        post_st0 = const offset_of!(RunState, post_st0),
        pre_mxcsr = const offset_of!(RunState, pre_mxcsr),
        post_mxcsr = const offset_of!(RunState, post_mxcsr),
        default_mxcsr = const offset_of!(RunState, default_mxcsr),
        clobber_mxcsr = const offset_of!(RunState, clobber_mxcsr),
        pre_fcw = const offset_of!(RunState, pre_fcw),
        post_fcw = const offset_of!(RunState, post_fcw),
        post_fsw = const offset_of!(RunState, post_fsw),
        clobber_fcw = const offset_of!(RunState, clobber_fcw),
        redzone_init = const offset_of!(RunState, redzone_init),
        post_redzone = const offset_of!(RunState, post_redzone),
        pre_ymm = const offset_of!(RunState, pre_ymm),
        post_ymm = const offset_of!(RunState, post_ymm),
        clobber_ymm = const offset_of!(RunState, clobber_ymm),
    );

    fn get_fs() -> u64 {
        let mut fs = 0u64;
        must(call(ARCH_PRCTL, [ARCH_GET_FS, &raw mut fs as u64]));
        fs
    }

    extern "C" fn x86_inspect() {
        // SAFETY: single-threaded; handler runs while frame is live on the stack.
        unsafe {
            let entry = &*(&raw const X86_ENTRY);
            let run = &*(&raw const X86_RUN);
            let seen = &mut *(&raw mut X86_SEEN);
            let uc = &mut *(entry.rdx as *mut UContext);
            seen.uc_flags = uc.flags;
            seen.uc_link = uc.link;
            seen.uc_rsp = uc.rsp;
            seen.uc_rip = uc.rip;
            seen.uc_eflags = uc.eflags;
            seen.uc_cs = uc.segments[0];
            seen.uc_ss = uc.segments[3];
            seen.uc_oldmask = uc.oldmask;
            seen.uc_mask = uc.mask;
            seen.uc_fpstate = uc.fpstate;
            if uc.fpstate != 0 {
                let sw = *((uc.fpstate + 464) as *const FpxSwBytes);
                seen.sw = sw;
                seen.magic2 = if sw.xstate_size >= 512 && sw.xstate_size <= 16384 {
                    *((uc.fpstate + u64::from(sw.xstate_size)) as *const u32)
                } else {
                    0
                };
            }
            let mode = MODE.load(Ordering::Relaxed);
            if mode == 0 {
                let fs_now = get_fs();
                seen.fs_ok = (fs_now == PRE_FS_BASE.load(Ordering::Relaxed)).into();
                let rz = core::slice::from_raw_parts((run.pre_rsp - 128) as *const u8, 128);
                seen.redzone_bad = rz
                    .iter()
                    .zip(run.redzone_init.iter())
                    .filter(|(a, b)| a != b)
                    .count() as u64;
            } else if mode == 1 {
                uc.general[4] = 0xfeed_face_cafe_babe;
                let fp = uc.fpstate as *mut u8;
                *(fp.add(208) as *mut [u64; 2]) = [0x1111_2222_3333_4444, 0x5555_6666_7777_8888];
                *(fp.add(624) as *mut [u64; 2]) = [0x9999_aaaa_bbbb_cccc, 0xdddd_eeee_ffff_0001];
                *(fp.add(512) as *mut u64) |= 6;
                uc.mask = only(SIGCONT);
            } else if mode == 2 {
                uc.fpstate = 0;
            }
        }
    }

    fn init_run(pid: u64, tid: u64) {
        // SAFETY: single-threaded setup before sending signal.
        unsafe {
            let run = &mut *(&raw mut X86_RUN);
            for (i, reg) in run.pre_gprs.iter_mut().enumerate() {
                *reg = pattern(i);
            }
            run.pre_gprs[8] = pid;
            run.pre_gprs[9] = tid;
            run.pre_gprs[12] = SIGUSR1;
            for (i, b) in run.redzone_init.iter_mut().enumerate() {
                *b = 0x80u8.wrapping_add(i as u8);
            }
            for i in 0..16 {
                run.pre_ymm[i] = [
                    pattern(100 + i * 4),
                    pattern(100 + i * 4 + 1),
                    pattern(100 + i * 4 + 2),
                    pattern(100 + i * 4 + 3),
                ];
            }
        }
    }

    pub fn sizes() {
        title(b"x86_64 frame sizes");
        say(
            b"  AT_MINSIGSTKSZ found ",
            MINSIGSTKSZ_FOUND.load(Ordering::Relaxed) as i64,
        );
        say(
            b"  AT_MINSIGSTKSZ ",
            MINSIGSTKSZ_VALUE.load(Ordering::Relaxed) as i64,
        );
        let [pid, tid] = [GETPID, GETTID].map(|c| must(call(c, [])));
        init_run(pid, tid);
        MODE.store(3, Ordering::Relaxed);
        Action {
            handler: x86_handler_entry as *const () as u64,
            flags: SA_SIGINFO | SA_RESTORER,
            restorer: back as *const () as u64,
            mask: 0,
        }
        .set(SIGUSR1);
        must(unsafe { x86_send_with_state(pid, tid, SIGUSR1) });
        // SAFETY: handler finished and populated X86_ENTRY/X86_SEEN.
        unsafe {
            let entry = &*(&raw const X86_ENTRY);
            let run = &*(&raw const X86_RUN);
            let seen = &*(&raw const X86_SEEN);
            say(b"  pre_sp - entry_sp ", (run.pre_rsp - entry.rsp) as i64);
            say(b"  ucontext - entry_sp ", (entry.rdx - entry.rsp) as i64);
            say(b"  siginfo - entry_sp ", (entry.rsi - entry.rsp) as i64);
            say(
                b"  fpstate - entry_sp ",
                (seen.uc_fpstate - entry.rsp) as i64,
            );
            say(
                b"  pre_sp - fpstate ",
                (run.pre_rsp - seen.uc_fpstate) as i64,
            );
            say(b"  magic1 ", seen.sw.magic1 as i64);
            say(b"  extended_size ", seen.sw.extended_size as i64);
            say(b"  xfeatures ", seen.sw.xfeatures as i64);
            say(b"  xstate_size ", seen.sw.xstate_size as i64);
            say(b"  magic2 ", seen.magic2 as i64);
        }
    }

    pub fn checks() {
        title(b"AT_MINSIGSTKSZ");
        let found = MINSIGSTKSZ_FOUND.load(Ordering::Relaxed);
        let minsz = MINSIGSTKSZ_VALUE.load(Ordering::Relaxed);
        say(b"  present ", found as i64);
        say(b"  multiple of 16 ", (minsz % 16 == 0).into());
        say(b"  at least 1292 ", (minsz >= 1292).into());
        say(b"  at most 65536 ", (minsz <= 65536).into());

        let [pid, tid] = [GETPID, GETTID].map(|c| must(call(c, [])));
        let old_fs = get_fs();
        let test_fs = 0x0000_1234_5678_9ab0u64;
        must(call(ARCH_PRCTL, [ARCH_SET_FS, test_fs]));
        PRE_FS_BASE.store(test_fs, Ordering::Relaxed);

        init_run(pid, tid);
        block_only(only(SIGUSR2));
        MODE.store(0, Ordering::Relaxed);
        Action {
            handler: x86_handler_entry as *const () as u64,
            flags: SA_SIGINFO | SA_RESTORER,
            restorer: back as *const () as u64,
            mask: only(SIGCONT),
        }
        .set(SIGUSR1);

        let answer = must(unsafe { x86_send_with_state(pid, tid, SIGUSR1) });
        let after_fs = get_fs();
        must(call(ARCH_PRCTL, [ARCH_SET_FS, old_fs]));

        // SAFETY: handler finished and populated X86_ENTRY/X86_SEEN/X86_RUN.
        unsafe {
            let entry = &*(&raw const X86_ENTRY);
            let run = &*(&raw const X86_RUN);
            let seen = &*(&raw const X86_SEEN);
            let after_syscall = &raw const X86_AFTER_SYSCALL as u64;

            title(b"handler entry layout and registers");
            say(b"  rdi is SIGUSR1 ", (entry.rdi == SIGUSR1).into());
            say(b"  rax is 0 ", (entry.rax == 0).into());
            say(b"  rsp mod 16 ", (entry.rsp % 16) as i64);
            say(
                b"  return address is restorer ",
                (entry.ret_addr == back as *const () as u64).into(),
            );
            say(b"  ucontext - rsp ", (entry.rdx - entry.rsp) as i64);
            say(b"  siginfo - rsp ", (entry.rsi - entry.rsp) as i64);
            say(b"  fpstate - rsp ", (seen.uc_fpstate - entry.rsp) as i64);
            say(b"  fpstate mod 64 ", (seen.uc_fpstate % 64) as i64);
            say(b"  ucontext flags ", seen.uc_flags as i64);
            say(b"  ucontext link is 0 ", (seen.uc_link == 0).into());
            say(b"  ucontext cs ", seen.uc_cs.into());
            say(b"  ucontext ss ", seen.uc_ss.into());
            say(
                b"  ucontext oldmask matches mask ",
                (seen.uc_oldmask == seen.uc_mask).into(),
            );
            say(
                b"  ucontext mask is SIGUSR2 ",
                (seen.uc_mask == only(SIGUSR2)).into(),
            );
            say(b"  magic1 matches ", (seen.sw.magic1 == 0x4650_5853).into());
            say(
                b"  xfeatures has x87+SSE+AVX ",
                (seen.sw.xfeatures & 7 == 7).into(),
            );
            say(b"  magic2 matches ", (seen.magic2 == 0x4650_5845).into());

            title(b"handler entry flags and vector state");
            say(b"  DF is clear ", (entry.rflags & 0x400 == 0).into());
            say(b"  entry flags ", (entry.rflags & 0xcd5) as i64);
            say(b"  entry mxcsr ", entry.mxcsr as i64);
            say(b"  entry fcw ", entry.fcw as i64);
            say(b"  entry fsw ", entry.fsw as i64);
            let nonzero_ymm = entry.ymm.as_flattened().iter().filter(|w| **w != 0).count();
            say(b"  entry nonzero ymm words ", nonzero_ymm as i64);
            say(b"  fs_base kept in handler ", seen.fs_ok as i64);
            say(
                b"  red zone bytes changed in handler ",
                seen.redzone_bad as i64,
            );

            title(b"restored state after rt_sigreturn");
            say(b"  tgkill answer ", answer as i64);
            say(
                b"  ucontext rip matches ",
                (seen.uc_rip == after_syscall).into(),
            );
            say(
                b"  ucontext rsp matches ",
                (seen.uc_rsp == run.pre_rsp).into(),
            );
            let mut gpr_bad = 0i64;
            for i in 0..15 {
                let want = match i {
                    3 => 0x683,
                    13 => 0,
                    14 => after_syscall,
                    _ => run.pre_gprs[i],
                };
                if run.post_gprs[i] != want {
                    gpr_bad += 1;
                }
            }
            say(b"  general registers wrong ", gpr_bad);
            say(
                b"  rflags CF+SF+DF restored ",
                (run.post_rflags & 0xcd5 == 0x481).into(),
            );
            say(
                b"  fs_base kept after return ",
                (after_fs == test_fs).into(),
            );
            let rz_bad = run
                .post_redzone
                .iter()
                .zip(run.redzone_init.iter())
                .filter(|(a, b)| a != b)
                .count();
            say(b"  red zone bytes changed after return ", rz_bad as i64);
            say(
                b"  mxcsr restored ",
                (run.post_mxcsr == run.pre_mxcsr).into(),
            );
            say(b"  fcw restored ", (run.post_fcw == run.pre_fcw).into());
            say(
                b"  st0 restored ",
                (run.post_st0 == 1.0f64.to_bits()).into(),
            );
            let ymm_bad = run
                .post_ymm
                .as_flattened()
                .iter()
                .zip(run.pre_ymm.as_flattened().iter())
                .filter(|(a, b)| a != b)
                .count();
            say(b"  ymm words wrong ", ymm_bad as i64);
        }

        // Mode 1: edit ucontext (r12, xmm3, ymm_hi[3], mask).
        title(b"handler edits ucontext");
        init_run(pid, tid);
        block_only(only(SIGUSR2));
        MODE.store(1, Ordering::Relaxed);
        must(unsafe { x86_send_with_state(pid, tid, SIGUSR1) });
        unsafe {
            let run = &*(&raw const X86_RUN);
            say(
                b"  r12 edited ",
                (run.post_gprs[4] == 0xfeed_face_cafe_babe).into(),
            );
            say(
                b"  xmm3 edited ",
                (run.post_ymm[3][0] == 0x1111_2222_3333_4444
                    && run.post_ymm[3][1] == 0x5555_6666_7777_8888)
                    .into(),
            );
            say(
                b"  ymm3 upper edited ",
                (run.post_ymm[3][2] == 0x9999_aaaa_bbbb_cccc
                    && run.post_ymm[3][3] == 0xdddd_eeee_ffff_0001)
                    .into(),
            );
            say(
                b"  mask edited to SIGCONT ",
                (blocked() == only(SIGCONT)).into(),
            );
        }

        // Mode 2: null fpstate resets vectors to fresh state.
        title(b"handler clears fpstate pointer");
        init_run(pid, tid);
        block_only(0);
        MODE.store(2, Ordering::Relaxed);
        must(unsafe { x86_send_with_state(pid, tid, SIGUSR1) });
        unsafe {
            let run = &*(&raw const X86_RUN);
            let nonzero = run
                .post_ymm
                .as_flattened()
                .iter()
                .filter(|w| **w != 0)
                .count();
            say(b"  nonzero ymm words ", nonzero as i64);
            say(b"  mxcsr reset ", run.post_mxcsr as i64);
            say(b"  fcw reset ", run.post_fcw as i64);
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod arch {
    use super::*;

    const FPSIMD_MAGIC: u32 = 0x4650_8001;

    #[repr(C)]
    struct UContext {
        flags: u64,
        link: u64,
        stack: SigStack,
        mask: u64,
        reserved: [u64; 16],
        fault: u64,
        general: [u64; 31],
        sp: u64,
        pc: u64,
        pstate: u64,
        _pad: u64,
        extra: [u8; 4096],
    }
    const _: () = {
        assert!(offset_of!(UContext, mask) == 40);
        assert!(offset_of!(UContext, fault) == 176);
        assert!(offset_of!(UContext, general) == 184);
        assert!(offset_of!(UContext, sp) == 432);
        assert!(offset_of!(UContext, pc) == 440);
        assert!(offset_of!(UContext, pstate) == 448);
        assert!(offset_of!(UContext, extra) == 464);
        assert!(size_of::<UContext>() == 4560);
    };

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RecordHeader {
        magic: u32,
        size: u32,
    }

    #[repr(C)]
    struct FpsimdRecord {
        magic: u32,
        size: u32,
        word_8: u32,
        word_12: u32,
        vregs: [[u64; 2]; 32],
    }
    const _: () = {
        assert!(size_of::<FpsimdRecord>() == 528);
    };

    #[repr(C, align(16))]
    struct EntryState {
        x0: u64,
        x1: u64,
        x2: u64,
        x29: u64,
        x30: u64,
        sp: u64,
        nzcv: u64,
        fpcr: u64,
        fpsr: u64,
        tpidr: u64,
        vregs: [[u64; 2]; 32],
    }

    #[repr(C)]
    struct SeenFrame {
        uc_flags: u64,
        uc_link: u64,
        uc_fault: u64,
        uc_mask: u64,
        uc_sp: u64,
        uc_pc: u64,
        uc_pstate: u64,
        frame_fp: u64,
        frame_lr: u64,
        fpsimd_present: u64,
        fpsimd_offset: u64,
        fpsimd_word_8: u32,
        fpsimd_word_12: u32,
        fpsimd_saved_bad: u64,
        record_count: usize,
        records: [(u64, u32, u32); 16],
    }

    #[repr(C, align(16))]
    struct RunState {
        pre_sp: u64,
        pre_gprs: [u64; 31],
        post_gprs: [u64; 31],
        post_nzcv: u64,
        post_fpcr: u64,
        post_fpsr: u64,
        post_tpidr: u64,
        pre_vregs: [[u64; 2]; 32],
        post_vregs: [[u64; 2]; 32],
        clobber_vregs: [[u64; 2]; 32],
    }

    const PRE_FPCR: u64 = 0x00c0_0000;
    const PRE_FPSR: u64 = 0x0000_001f;
    const TEST_TPIDR: u64 = 0x1122_3344_5566_7788;

    #[unsafe(no_mangle)]
    static mut ARM_ENTRY: EntryState = EntryState {
        x0: 0,
        x1: 0,
        x2: 0,
        x29: 0,
        x30: 0,
        sp: 0,
        nzcv: 0,
        fpcr: 0,
        fpsr: 0,
        tpidr: 0,
        vregs: [[0; 2]; 32],
    };

    static mut ARM_SEEN: SeenFrame = SeenFrame {
        uc_flags: 0,
        uc_link: 0,
        uc_fault: 0,
        uc_mask: 0,
        uc_sp: 0,
        uc_pc: 0,
        uc_pstate: 0,
        frame_fp: 0,
        frame_lr: 0,
        fpsimd_present: 0,
        fpsimd_offset: 0,
        fpsimd_word_8: 0,
        fpsimd_word_12: 0,
        fpsimd_saved_bad: 0,
        record_count: 0,
        records: [(0, 0, 0); 16],
    };

    #[unsafe(no_mangle)]
    static mut ARM_RUN: RunState = RunState {
        pre_sp: 0,
        pre_gprs: [0; 31],
        post_gprs: [0; 31],
        post_nzcv: 0,
        post_fpcr: 0,
        post_fpsr: 0,
        post_tpidr: 0,
        pre_vregs: [[0; 2]; 32],
        post_vregs: [[0; 2]; 32],
        clobber_vregs: [[0xeeee_eeee_eeee_eeee; 2]; 32],
    };

    static MODE: AtomicU64 = AtomicU64::new(0);

    unsafe extern "C" {
        fn arm_handler_entry();
        fn arm_send_with_state(pid: u64, tid: u64, sig: u64) -> i64;
        static ARM_AFTER_SVC: u8;
    }

    core::arch::global_asm!(
        ".arch_extension fp",
        ".arch_extension simd",
        ".globl arm_handler_entry",
        "arm_handler_entry:",
        "adrp x9, ARM_ENTRY",
        "add x9, x9, :lo12:ARM_ENTRY",
        "str x0, [x9, #{e_x0}]",
        "str x1, [x9, #{e_x1}]",
        "str x2, [x9, #{e_x2}]",
        "str x29, [x9, #{e_x29}]",
        "str x30, [x9, #{e_x30}]",
        "mov x10, sp",
        "str x10, [x9, #{e_sp}]",
        "mrs x10, nzcv",
        "str x10, [x9, #{e_nzcv}]",
        "mrs x10, fpcr",
        "str x10, [x9, #{e_fpcr}]",
        "mrs x10, fpsr",
        "str x10, [x9, #{e_fpsr}]",
        "mrs x10, tpidr_el0",
        "str x10, [x9, #{e_tpidr}]",
        "add x10, x9, #{e_vregs}",
        ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        "str q\\n, [x10, #16 * \\n]",
        ".endr",
        "stp x29, x30, [sp, #-16]!",
        "bl {inspect}",
        "ldp x29, x30, [sp], #16",
        "adrp x9, ARM_RUN",
        "add x9, x9, :lo12:ARM_RUN",
        "add x10, x9, #{clobber_vregs}",
        ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        "ldr q\\n, [x10, #16 * \\n]",
        ".endr",
        "movz x10, #0x40, lsl #16",
        "msr fpcr, x10",
        "mov x10, #0x08",
        "msr fpsr, x10",
        "ret",

        ".globl arm_send_with_state",
        "arm_send_with_state:",
        "stp x29, x30, [sp, #-192]!",
        "stp x19, x20, [sp, #16]",
        "stp x21, x22, [sp, #32]",
        "stp x23, x24, [sp, #48]",
        "stp x25, x26, [sp, #64]",
        "stp x27, x28, [sp, #80]",
        "stp d8, d9, [sp, #96]",
        "stp d10, d11, [sp, #112]",
        "stp d12, d13, [sp, #128]",
        "stp d14, d15, [sp, #144]",
        "mrs x9, tpidr_el0",
        "str x9, [sp, #160]",
        "adrp x9, ARM_RUN",
        "add x9, x9, :lo12:ARM_RUN",
        "mov x10, sp",
        "str x10, [x9, #{pre_sp}]",
        "ldr x10, ={test_tpidr}",
        "msr tpidr_el0, x10",
        "add x10, x9, #{pre_vregs}",
        ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        "ldr q\\n, [x10, #16 * \\n]",
        ".endr",
        "movz x10, #0xc0, lsl #16",
        "msr fpcr, x10",
        "mov x10, #0x1f",
        "msr fpsr, x10",
        "movz x10, #0xa000, lsl #16",
        "msr nzcv, x10",
        "add x9, x9, #{pre_gprs}",
        ".irp n, 3,4,5,6,7,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30",
        "ldr x\\n, [x9, #8 * \\n]",
        ".endr",
        "ldr x9, [x9, #8 * 9]",
        "mov x8, #131",
        "svc #0",
        ".globl ARM_AFTER_SVC",
        "ARM_AFTER_SVC:",
        "str x9, [sp, #168]",
        "adrp x9, ARM_RUN",
        "add x9, x9, :lo12:ARM_RUN",
        "add x9, x9, #{post_gprs}",
        ".irp n, 0,1,2,3,4,5,6,7,8,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30",
        "str x\\n, [x9, #8 * \\n]",
        ".endr",
        "ldr x10, [sp, #168]",
        "str x10, [x9, #8 * 9]",
        "adrp x9, ARM_RUN",
        "add x9, x9, :lo12:ARM_RUN",
        "mrs x10, nzcv",
        "str x10, [x9, #{post_nzcv}]",
        "mrs x10, fpcr",
        "str x10, [x9, #{post_fpcr}]",
        "mrs x10, fpsr",
        "str x10, [x9, #{post_fpsr}]",
        "mrs x10, tpidr_el0",
        "str x10, [x9, #{post_tpidr}]",
        "add x10, x9, #{post_vregs}",
        ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        "str q\\n, [x10, #16 * \\n]",
        ".endr",
        "msr fpcr, xzr",
        "msr fpsr, xzr",
        "ldr x10, [sp, #160]",
        "msr tpidr_el0, x10",
        "ldr x0, [x9, #{post_gprs}]",
        "ldp d14, d15, [sp, #144]",
        "ldp d12, d13, [sp, #128]",
        "ldp d10, d11, [sp, #112]",
        "ldp d8, d9, [sp, #96]",
        "ldp x27, x28, [sp, #80]",
        "ldp x25, x26, [sp, #64]",
        "ldp x23, x24, [sp, #48]",
        "ldp x21, x22, [sp, #32]",
        "ldp x19, x20, [sp, #16]",
        "ldp x29, x30, [sp], #192",
        "ret",
        inspect = sym arm_inspect,
        test_tpidr = const TEST_TPIDR,
        e_x0 = const offset_of!(EntryState, x0),
        e_x1 = const offset_of!(EntryState, x1),
        e_x2 = const offset_of!(EntryState, x2),
        e_x29 = const offset_of!(EntryState, x29),
        e_x30 = const offset_of!(EntryState, x30),
        e_sp = const offset_of!(EntryState, sp),
        e_nzcv = const offset_of!(EntryState, nzcv),
        e_fpcr = const offset_of!(EntryState, fpcr),
        e_fpsr = const offset_of!(EntryState, fpsr),
        e_tpidr = const offset_of!(EntryState, tpidr),
        e_vregs = const offset_of!(EntryState, vregs),
        pre_sp = const offset_of!(RunState, pre_sp),
        pre_gprs = const offset_of!(RunState, pre_gprs),
        post_gprs = const offset_of!(RunState, post_gprs),
        post_nzcv = const offset_of!(RunState, post_nzcv),
        post_fpcr = const offset_of!(RunState, post_fpcr),
        post_fpsr = const offset_of!(RunState, post_fpsr),
        post_tpidr = const offset_of!(RunState, post_tpidr),
        pre_vregs = const offset_of!(RunState, pre_vregs),
        post_vregs = const offset_of!(RunState, post_vregs),
        clobber_vregs = const offset_of!(RunState, clobber_vregs),
    );

    fn find_fpsimd(uc: &mut UContext) -> Option<(usize, &mut FpsimdRecord)> {
        let mut off = 0usize;
        while off + 8 <= uc.extra.len() {
            // SAFETY: aligned to 16 inside 4096-byte extra array.
            let hdr = unsafe { &*(uc.extra.as_ptr().add(off) as *const RecordHeader) };
            if hdr.magic == 0 && hdr.size == 0 {
                return None;
            }
            if hdr.magic == FPSIMD_MAGIC && hdr.size as usize == size_of::<FpsimdRecord>() {
                // SAFETY: verified size and bounds.
                let rec = unsafe { &mut *(uc.extra.as_mut_ptr().add(off) as *mut FpsimdRecord) };
                return Some((off, rec));
            }
            if hdr.size < 8 || off + hdr.size as usize > uc.extra.len() {
                return None;
            }
            off += hdr.size as usize;
        }
        None
    }

    extern "C" fn arm_inspect() {
        // SAFETY: single-threaded; handler runs while frame is live on the stack.
        unsafe {
            let entry = &*(&raw const ARM_ENTRY);
            let run = &*(&raw const ARM_RUN);
            let seen = &mut *(&raw mut ARM_SEEN);
            let uc = &mut *(entry.x2 as *mut UContext);
            seen.uc_flags = uc.flags;
            seen.uc_link = uc.link;
            seen.uc_fault = uc.fault;
            seen.uc_mask = uc.mask;
            seen.uc_sp = uc.sp;
            seen.uc_pc = uc.pc;
            seen.uc_pstate = uc.pstate;
            if entry.x29 != 0 {
                let fp_pair = *(entry.x29 as *const [u64; 2]);
                seen.frame_fp = fp_pair[0];
                seen.frame_lr = fp_pair[1];
            }
            // Snapshot tagged records while live on stack.
            seen.record_count = 0;
            let mut off = 0usize;
            while off + 8 <= uc.extra.len() && seen.record_count < seen.records.len() {
                let hdr = *(uc.extra.as_ptr().add(off) as *const RecordHeader);
                seen.records[seen.record_count] = ((464 + off) as u64, hdr.magic, hdr.size);
                seen.record_count += 1;
                if hdr.magic == 0 && hdr.size == 0 {
                    break;
                }
                if hdr.size < 8 || off + hdr.size as usize > uc.extra.len() {
                    break;
                }
                off += hdr.size as usize;
            }
            if let Some((off, fp)) = find_fpsimd(uc) {
                seen.fpsimd_present = 1;
                seen.fpsimd_offset = (464 + off) as u64;
                seen.fpsimd_word_8 = fp.word_8;
                seen.fpsimd_word_12 = fp.word_12;
                seen.fpsimd_saved_bad = fp
                    .vregs
                    .as_flattened()
                    .iter()
                    .zip(run.pre_vregs.as_flattened().iter())
                    .filter(|(a, b)| a != b)
                    .count() as u64;
                if MODE.load(Ordering::Relaxed) == 1 {
                    fp.vregs[3] = [0x1111_2222_3333_4444, 0x5555_6666_7777_8888];
                    fp.word_8 = 0x04;
                    fp.word_12 = 0x0080_0000;
                }
            } else {
                seen.fpsimd_present = 0;
            }
            if MODE.load(Ordering::Relaxed) == 1 {
                uc.general[19] = 0xfeed_face_cafe_babe;
                uc.mask = only(SIGCONT);
            }
        }
    }

    fn init_run(pid: u64, tid: u64) {
        // SAFETY: single-threaded setup before sending signal.
        unsafe {
            let run = &mut *(&raw mut ARM_RUN);
            for (i, reg) in run.pre_gprs.iter_mut().enumerate() {
                *reg = pattern(i);
            }
            run.pre_gprs[0] = pid;
            run.pre_gprs[1] = tid;
            run.pre_gprs[2] = SIGUSR1;
            run.pre_gprs[8] = TGKILL;
            for i in 0..32 {
                run.pre_vregs[i] = [pattern(100 + i * 2), pattern(100 + i * 2 + 1)];
            }
        }
    }

    pub fn sizes() {
        title(b"aarch64 frame sizes");
        say(
            b"  AT_MINSIGSTKSZ found ",
            MINSIGSTKSZ_FOUND.load(Ordering::Relaxed) as i64,
        );
        say(
            b"  AT_MINSIGSTKSZ ",
            MINSIGSTKSZ_VALUE.load(Ordering::Relaxed) as i64,
        );
        let [pid, tid] = [GETPID, GETTID].map(|c| must(call(c, [])));
        init_run(pid, tid);
        MODE.store(3, Ordering::Relaxed);
        Action {
            handler: arm_handler_entry as *const () as u64,
            flags: SA_SIGINFO | SA_RESTORER,
            restorer: back as *const () as u64,
            mask: 0,
        }
        .set(SIGUSR1);
        must(unsafe { arm_send_with_state(pid, tid, SIGUSR1) });
        // SAFETY: handler finished and populated ARM_ENTRY/ARM_SEEN.
        unsafe {
            let entry = &*(&raw const ARM_ENTRY);
            let run = &*(&raw const ARM_RUN);
            let seen = &*(&raw const ARM_SEEN);
            let after_svc = &raw const ARM_AFTER_SVC as u64;
            say(b"  pre_sp - entry_sp ", (run.pre_sp - entry.sp) as i64);
            say(b"  siginfo - entry_sp ", (entry.x1 - entry.sp) as i64);
            say(b"  ucontext - entry_sp ", (entry.x2 - entry.sp) as i64);
            say(b"  x29 - entry_sp ", (entry.x29 - entry.sp) as i64);
            say(
                b"  frame[0] == pre_x29 ",
                (seen.frame_fp == run.pre_gprs[29]).into(),
            );
            say(
                b"  frame[1] == pre_x30 ",
                (seen.frame_lr == run.pre_gprs[30]).into(),
            );
            say(
                b"  frame[1] == pre_pc ",
                (seen.frame_lr == after_svc).into(),
            );
            for i in 0..seen.record_count {
                let (off, magic, size) = seen.records[i];
                say(b"  record offset ", off as i64);
                say(b"    magic ", magic as i64);
                say(b"    size ", size as i64);
                if magic == FPSIMD_MAGIC {
                    say(b"    fpsimd +8 ", seen.fpsimd_word_8 as i64);
                    say(b"    fpsimd +12 ", seen.fpsimd_word_12 as i64);
                }
            }
        }
    }

    pub fn checks() {
        title(b"AT_MINSIGSTKSZ");
        let found = MINSIGSTKSZ_FOUND.load(Ordering::Relaxed);
        let minsz = MINSIGSTKSZ_VALUE.load(Ordering::Relaxed);
        say(b"  present ", found as i64);
        say(b"  multiple of 16 ", (minsz % 16 == 0).into());
        say(b"  at least 4704 ", (minsz >= 4704).into());
        say(b"  at most 65536 ", (minsz <= 65536).into());

        let [pid, tid] = [GETPID, GETTID].map(|c| must(call(c, [])));
        init_run(pid, tid);
        block_only(only(SIGUSR2));
        MODE.store(0, Ordering::Relaxed);
        Action {
            handler: arm_handler_entry as *const () as u64,
            flags: SA_SIGINFO | SA_RESTORER,
            restorer: back as *const () as u64,
            mask: only(SIGCONT),
        }
        .set(SIGUSR1);

        let answer = must(unsafe { arm_send_with_state(pid, tid, SIGUSR1) });

        // SAFETY: handler finished and populated ARM_ENTRY/ARM_SEEN/ARM_RUN.
        unsafe {
            let entry = &*(&raw const ARM_ENTRY);
            let run = &*(&raw const ARM_RUN);
            let seen = &*(&raw const ARM_SEEN);
            let after_svc = &raw const ARM_AFTER_SVC as u64;

            title(b"handler entry layout and registers");
            say(b"  x0 is SIGUSR1 ", (entry.x0 == SIGUSR1).into());
            say(b"  sp mod 16 ", (entry.sp % 16) as i64);
            say(
                b"  x30 is restorer ",
                (entry.x30 == back as *const () as u64).into(),
            );
            say(b"  siginfo - sp ", (entry.x1 - entry.sp) as i64);
            say(b"  ucontext - sp ", (entry.x2 - entry.sp) as i64);
            say(b"  x29 - sp ", (entry.x29 - entry.sp) as i64);
            say(
                b"  frame[0] is pre_x29 ",
                (seen.frame_fp == run.pre_gprs[29]).into(),
            );
            say(
                b"  frame[1] is pre_x30 ",
                (seen.frame_lr == run.pre_gprs[30]).into(),
            );
            say(
                b"  frame[1] is pre_pc ",
                (seen.frame_lr == after_svc).into(),
            );
            say(b"  ucontext flags ", seen.uc_flags as i64);
            say(b"  ucontext link is 0 ", (seen.uc_link == 0).into());
            say(b"  ucontext fault is 0 ", (seen.uc_fault == 0).into());
            say(
                b"  ucontext mask is SIGUSR2 ",
                (seen.uc_mask == only(SIGUSR2)).into(),
            );
            say(b"  fpsimd present ", seen.fpsimd_present as i64);
            say(b"  fpsimd offset in ucontext ", seen.fpsimd_offset as i64);
            say(
                b"  fpsimd +8 is pre_fpsr ",
                (u64::from(seen.fpsimd_word_8) == PRE_FPSR).into(),
            );
            say(
                b"  fpsimd +12 is pre_fpcr ",
                (u64::from(seen.fpsimd_word_12) == PRE_FPCR).into(),
            );
            say(b"  fpsimd saved words wrong ", seen.fpsimd_saved_bad as i64);

            title(b"handler entry flags and vector state");
            say(b"  entry nzcv >> 28 ", (entry.nzcv >> 28) as i64);
            say(b"  entry fpcr ", entry.fpcr as i64);
            say(b"  entry fpsr ", entry.fpsr as i64);
            let nonzero_v = entry
                .vregs
                .as_flattened()
                .iter()
                .filter(|w| **w != 0)
                .count();
            let same_v = entry
                .vregs
                .as_flattened()
                .iter()
                .zip(run.pre_vregs.as_flattened().iter())
                .filter(|(a, b)| a == b)
                .count();
            say(b"  entry nonzero vreg words ", nonzero_v as i64);
            say(b"  entry vreg words equal to pre ", same_v as i64);
            say(
                b"  tpidr kept in handler ",
                (entry.tpidr == TEST_TPIDR).into(),
            );

            title(b"restored state after rt_sigreturn");
            say(b"  tgkill answer ", answer as i64);
            say(b"  ucontext pc matches ", (seen.uc_pc == after_svc).into());
            say(b"  ucontext sp matches ", (seen.uc_sp == run.pre_sp).into());
            say(b"  ucontext pstate >> 28 ", (seen.uc_pstate >> 28) as i64);
            let mut gpr_bad = 0i64;
            for i in 0..31 {
                let want = if i == 0 { 0 } else { run.pre_gprs[i] };
                if run.post_gprs[i] != want {
                    gpr_bad += 1;
                }
            }
            say(b"  general registers wrong ", gpr_bad);
            say(b"  nzcv restored ", (run.post_nzcv >> 28 == 0xa).into());
            say(
                b"  tpidr kept after return ",
                (run.post_tpidr == TEST_TPIDR).into(),
            );
            say(b"  fpcr restored ", (run.post_fpcr == PRE_FPCR).into());
            say(b"  fpsr restored ", (run.post_fpsr == PRE_FPSR).into());
            let v_bad = run
                .post_vregs
                .as_flattened()
                .iter()
                .zip(run.pre_vregs.as_flattened().iter())
                .filter(|(a, b)| a != b)
                .count();
            say(b"  vreg words wrong ", v_bad as i64);
        }

        // Mode 1: edit ucontext (x19, v3, fpcr, fpsr, mask).
        title(b"handler edits ucontext");
        init_run(pid, tid);
        block_only(only(SIGUSR2));
        MODE.store(1, Ordering::Relaxed);
        must(unsafe { arm_send_with_state(pid, tid, SIGUSR1) });
        unsafe {
            let run = &*(&raw const ARM_RUN);
            say(
                b"  x19 edited ",
                (run.post_gprs[19] == 0xfeed_face_cafe_babe).into(),
            );
            say(
                b"  v3 edited ",
                (run.post_vregs[3] == [0x1111_2222_3333_4444, 0x5555_6666_7777_8888]).into(),
            );
            say(b"  fpsr edited ", (run.post_fpsr == 0x04).into());
            say(b"  fpcr edited ", (run.post_fpcr == 0x0080_0000).into());
            say(
                b"  mask edited to SIGCONT ",
                (blocked() == only(SIGCONT)).into(),
            );
        }
    }
}

fn nested_and_flags() {
    title(b"nested handlers");
    extern "C" fn inner(_: i32) {
        title(b"  in inner");
    }
    extern "C" fn outer(_: i32) {
        title(b"  in outer before inner");
        send(SIGUSR2);
        title(b"  in outer after inner");
    }
    block_only(0);
    Action {
        handler: outer as *const () as u64,
        flags: SA_RESTORER,
        restorer: back as *const () as u64,
        mask: 0,
    }
    .set(SIGUSR1);
    Action {
        handler: inner as *const () as u64,
        flags: SA_RESTORER,
        restorer: back as *const () as u64,
        mask: 0,
    }
    .set(SIGUSR2);
    send(SIGUSR1);
    say(b"  blocked after nested ", blocked() as i64);

    title(b"SA_RESETHAND and SA_NODEFER");
    extern "C" fn check_flags(_: i32) {
        let mut old = Action {
            handler: 99,
            flags: 99,
            restorer: 99,
            mask: 99,
        };
        must(call(
            RT_SIGACTION,
            [SIGUSR1, 0, &raw mut old as u64, SET_LEN],
        ));
        say(b"  reset to default ", (old.handler == DEFAULT).into());
        say(
            b"  SIGUSR1 not blocked ",
            (blocked() & only(SIGUSR1) == 0).into(),
        );
    }
    Action {
        handler: check_flags as *const () as u64,
        flags: SA_RESTORER | SA_RESETHAND | SA_NODEFER,
        restorer: back as *const () as u64,
        mask: only(SIGCONT),
    }
    .set(SIGUSR1);
    send(SIGUSR1);
    say(b"  blocked after return ", blocked() as i64);
}

fn run(part: &[u8]) {
    block_only(0);
    match part {
        b"" => {
            arch::checks();
            nested_and_flags();
        }
        b"sizes" => arch::sizes(),
        _ => {
            title(b"this program has no such part");
            exit(2)
        }
    }
}
