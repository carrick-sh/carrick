#![no_std]
#![no_main]

//! Bad signal frames and forged `rt_sigreturn` contexts on both CPUs: no room on the stack, overflowing an altstack while
//! already on it, keeping the old mask when frame setup fails, `rt_sigreturn` with nothing on the stack, and every forbidden
//! value that `rt_sigreturn` must refuse or silently ignore.

use core::{
    mem::offset_of,
    sync::atomic::{AtomicU64, Ordering},
};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

const SA_ONSTACK: u64 = 0x0800_0000;
const READ: u64 = 1;
const WRITE: u64 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct Stack {
    at: u64,
    flags: u32,
    gap: u32,
    size: u64,
}
const PAGES: u64 = 16;
const SIZE: u64 = PAGES * PAGE as u64;
impl Stack {
    #[track_caller]
    fn with(rights: u64) -> Stack {
        const PRIVATE_ANONYMOUS: u64 = 0x22;
        let args = [0, SIZE, rights, PRIVATE_ANONYMOUS, u64::MAX, 0];
        Stack {
            at: must(call(MMAP, args)),
            flags: 0,
            gap: 0,
            size: SIZE,
        }
    }
    #[track_caller]
    fn set(&self) {
        must(call(SIGALTSTACK, [&raw const *self as u64, 0]));
    }
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
struct Context {
    flags: u64,
    link: u64,
    stack: Stack,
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
#[cfg(target_arch = "aarch64")]
#[repr(C)]
struct Context {
    flags: u64,
    link: u64,
    stack: Stack,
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
    if cfg!(target_arch = "x86_64") {
        assert!(offset_of!(Context, mask) == 296);
    } else {
        assert!(offset_of!(Context, mask) == 40);
    }
};

type Handler = extern "C" fn(i32, &Info, &mut Context);
fn hears(signal: u64, handler: Handler, flags: u64, mask: u64) {
    Action {
        handler: handler as *const () as u64,
        mask,
        ..Action::heard(flags)
    }
    .set(signal)
}

fn with_a_stack_at(top: u64, nr: u64, args: [u64; 3]) -> i64 {
    let answer: i64;
    // SAFETY: the call uses no stack; afterwards the old stack pointer is restored.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "xchg rsp, {top}",
            "syscall",
            "xchg rsp, {top}",
            top = inout(reg) top => _,
            inout("rax") nr => answer,
            in("rdi") args[0],
            in("rsi") args[1],
            in("rdx") args[2],
            out("rcx") _,
            out("r11") _,
        );
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!(
            "mov {old}, sp",
            "mov sp, {top}",
            "svc #0",
            "mov sp, {old}",
            old = out(reg) _,
            top = in(reg) top,
            in("x8") nr,
            inout("x0") args[0] => answer,
            in("x1") args[1],
            in("x2") args[2],
        );
    }
    answer
}

fn a_child(words: &[u8], does: impl FnOnce()) {
    title(words);
    let child = fork();
    if child == 0 {
        does();
        exit(0)
    }
    say(b"    it ends with ", (end_of(child) & !128).into());
}

fn me(signal: u64) -> [u64; 3] {
    let [pid, tid] = [GETPID, GETTID].map(|c| must(call(c, [])));
    [pid, tid, signal]
}

/// Frame setup fails: old mask must stay intact when SIGSEGV runs instead, and overflows on altstack or near 0 must fail.
fn frame_build_failures() {
    static USR1_RAN: AtomicU64 = AtomicU64::new(0);
    extern "C" fn usr1(_: i32, _: &Info, _: &mut Context) {
        USR1_RAN.fetch_add(1, Ordering::SeqCst);
    }
    extern "C" fn segv_checks_mask(sig: i32, info: &Info, uc: &mut Context) {
        say(b"      signal ", sig.into());
        say(b"      code ", info.code.into());
        let addr = info.pid as u32 as u64 | u64::from(info.uid) << 32;
        say(b"      address ", addr as i64);
        say_set(b"      context mask ", uc.mask);
        say_set(b"      blocked in SIGSEGV ", blocked());
        exit(5)
    }

    title(b"frame setup fails with SIGUSR2 blocked and SIGUSR1 wanting SIGCONT");
    a_child(b"  read-only altstack, SIGSEGV on main stack", || {
        let ro = Stack::with(READ);
        ro.set();
        hears(SIGSEGV, segv_checks_mask, 0, 0);
        hears(SIGUSR1, usr1, SA_ONSTACK, only(SIGCONT));
        block_only(only(SIGUSR2));
        send(SIGUSR1);
        say(
            b"      SIGUSR1 ran ",
            USR1_RAN.load(Ordering::SeqCst) as i64,
        );
    });

    a_child(
        b"  stack pointer near zero, SIGSEGV on good altstack",
        || {
            let good = Stack::with(READ | WRITE);
            good.set();
            hears(SIGSEGV, segv_checks_mask, SA_ONSTACK, 0);
            hears(SIGUSR1, usr1, 0, only(SIGCONT));
            block_only(only(SIGUSR2));
            with_a_stack_at(16, TGKILL, me(SIGUSR1));
        },
    );

    a_child(
        b"  second signal on altstack overflows into writable memory below",
        || {
            // Four writable pages; altstack is the upper two pages so memory below alt.at is mapped RW.
            const PRIVATE_ANONYMOUS: u64 = 0x22;
            let base = must(call(
                MMAP,
                [
                    0,
                    4 * PAGE as u64,
                    READ | WRITE,
                    PRIVATE_ANONYMOUS,
                    u64::MAX,
                    0,
                ],
            ));
            static ALT_BASE: AtomicU64 = AtomicU64::new(0);
            ALT_BASE.store(base + 2 * PAGE as u64, Ordering::SeqCst);
            let alt = Stack {
                at: base + 2 * PAGE as u64,
                flags: 0,
                gap: 0,
                size: 2 * PAGE as u64,
            };
            alt.set();
            extern "C" fn trigger_overflow(_: i32, _: &Info, _: &mut Context) {
                let low = ALT_BASE.load(Ordering::SeqCst) + 256;
                with_a_stack_at(low, TGKILL, me(SIGUSR2));
                title(b"      should not have fit");
                exit(9)
            }
            hears(SIGUSR2, usr1, SA_ONSTACK, 0);
            hears(SIGUSR1, trigger_overflow, SA_ONSTACK, 0);
            send(SIGUSR1);
        },
    );

    a_child(
        b"  second signal on altstack overflows into unmapped page below",
        || {
            // Four pages; unmap the lower two so only the altstack itself is mapped.
            const PRIVATE_ANONYMOUS: u64 = 0x22;
            let base = must(call(
                MMAP,
                [
                    0,
                    4 * PAGE as u64,
                    READ | WRITE,
                    PRIVATE_ANONYMOUS,
                    u64::MAX,
                    0,
                ],
            ));
            must(call(MUNMAP, [base, 2 * PAGE as u64]));
            static ALT_BASE: AtomicU64 = AtomicU64::new(0);
            ALT_BASE.store(base + 2 * PAGE as u64, Ordering::SeqCst);
            let alt = Stack {
                at: base + 2 * PAGE as u64,
                flags: 0,
                gap: 0,
                size: 2 * PAGE as u64,
            };
            alt.set();
            extern "C" fn trigger_overflow(_: i32, _: &Info, _: &mut Context) {
                let low = ALT_BASE.load(Ordering::SeqCst) + 256;
                with_a_stack_at(low, TGKILL, me(SIGUSR2));
                title(b"      should not have fit");
                exit(9)
            }
            hears(SIGUSR2, usr1, SA_ONSTACK, 0);
            hears(SIGUSR1, trigger_overflow, SA_ONSTACK, 0);
            send(SIGUSR1);
        },
    );

    title(b"frame setup fails with SIGSEGV blocked, ignored, on same bad stack, or recursive");
    let unmapped = Stack::with(READ);
    must(call(MUNMAP, [unmapped.at, SIZE]));
    a_child(b"  SIGSEGV blocked", || {
        unmapped.set();
        hears(SIGSEGV, segv_checks_mask, 0, 0);
        hears(SIGUSR1, usr1, SA_ONSTACK, 0);
        block_only(only(SIGSEGV));
        send(SIGUSR1);
    });
    a_child(b"  SIGSEGV ignored", || {
        unmapped.set();
        Action::plain(IGNORE).set(SIGSEGV);
        hears(SIGUSR1, usr1, SA_ONSTACK, 0);
        send(SIGUSR1);
    });
    a_child(b"  SIGSEGV on same bad altstack", || {
        unmapped.set();
        hears(SIGSEGV, segv_checks_mask, SA_ONSTACK, 0);
        hears(SIGUSR1, usr1, SA_ONSTACK, 0);
        send(SIGUSR1);
    });
    a_child(b"  SIGSEGV itself on bad altstack", || {
        unmapped.set();
        hears(SIGSEGV, segv_checks_mask, SA_ONSTACK, 0);
        send(SIGSEGV);
    });

    title(b"rt_sigreturn with unmapped stack");
    a_child(b"  default SIGSEGV", || {
        with_a_stack_at(unmapped.at, RT_SIGRETURN, [0; 3]);
    });
    a_child(b"  SIGSEGV handler on good altstack", || {
        let good = Stack::with(READ | WRITE);
        good.set();
        hears(SIGSEGV, segv_checks_mask, SA_ONSTACK, 0);
        with_a_stack_at(unmapped.at, RT_SIGRETURN, [0; 3]);
    });
}

type Change = fn(&mut Context, u64);

fn rt_sigreturn_child(words: &[u8], value: u64, with_handler: bool, change: Change) {
    static CHANGE: AtomicU64 = AtomicU64::new(0);
    static VALUE: AtomicU64 = AtomicU64::new(0);
    static FRAME_SP: AtomicU64 = AtomicU64::new(0);
    extern "C" fn mutates(_: i32, info: &Info, uc: &mut Context) {
        FRAME_SP.store(&raw const *info as u64, Ordering::SeqCst);
        // SAFETY: `CHANGE` holds a `Change` function pointer.
        let change = unsafe { core::mem::transmute::<u64, Change>(CHANGE.load(Ordering::SeqCst)) };
        change(uc, VALUE.load(Ordering::SeqCst));
    }
    extern "C" fn on_segv(sig: i32, info: &Info, _: &mut Context) {
        say(b"      signal ", sig.into());
        say(b"      code ", info.code.into());
        let addr = info.pid as u32 as u64 | u64::from(info.uid) << 32;
        let frame = FRAME_SP.load(Ordering::SeqCst);
        if addr == 0 {
            say(b"      address ", 0);
        } else {
            let delta = addr.wrapping_sub(frame);
            if delta < 65536 {
                say(b"      address from frame ", delta as i64);
            } else {
                title(b"      address other");
            }
        }
        exit(5)
    }
    a_child(words, || {
        CHANGE.store(change as *const () as u64, Ordering::SeqCst);
        VALUE.store(value, Ordering::SeqCst);
        if with_handler {
            Stack::with(READ | WRITE).set();
            hears(SIGSEGV, on_segv, SA_ONSTACK, 0);
        }
        hears(SIGUSR1, mutates, 0, 0);
        send(SIGUSR1);
        title(b"      it goes on");
    });
}

#[cfg(target_arch = "x86_64")]
mod arch {
    use super::*;

    fn send_with_flags(set_mask: u64, clear_mask: u64) -> u64 {
        static SET: AtomicU64 = AtomicU64::new(0);
        static CLEAR: AtomicU64 = AtomicU64::new(0);
        extern "C" fn edit(_: i32, _: &Info, uc: &mut Context) {
            uc.eflags |= SET.load(Ordering::SeqCst);
            uc.eflags &= !CLEAR.load(Ordering::SeqCst);
        }
        SET.store(set_mask, Ordering::SeqCst);
        CLEAR.store(clear_mask, Ordering::SeqCst);
        hears(SIGUSR1, edit, 0, 0);
        let [pid, tid] = [GETPID, GETTID].map(|c| must(call(c, [])));
        let after: u64;
        let ans: i64;
        // SAFETY: restores normal RFLAGS (0x202) immediately after capturing.
        unsafe {
            core::arch::asm!(
                "push 0x202",
                "popfq",
                "syscall",
                "pushfq",
                "pop {after}",
                "push 0x202",
                "popfq",
                after = out(reg) after,
                inout("rax") TGKILL => ans,
                in("rdi") pid,
                in("rsi") tid,
                in("rdx") SIGUSR1,
                out("rcx") _,
                out("r11") _,
            );
        }
        must(ans);
        after
    }

    fn legacy_fallback(words: &[u8], corrupt_magic2: bool) {
        static CORRUPT_M2: AtomicU64 = AtomicU64::new(0);
        extern "C" fn break_magic(_: i32, _: &Info, uc: &mut Context) {
            // SAFETY: kernel wrote valid fpstate at uc.fpstate.
            unsafe {
                let fp = uc.fpstate as *mut u8;
                if CORRUPT_M2.load(Ordering::SeqCst) == 0 {
                    // Break magic1 at +464.
                    *(fp.add(464) as *mut u32) = 0xdead_beef;
                } else {
                    // Break magic2 at +xstate_size.
                    let xstate_size = *(fp.add(480) as *const u32) as usize;
                    *(fp.add(xstate_size) as *mut u32) = 0xdead_beef;
                }
            }
        }
        title(words);
        CORRUPT_M2.store(corrupt_magic2.into(), Ordering::SeqCst);
        hears(SIGUSR1, break_magic, 0, 0);
        let [pid, tid] = [GETPID, GETTID].map(|c| must(call(c, [])));
        let pre: [u64; 4] = [
            0x1111_2222_3333_4444,
            0x5555_6666_7777_8888,
            0x9999_aaaa_bbbb_cccc,
            0xdddd_eeee_ffff_0001,
        ];
        let mut post = [0u64; 4];
        let ans: i64;
        // SAFETY: loads ymm0 before tgkill and stores ymm0 after rt_sigreturn.
        unsafe {
            core::arch::asm!(
                "vmovdqu ymm0, ymmword ptr [{pre}]",
                "syscall",
                "vmovdqu ymmword ptr [{post}], ymm0",
                pre = in(reg) pre.as_ptr(),
                post = in(reg) post.as_mut_ptr(),
                inout("rax") TGKILL => ans,
                in("rdi") pid,
                in("rsi") tid,
                in("rdx") SIGUSR1,
                out("rcx") _,
                out("r11") _,
                out("ymm0") _,
            );
        }
        must(ans);
        say(
            b"    xmm0 restored ",
            (post[0] == pre[0] && post[1] == pre[1]).into(),
        );
        say(
            b"    ymm0 upper zeroed ",
            (post[2] == 0 && post[3] == 0).into(),
        );
    }

    pub fn checks() {
        title(b"forbidden RFLAGS bits are silently ignored");
        let bad_bits = (3u64 << 12) // IOPL
            | (1 << 14) // NT
            | (1 << 16) // RF
            | (1 << 17) // VM
            | (1 << 19) // VIF
            | (1 << 20) // VIP
            | (1 << 21) // ID
            | (1 << 32);
        let after = send_with_flags(bad_bits, 0);
        say(b"  forbidden bits set ", (after & bad_bits != 0).into());
        let after_clear = send_with_flags(0, (1 << 9) | (1 << 1));
        say(
            b"  IF and bit 1 kept ",
            (after_clear & ((1 << 9) | (1 << 1)) == ((1 << 9) | (1 << 1))).into(),
        );

        title(b"forged selectors, rip, and fpstate");
        rt_sigreturn_child(b"  cs = 0", 0, true, |uc, v| uc.segments[0] = v as u16);
        rt_sigreturn_child(b"  cs = 0x10", 0x10, true, |uc, v| {
            uc.segments[0] = v as u16
        });
        rt_sigreturn_child(b"  cs = 0x2b", 0x2b, true, |uc, v| {
            uc.segments[0] = v as u16
        });
        rt_sigreturn_child(b"  ss = 0", 0, true, |uc, v| uc.segments[3] = v as u16);
        rt_sigreturn_child(b"  ss = 0x18", 0x18, true, |uc, v| {
            uc.segments[3] = v as u16
        });
        rt_sigreturn_child(b"  ss = 0x33", 0x33, true, |uc, v| {
            uc.segments[3] = v as u16
        });
        rt_sigreturn_child(b"  non-canonical rip", 1 << 62, true, |uc, v| uc.rip = v);
        rt_sigreturn_child(
            b"  kernel rip (default SIGSEGV)",
            KERNELS,
            false,
            |uc, v| uc.rip = v,
        );
        rt_sigreturn_child(b"  fpstate nowhere", NOWHERE, true, |uc, v| uc.fpstate = v);
        rt_sigreturn_child(b"  fpstate in kernel", KERNELS, true, |uc, v| {
            uc.fpstate = v
        });
        rt_sigreturn_child(b"  fpstate unaligned +1", 1, true, |uc, v| {
            uc.fpstate = uc.fpstate.wrapping_add(v)
        });
        rt_sigreturn_child(b"  fpstate unaligned +8", 8, true, |uc, v| {
            uc.fpstate = uc.fpstate.wrapping_add(v)
        });
        rt_sigreturn_child(b"  mxcsr reserved bits", 0xffff_1f80, true, |uc, v| {
            // SAFETY: kernel placed fpstate here.
            unsafe { *((uc.fpstate + 24) as *mut u32) = v as u32 }
        });
        rt_sigreturn_child(b"  xstate_bv unknown bits", (1 << 60) | 7, true, |uc, v| {
            // SAFETY: kernel placed fpstate here.
            unsafe { *((uc.fpstate + 512) as *mut u64) = v }
        });
        rt_sigreturn_child(b"  xcomp_bv compact format", 1 << 63, true, |uc, v| {
            // SAFETY: kernel placed fpstate here.
            unsafe { *((uc.fpstate + 520) as *mut u64) = v }
        });
        rt_sigreturn_child(b"  xsave header_reserved[0] nonzero", 1, true, |uc, v| {
            // SAFETY: kernel placed fpstate here.
            unsafe { *((uc.fpstate + 528) as *mut u64) = v }
        });

        legacy_fallback(b"broken magic1 falls back to legacy fxsave", false);
        legacy_fallback(b"broken magic2 falls back to legacy fxsave", true);

        a_child(b"handler without SA_RESTORER", || {
            let mut action = Action::heard(0);
            action.flags &= !SA_RESTORER;
            action.restorer = 0;
            action.set(SIGUSR1);
            send(SIGUSR1);
            title(b"      it goes on");
        });
    }
}

#[cfg(target_arch = "aarch64")]
mod arch {
    use super::*;

    const FPSIMD_MAGIC: u32 = 0x4650_8001;

    fn write_u32(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_ne_bytes());
    }

    pub fn checks() {
        title(b"forged pstate and pc");
        for (words, bits) in [
            (&b"  pstate mode 1"[..], 1u64),
            (b"  pstate mode 4 (EL1t)", 4),
            (b"  pstate mode 5 (EL1h)", 5),
            (b"  pstate AArch32 (0x10)", 0x10),
            (b"  pstate FIQ mask (bit 6)", 1 << 6),
            (b"  pstate IRQ mask (bit 7)", 1 << 7),
            (b"  pstate SError mask (bit 8)", 1 << 8),
            (b"  pstate Debug mask (bit 9)", 1 << 9),
        ] {
            rt_sigreturn_child(words, bits, true, |uc, v| uc.pstate |= v);
        }
        rt_sigreturn_child(b"  kernel pc (default SIGSEGV)", KERNELS, false, |uc, v| {
            uc.pc = v
        });

        title(b"broken tagged records in __reserved");
        rt_sigreturn_child(b"  valid ESR record after FPSIMD", 0, true, |uc, _| {
            write_u32(&mut uc.extra, 528, 0x4553_5201);
            write_u32(&mut uc.extra, 532, 16);
            write_u32(&mut uc.extra, 536, 0);
            write_u32(&mut uc.extra, 540, 0);
            write_u32(&mut uc.extra, 544, 0);
            write_u32(&mut uc.extra, 548, 0);
        });
        rt_sigreturn_child(
            b"  missing FPSIMD (immediate terminator)",
            0,
            true,
            |uc, _| {
                write_u32(&mut uc.extra, 0, 0);
                write_u32(&mut uc.extra, 4, 0);
            },
        );
        rt_sigreturn_child(b"  duplicate FPSIMD record", 0, true, |uc, _| {
            // Copy first FPSIMD record (528 bytes) right behind itself, then terminate.
            let mut copy = [0u8; 528];
            copy.copy_from_slice(&uc.extra[0..528]);
            uc.extra[528..1056].copy_from_slice(&copy);
            write_u32(&mut uc.extra, 1056, 0);
            write_u32(&mut uc.extra, 1060, 0);
        });
        rt_sigreturn_child(b"  unknown record magic", 0, true, |uc, _| {
            write_u32(&mut uc.extra, 528, 0x1234_5678);
            write_u32(&mut uc.extra, 532, 16);
            write_u32(&mut uc.extra, 544, 0);
            write_u32(&mut uc.extra, 548, 0);
        });
        rt_sigreturn_child(b"  record size < 8 (size 4)", 0, true, |uc, _| {
            write_u32(&mut uc.extra, 528, 0x4553_5201);
            write_u32(&mut uc.extra, 532, 4);
        });
        rt_sigreturn_child(b"  nonzero magic with size 0", 0, true, |uc, _| {
            write_u32(&mut uc.extra, 528, 0x4553_5201);
            write_u32(&mut uc.extra, 532, 0);
        });
        rt_sigreturn_child(
            b"  record size not multiple of 16 (size 24)",
            0,
            true,
            |uc, _| {
                write_u32(&mut uc.extra, 528, 0x4553_5201);
                write_u32(&mut uc.extra, 532, 24);
                write_u32(&mut uc.extra, 552, 0);
                write_u32(&mut uc.extra, 556, 0);
            },
        );
        rt_sigreturn_child(b"  FPSIMD wrong size (512)", 0, true, |uc, _| {
            write_u32(&mut uc.extra, 0, FPSIMD_MAGIC);
            write_u32(&mut uc.extra, 4, 512);
            write_u32(&mut uc.extra, 512, 0);
            write_u32(&mut uc.extra, 516, 0);
        });
        rt_sigreturn_child(b"  record size overflows 4096", 0, true, |uc, _| {
            write_u32(&mut uc.extra, 528, 0x4553_5201);
            write_u32(&mut uc.extra, 532, 4096);
        });
        rt_sigreturn_child(b"  record size wraps u32", 0, true, |uc, _| {
            write_u32(&mut uc.extra, 528, 0x4553_5201);
            write_u32(&mut uc.extra, 532, 0xffff_fff0);
        });
        rt_sigreturn_child(b"  no terminator before end of 4096", 0, true, |uc, _| {
            // Fill the rest with ESR records (size 16) up to 4096 with no (0, 0).
            let mut off = 528;
            while off < 4096 {
                write_u32(&mut uc.extra, off, 0x4553_5201);
                write_u32(&mut uc.extra, off + 4, 16);
                off += 16;
            }
        });
    }
}

/// First frame on an alternate stack of size `MINSIGSTKSZ` (`2048` on x86-64, `5120` on arm64), with writable or unmapped memory
/// directly below `ss_sp`. On an x86-64 host with AVX-512, a frame exceeds 2048 bytes, so this checks whether the very first switch
/// onto a too-small alternate stack refuses to spill below `ss_sp` even into mapped writable memory.
fn first_frame_on_small_altstack() {
    #[cfg(target_arch = "x86_64")]
    const SMALLEST: u64 = 2048;
    #[cfg(target_arch = "aarch64")]
    const SMALLEST: u64 = 5120;
    const PRIVATE_ANONYMOUS: u64 = 0x22;

    static ALT_BASE: AtomicU64 = AtomicU64::new(0);
    static ALT_END: AtomicU64 = AtomicU64::new(0);
    extern "C" fn check_sp(_: i32, info: &Info, _: &mut Context) {
        let sp = &raw const *info as u64;
        let base = ALT_BASE.load(Ordering::SeqCst);
        let end = ALT_END.load(Ordering::SeqCst);
        say(b"      ran below ss_sp ", (sp < base).into());
        say(
            b"      ran inside altstack ",
            (sp >= base && sp < end).into(),
        );
    }

    title(b"first frame on a MINSIGSTKSZ altstack");
    for (words, unmap_below) in [
        (&b"  writable memory below ss_sp"[..], false),
        (b"  unmapped memory below ss_sp", true),
    ] {
        a_child(words, || {
            let base = must(call(
                MMAP,
                [
                    0,
                    4 * PAGE as u64,
                    READ | WRITE,
                    PRIVATE_ANONYMOUS,
                    u64::MAX,
                    0,
                ],
            ));
            if unmap_below {
                must(call(MUNMAP, [base, 2 * PAGE as u64]));
            }
            let alt_base = base + 2 * PAGE as u64;
            ALT_BASE.store(alt_base, Ordering::SeqCst);
            ALT_END.store(alt_base + SMALLEST, Ordering::SeqCst);
            let alt = Stack {
                at: alt_base,
                flags: 0,
                gap: 0,
                size: SMALLEST,
            };
            alt.set();
            hears(SIGUSR1, check_sp, SA_ONSTACK, 0);
            send(SIGUSR1);
        });
    }
}

fn main(start: Start) {
    no_core_dumps();
    block_only(NONE_AT_ALL);
    match start.part {
        b"" => {
            frame_build_failures();
            arch::checks();
        }
        b"first" => first_frame_on_small_altstack(),
        _ => no_such_part(),
    }
}
