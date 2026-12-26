#![no_std]
#![no_main]

//! What `rt_sigreturn` takes although the kernel itself never writes a frame like that. sigreturn(2) says nothing of it.
//! `bad_frames` has what it refuses.
//!
//! - Two words that a handler can write what it likes to: the flags of the context, and its link.
//! - On x86-64 the segments. How strict Linux is with `ss` depends on a flag in the same frame.
//! - On x86-64 where the vector registers lie. A frame says itself whether it has just the 512 bytes of `fxsave` or more, and that
//!   decides how round the address has to be.
//!
//! Whoever comes back says so, and what it has found in its registers. SIGSEGV has a handler, and that says which kind it was.

use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

/// What stands in front of all the rest, on both CPUs.
#[repr(C)]
struct Context {
    flags: u64,
    link: u64,
    /// `uc_stack`.
    stack: [u64; 3],
    #[cfg(target_arch = "x86_64")]
    of_the_cpu: x86::Rest,
}
type Change = fn(&mut Context, u64);

/// What the handler of this child does to its frame, and with which number.
static CHANGE: AtomicU64 = AtomicU64::new(0);
static VALUE: AtomicU64 = AtomicU64::new(0);

extern "C" fn changes(_: i32, _: &Info, context: &mut Context) {
    // SAFETY: `a_frame` has put a `Change` there.
    let change = unsafe { core::mem::transmute::<u64, Change>(CHANGE.load(SeqCst)) };
    change(context, VALUE.load(SeqCst))
}
extern "C" fn is_refused(signal: i32, info: &Info, _: &mut Context) {
    say(b"    signal ", signal.into());
    say(b"      code ", info.code.into());
    let address = u64::from(info.pid as u32) | u64::from(info.uid) << 32;
    say(b"      no address ", (address == 0).into());
    exit(5)
}
fn hears(signal: u64, handler: extern "C" fn(i32, &Info, &mut Context)) {
    Action {
        handler: handler as *const () as u64,
        mask: 0,
        ..Action::heard(0)
    }
    .set(signal)
}
/// A child gets a signal, and its handler changes the frame like this.
fn a_frame(words: &[u8], value: u64, change: Change) {
    title(words);
    let child = fork();
    if child == 0 {
        CHANGE.store(change as *const () as u64, SeqCst);
        VALUE.store(value, SeqCst);
        hears(SIGSEGV, is_refused);
        hears(SIGUSR1, changes);
        comes_back();
        exit(0)
    }
    // Whether there is a core dump is for the machine to say. That is the bit 128.
    say(b"    it ends with ", (end_of(child) & !128).into());
}

#[cfg(target_arch = "aarch64")]
fn comes_back() {
    send(SIGUSR1);
    title(b"    it goes on")
}
#[cfg(target_arch = "x86_64")]
use x86::comes_back;

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::*;
    use core::{cell::UnsafeCell, mem::offset_of};

    /// `sigcontext`, as far as this program needs it.
    #[repr(C)]
    pub struct Rest {
        general: [u64; 15],
        rsp: u64,
        rip: u64,
        eflags: u64,
        cs: u16,
        gs: u16,
        fs: u16,
        ss: u16,
        /// `err`, `trapno`, `oldmask` and `cr2`.
        others: [u64; 4],
        vectors: u64,
    }
    const _: () = {
        assert!(offset_of!(Context, of_the_cpu.cs) == 184);
        assert!(offset_of!(Context, of_the_cpu.ss) == 190);
        assert!(offset_of!(Context, of_the_cpu.vectors) == 224);
    };
    /// `UC_STRICT_RESTORE_SS` in the context's flags.
    const STRICT: u64 = 4;

    /// So long is what `fxsave` writes.
    const FXSAVE: usize = 512;
    const XMM0: usize = 160;
    /// The kernel's own words behind the 512 bytes' registers: a magic number, and how long all of it is.
    const SOFTWARE: usize = 464;
    const LENGTH: usize = SOFTWARE + 4;
    /// How long it is without the last magic number.
    const WITHOUT_THE_END: usize = SOFTWARE + 16;
    /// Nobody has put this into `xmm0` but the handler, in its frame.
    const FROM_THE_FRAME: [u64; 2] = [0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210];

    /// Sends the signal and says what is in the registers behind the handler.
    pub fn comes_back() {
        let [pid, tid] = [GETPID, GETTID].map(|which| must(call(which, [])));
        let mut found = [0u64; 2];
        let (answer, ss): (i64, u64);
        // SAFETY: it changes `xmm0` and what is named. The handler comes back with all else as it was.
        unsafe {
            core::arch::asm!(
                "xorps xmm0, xmm0",
                "syscall",
                "movups xmmword ptr [r8], xmm0",
                "mov {ss:e}, ss",
                inout("rax") TGKILL => answer,
                in("rdi") pid,
                in("rsi") tid,
                in("rdx") SIGUSR1,
                in("r8") found.as_mut_ptr(),
                ss = lateout(reg) ss,
                out("rcx") _,
                out("r11") _,
                out("xmm0") _,
            )
        }
        must(answer);
        title(b"    it goes on");
        say(b"      ss is ", ss as i64);
        let what = match found {
            FROM_THE_FRAME => 1,
            [0, 0] => 0,
            _ => -1,
        };
        say(b"      xmm0 is what the handler has put there ", what);
    }

    /// Room for the vector registers of any CPU, where the program likes it.
    #[repr(C, align(64))]
    struct Room(UnsafeCell<[u8; Room::LEN]>);
    // SAFETY: only the handler of a child uses it, and that child has one thread.
    unsafe impl Sync for Room {}
    impl Room {
        const LEN: usize = 16 << 10;
    }
    static ROOM: Room = Room(UnsafeCell::new([0; Room::LEN]));

    fn read(at: u64) -> u32 {
        // SAFETY: it's in the registers that the kernel has written.
        unsafe { (at as *const u32).read_unaligned() }
    }
    fn write<T>(at: u64, what: T) {
        // SAFETY: it's in `ROOM`, and all of that is this handler's.
        unsafe { (at as *mut T).write_unaligned(what) }
    }
    /// The same registers, but for `xmm0`, so many bytes behind an address that is a multiple of 64.
    fn moves(context: &mut Context, bytes: u64) -> u64 {
        let len = read(context.of_the_cpu.vectors + LENGTH as u64) as usize;
        if len > Room::LEN - 64 {
            stop(
                b"  this CPU has more registers than it has room for: ",
                len as i64,
            )
        }
        copies(context, ROOM.0.get() as u64 + bytes, len)
    }
    /// The first `len` bytes of them go to `new`, and the frame says that they are there.
    fn copies(context: &mut Context, new: u64, len: usize) -> u64 {
        let old = context.of_the_cpu.vectors;
        // SAFETY: so many bytes are there, and there is room for them at `new`, which is another place.
        unsafe { core::ptr::copy_nonoverlapping(old as *const u8, new as *mut u8, len) }
        write(new + XMM0 as u64, FROM_THE_FRAME);
        context.of_the_cpu.vectors = new;
        new
    }
    /// The first 512 bytes, right before a page that isn't there.
    fn moves_to_the_end(context: &mut Context) -> u64 {
        const READ_WRITE: u64 = 3;
        const PRIVATE_ANONYMOUS: u64 = 0x22;
        let page = PAGE as u64;
        let args = [0, 2 * page, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0];
        let end = must(call(MMAP, args)) + page;
        must(call(MUNMAP, [end, page]));
        copies(context, end - FXSAVE as u64, FXSAVE)
    }

    pub fn asks() {
        let with: Change = |context, ss| {
            context.flags |= STRICT;
            context.of_the_cpu.ss = ss as u16
        };
        let without: Change = |context, ss| {
            context.flags &= !STRICT;
            context.of_the_cpu.ss = ss as u16
        };
        for (words, change) in [
            (&b"a frame whose ss counts"[..], with),
            (b"a frame whose ss doesn't count", without),
        ] {
            title(words);
            a_frame(b"  ss = 0", 0, change);
            a_frame(b"  ss = 0x10, the kernel's code", 0x10, change);
            a_frame(b"  ss = 0x18, the kernel's data", 0x18, change);
            a_frame(
                b"  ss = 0x28, its own but for the last two bits",
                0x28,
                change,
            );
            a_frame(b"  ss = 0x2b, its own", 0x2b, change);
            a_frame(b"  ss = 0x33, its code", 0x33, change);
            a_frame(b"  ss = 0xffff", 0xffff, change);
        }
        title(b"the other segments, if ss doesn't count");
        a_frame(b"  cs = 0", 0, |context, cs| {
            context.flags &= !STRICT;
            context.of_the_cpu.cs = cs as u16
        });
        a_frame(
            b"  cs = 0x30, its own but for the last two bits",
            0x30,
            |context, cs| {
                context.flags &= !STRICT;
                context.of_the_cpu.cs = cs as u16
            },
        );
        a_frame(b"  fs and gs = 0xffff", 0xffff, |context, other| {
            context.flags &= !STRICT;
            context.of_the_cpu.fs = other as u16;
            context.of_the_cpu.gs = other as u16
        });

        let whole: Change = |context, bytes| {
            moves(context, bytes);
        };
        let short: Change = |context, bytes| {
            let its = moves(context, bytes);
            write(its + SOFTWARE as u64, 0u32)
        };
        let cut: Change = |context, bytes| {
            let its = moves(context, bytes);
            let end = read(its + WITHOUT_THE_END as u64);
            write(its + u64::from(end), 0u32)
        };
        for (words, change) in [
            (&b"all vector registers, somewhere else"[..], whole),
            (b"only the 512 bytes of fxsave, somewhere else", short),
            (
                b"it says that there are more, and their end is missing",
                cut,
            ),
        ] {
            title(words);
            a_frame(b"  at a multiple of 64", 0, change);
            a_frame(b"  1 byte behind one", 1, change);
            a_frame(b"  8 bytes behind one", 8, change);
            a_frame(b"  16 bytes behind one", 16, change);
            a_frame(b"  32 bytes behind one", 32, change);
            a_frame(b"  48 bytes behind one", 48, change);
        }
        title(b"the 512 bytes of fxsave, and no memory behind them");
        a_frame(b"  it says that there are more", 0, |context, _| {
            moves_to_the_end(context);
        });
        a_frame(b"  it says that there are no more", 0, |context, _| {
            let its = moves_to_the_end(context);
            write(its + SOFTWARE as u64, 0u32)
        });
    }
}

fn main(_: Start) {
    no_core_dumps();
    block_only(NONE_AT_ALL);
    title(b"what the CPU never sees");
    a_frame(b"  a link to nowhere", NOWHERE, |context, link| {
        context.link = link
    });
    a_frame(b"  every flag", u64::MAX, |context, flags| {
        context.flags = flags
    });
    a_frame(b"  no flag", 0, |context, flags| context.flags = flags);
    #[cfg(target_arch = "x86_64")]
    x86::asks()
}
