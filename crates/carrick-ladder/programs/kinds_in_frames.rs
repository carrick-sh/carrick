#![no_std]
#![no_main]

//! Which kinds of registers `rt_sigreturn` brings back on x86-64. A frame says that twice: the kernel has a word of its own in it,
//! `xfeatures` in `_fpx_sw_bytes`, and the CPU has `XSTATE_BV` in the header of `XSAVE` (Intel SDM Vol. 1, 13.4.2). sigreturn(2) says
//! nothing of them. A handler changes both here, and puts new values into all of its frame's registers.
//!
//! - Each kind that a frame can name or leave out, in each of the two words: x87, SSE and AVX.
//! - A bit that no CPU knows, in the one word and in the other.
//! - A value of `MXCSR` that no CPU takes, and who looks at it.
//! - A frame that has lost one of its two magic numbers, so that only the 512 bytes of `fxsave` count.
//!
//! Each answer has four digits: x87's control word, `MXCSR`, `xmm0`, and the upper half of `ymm0`. A 1 is what the handler has put into the
//! frame, a 2 is what a new program begins with, a 3 is what was there before the signal, and a 4 is something else.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::*;

#[cfg(target_arch = "aarch64")]
fn asks() {
    title(b"this CPU's frames have no such words")
}
#[cfg(target_arch = "x86_64")]
use x86::asks;

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::*;
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};

    const X87: u64 = 1;
    const SSE: u64 = 2;
    const AVX: u64 = 4;
    const ALL: u64 = X87 | SSE | AVX;
    /// No CPU has this one: bit 63 has a meaning of its own, and Intel has kept this one.
    const UNKNOWN: u64 = 1 << 62;

    /// What a handler puts into its frame.
    #[derive(Clone, Copy)]
    struct Frame {
        /// The kernel's word, and the CPU's.
        xfeatures: u64,
        xstate_bv: u64,
        mxcsr: u32,
        /// A frame without one of its two magic numbers.
        loses: Loses,
    }
    #[derive(Clone, Copy, PartialEq)]
    enum Loses {
        Nothing,
        TheFirst,
        TheLast,
    }
    impl Frame {
        const WHOLE: Frame = Frame {
            xfeatures: ALL,
            xstate_bv: ALL,
            mxcsr: IN_THE_FRAME.mxcsr,
            loses: Loses::Nothing,
        };
    }

    /// One register of each kind, and `MXCSR`, which belongs to two.
    #[derive(Clone, Copy)]
    struct Registers {
        control: u16,
        mxcsr: u32,
        /// `xmm0`, and the upper half of `ymm0`.
        vector: [u128; 2],
    }
    /// Intel SDM Vol. 1, 13.6.
    const NEW: Registers = Registers {
        control: 0x37f,
        mxcsr: 0x1f80,
        vector: [0; 2],
    };
    /// Less precision, and zeros for what is very small.
    const BEFORE: Registers = Registers {
        control: 0x27f,
        mxcsr: 0x9f80,
        vector: [0x1111; 2],
    };
    /// They round down.
    const IN_THE_FRAME: Registers = Registers {
        control: 0x77f,
        mxcsr: 0x3f80,
        vector: [0x2222; 2],
    };
    impl Registers {
        /// The four digits.
        fn say(&self, words: &[u8]) {
            fn digit<T: PartialEq>(found: T, known: [T; 3]) -> i64 {
                let which = known.iter().position(|one| *one == found);
                which.map_or(4, |at| at as i64 + 1)
            }
            let known = [IN_THE_FRAME, NEW, BEFORE];
            let digits = [
                digit(self.control, known.map(|its| its.control)),
                digit(self.mxcsr, known.map(|its| its.mxcsr)),
                digit(self.vector[0], known.map(|its| its.vector[0])),
                digit(self.vector[1], known.map(|its| its.vector[1])),
            ];
            say(words, digits.iter().fold(0, |all, digit| 10 * all + digit))
        }
    }

    static XFEATURES: AtomicU64 = AtomicU64::new(0);
    static XSTATE_BV: AtomicU64 = AtomicU64::new(0);
    static MXCSR: AtomicU32 = AtomicU32::new(0);
    /// Which magic number goes: 0 for none.
    static LOSES: AtomicU32 = AtomicU32::new(0);

    fn read<T>(at: u64) -> T {
        // SAFETY: it's in the registers that the kernel has written.
        unsafe { (at as *const T).read_unaligned() }
    }
    fn write<T>(at: u64, what: T) {
        // SAFETY: it's in this handler's own frame.
        unsafe { (at as *mut T).write_unaligned(what) }
    }
    extern "C" fn changes(_: i32, _: &Info, context: u64) {
        /// Where `ucontext_t` says where the vector registers lie.
        const VECTORS: u64 = 224;
        /// In these: the first magic number, the length of all, `xfeatures`, the length without the last magic number, and then what the
        /// CPU itself writes. The last magic number stands behind that.
        const FIRST: u64 = 464;
        const WHICH: u64 = 472;
        const LENGTH: u64 = 480;
        const HEADER: u64 = 512;
        const UPPER_HALVES: u64 = 576;
        let its: u64 = read(context + VECTORS);
        write(its, IN_THE_FRAME.control);
        write(its + 24, MXCSR.load(SeqCst));
        write(its + 160, IN_THE_FRAME.vector[0]);
        write(its + UPPER_HALVES, IN_THE_FRAME.vector[1]);
        write(its + WHICH, XFEATURES.load(SeqCst));
        write(its + HEADER, XSTATE_BV.load(SeqCst));
        let last = its + u64::from(read::<u32>(its + LENGTH));
        match LOSES.load(SeqCst) {
            0 => (),
            1 => write(its + FIRST, 0u32),
            _ => write(last, 0u32),
        }
    }
    extern "C" fn is_refused(signal: i32, info: &Info, _: u64) {
        say(b"      it's refused with signal ", signal.into());
        say(b"        code ", info.code.into());
        exit(5)
    }
    /// Gets the signal, and what is in the registers then.
    fn comes_back() -> Registers {
        let [pid, tid] = [GETPID, GETTID].map(|which| must(call(which, [])));
        let mut found = NEW;
        let (before, new) = (BEFORE, NEW);
        let answer: i64;
        // SAFETY: it only changes registers of these three kinds, and has the usual control words again behind it. The program itself uses
        // none of the others.
        unsafe {
            core::arch::asm!(
                "fldcw word ptr [{before_control}]",
                "ldmxcsr dword ptr [{before_mxcsr}]",
                "vmovups ymm0, ymmword ptr [{before_vector}]",
                "syscall",
                "fnstcw word ptr [{control}]",
                "stmxcsr dword ptr [{mxcsr}]",
                "vmovups ymmword ptr [{vector}], ymm0",
                "vzeroupper",
                "fldcw word ptr [{new_control}]",
                "ldmxcsr dword ptr [{new_mxcsr}]",
                before_control = in(reg) &raw const before.control,
                before_mxcsr = in(reg) &raw const before.mxcsr,
                before_vector = in(reg) &raw const before.vector,
                control = in(reg) &raw mut found.control,
                mxcsr = in(reg) &raw mut found.mxcsr,
                vector = in(reg) &raw mut found.vector,
                new_control = in(reg) &raw const new.control,
                new_mxcsr = in(reg) &raw const new.mxcsr,
                inout("rax") TGKILL => answer,
                in("rdi") pid,
                in("rsi") tid,
                in("rdx") SIGUSR1,
                out("rcx") _,
                out("r11") _,
                out("xmm0") _,
            )
        }
        must(answer);
        found
    }
    impl Frame {
        /// What comes back from it.
        fn goes_through(self, words: &[u8]) {
            XFEATURES.store(self.xfeatures, SeqCst);
            XSTATE_BV.store(self.xstate_bv, SeqCst);
            MXCSR.store(self.mxcsr, SeqCst);
            LOSES.store(self.loses as u32, SeqCst);
            comes_back().say(words)
        }
    }
    impl Frame {
        /// The same with this in `xfeatures`, in a child.
        fn with(self, xfeatures: u64) {
            alone(XFEATURES_ARE[xfeatures as usize], || {
                let frame = Frame { xfeatures, ..self };
                frame.goes_through(b"    it goes on: ")
            })
        }
    }
    /// A child of its own does this, because Linux may refuse a frame.
    fn alone(words: &[u8], does: impl FnOnce()) {
        title(words);
        let child = fork();
        if child == 0 {
            hears(SIGSEGV, is_refused);
            hears(SIGUSR1, changes);
            does();
            exit(0)
        }
        // Whether there is a core dump is for the machine to say. That is the bit 128.
        say(b"    it ends with ", (end_of(child) & !128).into())
    }
    fn hears(signal: u64, handler: extern "C" fn(i32, &Info, u64)) {
        Action {
            handler: handler as *const () as u64,
            mask: 0,
            ..Action::heard(0)
        }
        .set(signal)
    }

    /// Each number of the three kinds, as the words for it.
    const XFEATURES_ARE: [&[u8]; 8] = [
        b"  xfeatures has nothing",
        b"  xfeatures has x87",
        b"  xfeatures has SSE",
        b"  xfeatures has x87 and SSE",
        b"  xfeatures has AVX",
        b"  xfeatures has x87 and AVX",
        b"  xfeatures has SSE and AVX",
        b"  xfeatures has all three",
    ];
    const XSTATE_BV_IS: [&[u8]; 8] = [
        b"    XSTATE_BV has nothing: ",
        b"    XSTATE_BV has x87: ",
        b"    XSTATE_BV has SSE: ",
        b"    XSTATE_BV has x87 and SSE: ",
        b"    XSTATE_BV has AVX: ",
        b"    XSTATE_BV has x87 and AVX: ",
        b"    XSTATE_BV has SSE and AVX: ",
        b"    XSTATE_BV has all three: ",
    ];
    /// The same frame with each `xfeatures`.
    fn with_each(words: &[u8], frame: Frame) {
        title(words);
        (0..=ALL).for_each(|xfeatures| frame.with(xfeatures))
    }
    /// The same if `xfeatures` isn't to count: nothing, a kind without `MXCSR`, and all three.
    fn with_some(words: &[u8], frame: Frame) {
        title(words);
        for xfeatures in [0, X87, ALL] {
            frame.with(xfeatures)
        }
    }

    pub fn asks() {
        title(b"each kind in each of the two words");
        for (xfeatures, words) in (0..).zip(XFEATURES_ARE) {
            alone(words, || {
                for (xstate_bv, words) in (0..).zip(XSTATE_BV_IS) {
                    let frame = Frame {
                        xfeatures,
                        xstate_bv,
                        ..Frame::WHOLE
                    };
                    frame.goes_through(words)
                }
            })
        }
        title(b"a bit that no CPU knows");
        for (words, xfeatures, xstate_bv) in [
            (&b"  in xfeatures"[..], UNKNOWN | ALL, ALL),
            (b"  in xfeatures, and it has nothing else", UNKNOWN, ALL),
            (b"  in XSTATE_BV", ALL, UNKNOWN | ALL),
            (b"  in XSTATE_BV, and xfeatures has nothing", 0, UNKNOWN),
            (b"  in both", UNKNOWN | ALL, UNKNOWN | ALL),
        ] {
            let frame = Frame {
                xfeatures,
                xstate_bv,
                ..Frame::WHOLE
            };
            alone(words, || frame.goes_through(b"    it goes on: "))
        }
        let impossible = Frame {
            mxcsr: 1 << 31 | IN_THE_FRAME.mxcsr,
            ..Frame::WHOLE
        };
        with_each(b"an MXCSR that no CPU takes", impossible);
        let of_nothing = Frame {
            xstate_bv: 0,
            ..impossible
        };
        with_each(b"the same, and XSTATE_BV has nothing", of_nothing);
        for (loses, words, and_impossible) in [
            (
                Loses::TheFirst,
                &b"the first magic number is missing"[..],
                &b"the first magic number is missing, and no CPU takes its MXCSR"[..],
            ),
            (
                Loses::TheLast,
                b"the last magic number is missing",
                b"the last magic number is missing, and no CPU takes its MXCSR",
            ),
        ] {
            let frame = Frame {
                loses,
                xstate_bv: 0,
                ..Frame::WHOLE
            };
            with_some(words, frame);
            let frame = Frame {
                loses,
                ..impossible
            };
            with_some(and_impossible, frame)
        }
    }
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    no_core_dumps();
    block_only(NONE_AT_ALL);
    asks()
}
