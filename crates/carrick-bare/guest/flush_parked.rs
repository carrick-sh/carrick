//! A flush skips a CPU that the host has parked, and asks the hypervisor to flush it before it runs
//! again. The control asks nobody, so the reader sees the old page.
use crate::support::*;

#[cfg(target_arch = "x86_64")]
mod imp {
    use super::*;
    use carrick_arch::*;

    const CODE: u64 = 0x40_0000;
    const WINDOW: u64 = 0x40_1000;
    const STATUS: u64 = 0x40_2000;
    const READ_ONLY: Rights = Rights {
        write: false,
        execute: false,
    };
    const DATA: Rights = Rights {
        write: true,
        execute: false,
    };

    static TABLE: AtomicU64 = AtomicU64::new(0);
    static READER_READY: AtomicU64 = AtomicU64::new(0);
    static READER_DONE: AtomicU64 = AtomicU64::new(0);

    fn status_words(frame: Frame) -> &'static [AtomicU64; 4] {
        // SAFETY: zeroed frame used only as four atomics.
        unsafe { A::window(frame).cast().as_ref() }
    }
    fn first_word(frame: Frame) -> &'static AtomicU64 {
        // SAFETY: zeroed frame whose first word is updated atomically.
        unsafe { A::window(frame).cast().as_ref() }
    }

    pub fn run(cx: &mut Cx, wait_parked: bool, ask_host: bool) {
        assert!(cx.cpus >= 2, "needs at least two CPUs");
        if wait_parked && !programs::host_flushes_parked() {
            // Host does not advertise parked-CPU flushing; signal this via out[0] = 0.
            if cx.cpu == FIRST {
                cx.shared.out[0].store(0, Relaxed);
            }
            return;
        }
        if cx.cpu == FIRST {
            let space = Space::new();
            let status = new_frame();
            let frames = [new_frame(), new_frame()];
            space.map_code(CODE, programs::flush_reader(), 1);
            space.map(WINDOW, frames[0], READ_ONLY);
            space.map(STATUS, status, DATA);
            TABLE.store(space.table().0, Release);
            while READER_READY.load(Acquire) == 0 {
                core::hint::spin_loop();
            }
            // Wait until the reader has executed at least once so WINDOW is in its TLB.
            let words = status_words(status);
            while words[2].load(Acquire) == 0 {
                core::hint::spin_loop();
            }
            let peer = CpuId(1);
            let before_skipped = programs::skipped_parked();
            let rounds = cx.rounds() as u64;
            for g in 1..=rounds {
                if wait_parked {
                    while programs::is_parked(peer) {
                        core::hint::spin_loop();
                    }
                    while !programs::is_parked(peer) {
                        core::hint::spin_loop();
                    }
                }
                let frame = frames[(g & 1) as usize];
                first_word(frame).store(g, SeqCst);
                space.unmap(WINDOW);
                if ask_host {
                    space.flush_page(WINDOW);
                } else {
                    programs::flush_local_only(VaRange {
                        start: user(WINDOW),
                        pages: 1,
                    });
                }
                space.map(WINDOW, frame, READ_ONLY);
                words[0].store(g, SeqCst);
                if !wait_parked {
                    cx.spin(1000);
                }
            }
            words[3].store(1, SeqCst);
            while READER_DONE.load(Acquire) == 0 {
                core::hint::spin_loop();
            }
            cx.shared.out[0].store(rounds, Relaxed);
            cx.shared.out[1].store(words[1].load(Relaxed), Relaxed);
            cx.shared.out[2].store(words[2].load(Relaxed), Relaxed);
            cx.shared.out[3].store(
                programs::skipped_parked().saturating_sub(before_skipped),
                Relaxed,
            );
            cx.shared.done.store(rounds as u32, Release);
        } else if cx.cpu == CpuId(1) {
            while TABLE.load(Acquire) == 0 {
                core::hint::spin_loop();
            }
            let space = Space::from_table(Frame(TABLE.load(Acquire)));
            space.activate();
            let mut regs = Regs::start(user(CODE), user(0));
            regs.rdi = WINDOW;
            regs.rsi = STATUS;
            READER_READY.store(1, Release);
            loop {
                match A::enter_user(&mut regs) {
                    Trap::Pending => {
                        A::cpu().pending.swap(0, SeqCst);
                    }
                    Trap::PageFault { va, .. } if va.get() == WINDOW => {}
                    Trap::Syscall { .. } => break,
                    other => panic!("unexpected trap in flush_reader: {other:?}"),
                }
            }
            READER_DONE.store(1, Release);
        }
    }
}

pub fn flushed(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::run(cx, true, true);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}

pub fn control_not_flushed(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::run(cx, true, false);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}

pub fn unparked_flushed(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::run(cx, false, true);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}

pub fn control_unparked_not_flushed(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::run(cx, false, false);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}
