//! The CPU's interrupt controller (x2APIC), its timer and its clock.
use super::{X86, crash, here, read_msr, spaces, write_msr};
use carrick_arch::{Arch, CpuHead, CpuId, HaltCode};
use carrick_wire::{check, wrong, x86::HOST_VECTOR};
use core::{arch::asm, sync::atomic::Ordering::*};

const HOST: u64 = HOST_VECTOR as u64;
const WAKE: u64 = 0x41;
const FLUSH: u64 = 0x42;
const ALARM: u64 = 0x43;
/// The controller has sent something that went away before we asked. It wants no answer.
const SPURIOUS: u64 = 0xff;

// The controller's registers, and the timer's.
const BASE: u32 = 0x1b;
const LOWEST_PRIORITY: u32 = 0x808;
const END: u32 = 0x80b;
const SPURIOUS_AND_ON: u32 = 0x80f;
const TIMER: u32 = 0x832;
const DEADLINE: u32 = 0x6e0;

/// This CPU's own part. Once its controller is on, the host can interrupt it.
pub(super) fn init() {
    write_msr(BASE, read_msr(BASE) | 3 << 10); // on, and by register instead of by memory
    write_msr(SPURIOUS_AND_ON, 1 << 8 | SPURIOUS);
    write_msr(LOWEST_PRIORITY, 0); // everything
    write_msr(TIMER, 2 << 17 | ALARM); // when the clock passes DEADLINE
    // An interrupt before this was lost, so the first look is for whatever it meant.
    here().head.pending.fetch_or(CpuHead::HOST, SeqCst);
}

/// On every interrupt, with interrupts masked. It only says what came, and never waits. `at` is what it
/// interrupted: `[pc, sp, frame]`.
pub(super) fn on_interrupt(cause: u64, at: [u64; 3]) {
    let what = match cause {
        HOST => CpuHead::HOST,
        WAKE => 0, // whoever sent it has set the bit
        FLUSH => {
            let heard = spaces::asked();
            if !wrong!(NobodyAnswersAFlush) {
                spaces::answer()
            }
            // Whoever asked waits for this. KVM may end that wait instead, so nobody else might notice.
            check(
                spaces::done() >= heard,
                "a CPU heard of a flush, and didn't do it",
            );
            0
        }
        ALARM => CpuHead::ALARM,
        SPURIOUS => return,
        _ => {
            // Not `stop`, which has no place for the number.
            let [pc, sp, frame] = at;
            let site = [pc, sp, frame, cause << 32, 0];
            crash::write(here().head.id, site, "nobody sends this interrupt");
            X86::halt(HaltCode::FATAL)
        }
    };
    if what != 0 {
        here().head.pending.fetch_or(what, SeqCst);
    }
    write_msr(END, 0);
}

const NOW: u64 = 1 << 14;
/// Sends an interrupt; `SEND` stays private here so every write is fenced.
///
/// Intel SDM Vol. 3A ("MSR Access in x2APIC Mode", doc. 325384) requires `mfence; lfence` before
/// `WRMSR` to `0x830` so prior stores are visible first; AMD64 APM Vol. 2 (pub. 24593) requires `mfence`.
fn send(value: u64) {
    const SEND: u32 = 0x830;
    // SAFETY: orders prior memory stores ahead of the non-serializing x2APIC ICR `WRMSR`.
    unsafe { asm!("mfence; lfence", options(nostack, preserves_flags)) };
    write_msr(SEND, value);
}
pub(super) fn wake(cpu: CpuId) {
    send((cpu.0 as u64) << 32 | NOW | WAKE);
}
/// One bit for each CPU. One write reaches sixteen of them.
pub(super) fn ask_for_flush(cpus: u64) {
    const BY_BIT: u64 = 1 << 11;
    for group in 0..if wrong!(AFlushReaches32) { 2 } else { 4 } {
        let some = cpus >> (16 * group) & 0xffff;
        if some != 0 {
            send((group << 16 | some) << 32 | BY_BIT | NOW | FLUSH);
        }
    }
}

pub(super) fn now() -> u64 {
    let (low, high): (u32, u32);
    // SAFETY: only reads the clock. LFENCE keeps it from moving before earlier work.
    unsafe { asm!("lfence; rdtsc", out("eax") low, out("edx") high, options(nomem, nostack)) };
    (high as u64) << 32 | low as u64
}
pub(super) fn set_alarm(due: Option<u64>) {
    // Zero turns it off, and a time that has passed comes at once.
    write_msr(DEADLINE, due.map_or(0, |due| due.max(1)));
}
pub(super) fn unmask() {
    // SAFETY: the gates are live. STI takes effect after the next instruction.
    unsafe { asm!("sti; nop", options(nostack)) }
}
pub(super) fn mask() {
    // SAFETY: always allowed here.
    unsafe { asm!("cli", options(nostack)) }
}
/// Sleeps unless there is something to do. No interrupt fits between STI and HLT, so none is missed
/// between the check and the sleep.
pub(super) fn idle() {
    let pending = &here().head.pending;
    while pending.load(SeqCst) == 0 {
        mask();
        if pending.load(SeqCst) == 0 {
            // SAFETY: an interrupt ends HLT.
            unsafe { asm!("sti; hlt", options(nostack)) };
        } else {
            unmask();
        }
    }
}
