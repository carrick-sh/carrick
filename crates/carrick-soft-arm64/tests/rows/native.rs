//! The rows' guest code on the host's own CPU, as threads of this process. The bytes are the same, and so are the checks.
//! So whatever a row wants of the engine, the real CPU has done as well.
//!
//! The guest runs at EL0 here. Its `HVC` is undefined there, and the signal for that ends it. Rows that change page tables
//! or need `IC IALLUIS` can't run.
use crate::machine::{BASE, Machine, Said, stay_apart, watch};
use carrick_wire::Gpa;
use std::{
    mem,
    ptr::null_mut,
    sync::{
        Barrier, Once,
        atomic::{
            AtomicI32, AtomicU64,
            Ordering::{Relaxed, SeqCst},
        },
        mpsc::channel,
    },
    thread,
};

/// `hvc #2`, with which a guest says that it's through.
const THROUGH: u32 = 0xd400_0042;
/// The signal that stands for a kick.
const KICK: libc::c_int = libc::SIGUSR1;
/// How the guest can end: `HVC`, a fault, and a kick.
const SIGNALS: [libc::c_int; 5] = [
    libc::SIGILL,
    libc::SIGSEGV,
    libc::SIGBUS,
    libc::SIGTRAP,
    KICK,
];

/// Where the guest is while it runs, from its first byte to the one after its last. A signal elsewhere is none of ours.
static GUEST: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// What the guest left behind. `native_enter` knows the order.
#[repr(C)]
#[derive(Default)]
struct End {
    signal: u64,
    pc: u64,
    rounds: u64,
    met: u64,
    wrong: u64,
}

// Loads x0 to x15 and x19 to x28 from the first argument, and goes to the address in its place 17. Our stack stays in
// x29, which no guest touches. The handler sends the thread to `native_back`, with the signal in x0 and the guest's PC in x1.
std::arch::global_asm!(
    "
        .text
        .globl  native_enter
native_enter:
        stp     x29, x30, [sp, #-112]!
        stp     x19, x20, [sp, #16]
        stp     x21, x22, [sp, #32]
        stp     x23, x24, [sp, #48]
        stp     x25, x26, [sp, #64]
        stp     x27, x28, [sp, #80]
        str     x1, [sp, #96]
        mov     x16, x0
        ldp     x0, x1, [x16]
        ldp     x2, x3, [x16, #16]
        ldp     x4, x5, [x16, #32]
        ldp     x6, x7, [x16, #48]
        ldp     x8, x9, [x16, #64]
        ldp     x10, x11, [x16, #80]
        ldp     x12, x13, [x16, #96]
        ldp     x14, x15, [x16, #112]
        ldr     x17, [x16, #136]
        ldp     x19, x20, [x16, #152]
        ldp     x21, x22, [x16, #168]
        ldp     x23, x24, [x16, #184]
        ldp     x25, x26, [x16, #200]
        ldp     x27, x28, [x16, #216]
        mov     x16, #0
        mov     x29, sp
        isb
        br      x17
        .globl  native_back
native_back:
        mov     sp, x29
        ldr     x9, [sp, #96]
        stp     x0, x1, [x9]
        stp     x19, x20, [x9, #16]
        str     x21, [x9, #32]
        ldp     x19, x20, [sp, #16]
        ldp     x21, x22, [sp, #32]
        ldp     x23, x24, [sp, #48]
        ldp     x25, x26, [sp, #64]
        ldp     x27, x28, [sp, #80]
        ldp     x29, x30, [sp], #112
        ret
    "
);
unsafe extern "C" {
    fn native_enter(registers: *const [u64; 31], end: *mut End);
    static native_back: u8;
    /// The compiler's own: makes the host's CPUs see new code.
    fn __clear_cache(start: *mut u8, end: *mut u8);
}

extern "C" fn on_signal(signal: libc::c_int, _: *mut libc::siginfo_t, context: *mut libc::c_void) {
    // SAFETY: the kernel gives a handler with `SA_SIGINFO` its thread's context, and nobody else has it.
    let cpu = unsafe { &mut (*context.cast::<libc::ucontext_t>()).uc_mcontext };
    let [start, end] = GUEST.each_ref().map(|at| at.load(Relaxed));
    if (start..end).contains(&cpu.pc) {
        cpu.regs[0] = signal as u64;
        cpu.regs[1] = cpu.pc;
        cpu.pc = (&raw const native_back).addr() as u64;
    } else if signal != KICK {
        // It's a fault of our own. It comes again at once, and ends the process as it should.
        // SAFETY: any thread may ask for this.
        unsafe { libc::signal(signal, libc::SIG_DFL) };
    }
}

fn listen() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        for signal in SIGNALS {
            // SAFETY: all zeros is an action without flags or a mask.
            let mut action: libc::sigaction = unsafe { mem::zeroed() };
            let handler: extern "C" fn(_, _, _) = on_signal;
            action.sa_sigaction = handler as *const () as usize;
            action.sa_flags = libc::SA_SIGINFO;
            // SAFETY: the handler only touches its own thread's context and two atomics.
            let set = unsafe { libc::sigaction(signal, &raw const action, null_mut()) };
            assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
        }
    });
}

/// No guest runs any more. The next engine may get the same addresses, and a fault there would be its own.
fn leave() {
    GUEST[1].store(0, SeqCst);
}

/// Keeps `[addr, addr + len)` in RAM while the real arm64 CPU runs guest code.
/// Fails loudly naming `RLIMIT_MEMLOCK` if `mlock(2)` is refused.
fn lock_native_ram(addr: *mut libc::c_void, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: `[addr, addr + len)` is the page-aligned private mapping owned by `GuestRam`.
    if unsafe { libc::madvise(addr, len, libc::MADV_DONTFORK) } != 0 {
        panic!(
            "madvise({addr:?}, {len} bytes, MADV_DONTFORK) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    for (advice, name) in [
        (libc::MADV_NOHUGEPAGE, "MADV_NOHUGEPAGE"),
        (libc::MADV_UNMERGEABLE, "MADV_UNMERGEABLE"),
    ] {
        // SAFETY: as above; `EINVAL` means the optional kernel feature is compiled out.
        if unsafe { libc::madvise(addr, len, advice) } != 0 {
            let err = std::io::Error::last_os_error();
            assert_eq!(
                err.raw_os_error(),
                Some(libc::EINVAL),
                "madvise({addr:?}, {len} bytes, {name}) failed: {err}"
            );
        }
    }
    // SAFETY: `[addr, addr + len)` is mapped and readable; `GuestRam::drop` unmaps and unlocks it.
    if unsafe { libc::mlock(addr, len) } == 0 {
        return;
    }
    let err = std::io::Error::last_os_error();
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid out-pointer for `getrlimit(RLIMIT_MEMLOCK)`.
    let limit_info = if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut limit) } == 0 {
        format!(
            " (RLIMIT_MEMLOCK soft={}, hard={})",
            limit.rlim_cur, limit.rlim_max
        )
    } else {
        String::from(" (could not read RLIMIT_MEMLOCK)")
    };
    panic!(
        "mlock({addr:?}, {len} bytes) failed: {err}{limit_info}; \
         raise RLIMIT_MEMLOCK so the host cannot page out pages compared with the real CPU"
    );
}

impl Machine {
    /// The host's CPU may run what is in `ram` now, and whoever faults there comes back.
    fn let_it_run(&self) {
        listen();
        let (host, len) = self.ram.mapping();
        let len = usize::try_from(len).unwrap();
        // SAFETY: the mapping is `ram`'s, and stays writable. Only what the guest does there changes.
        let set = unsafe {
            let all = libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC;
            libc::mprotect(host.as_ptr().cast(), len, all)
        };
        assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
        lock_native_ram(host.as_ptr().cast(), len);
        let range = host.as_ptr().addr()..host.as_ptr().addr() + len;
        // SAFETY: the range is mapped, and no thread runs there yet.
        unsafe { __clear_cache(host.as_ptr(), host.as_ptr().add(len)) };
        GUEST[0].store(range.start as u64, SeqCst);
        GUEST[1].store(range.end as u64, SeqCst);
    }
    /// Runs one of the faulting programs. Which signal ended it, and where?
    pub fn fault_natively(&self, entry: u64) -> (libc::c_int, u64) {
        self.let_it_run();
        let mut registers = [0; 31];
        registers[..2].copy_from_slice(&self.stacks());
        registers[17] = self.seen(entry);
        let mut end = End::default();
        // SAFETY: the guest is whole, may run, and comes back through the handler. Its stack is in `ram`, with room for
        // the handler too.
        unsafe { native_enter(&raw const registers, &raw mut end) };
        leave();
        (end.signal as libc::c_int, end.pc - self.seen(BASE))
    }
    /// Like `run`, with threads for the CPUs.
    pub fn run_natively(&self, cpus: &[u64], rounds: u64) -> Result<Vec<Said>, String> {
        self.let_it_run();
        // Nobody can look how far a thread is, so each has as long for all its rounds as a soft CPU for one.
        let places: Vec<[AtomicU64; 2]> = cpus.iter().map(|_| Default::default()).collect();
        let threads: Vec<AtomicI32> = cpus.iter().map(|_| AtomicI32::new(0)).collect();
        let ready = Barrier::new(cpus.len());
        let (tell, news) = channel();
        let said = thread::scope(|s| {
            for (id, &entry) in cpus.iter().enumerate() {
                let (ready, tell, thread) = (&ready, tell.clone(), &threads[id]);
                let mut registers = [0; 31];
                for (number, value) in self.registers(id, rounds) {
                    registers[usize::from(number)] = value;
                }
                registers[17] = self.seen(entry);
                s.spawn(move || {
                    stay_apart(id, cpus.len());
                    // SAFETY: it only says who asks.
                    thread.store(unsafe { libc::gettid() }, SeqCst);
                    let mut end = End::default();
                    ready.wait();
                    // SAFETY: the guest is whole, may run, and has no stack. It comes back through the handler, and its
                    // stores go to `ram`.
                    unsafe { native_enter(&raw const registers, &raw mut end) };
                    let _ = tell.send((id, self.said(&end)));
                });
            }
            drop(tell);
            let kick_all = || {
                for thread in &threads {
                    let thread = thread.load(SeqCst);
                    // SAFETY: a thread that has ended gets no signal, and one that isn't in the guest ignores it.
                    unsafe { libc::syscall(libc::SYS_tgkill, libc::getpid(), thread, KICK) };
                }
            };
            watch(cpus, &places, &news, &kick_all)
        });
        leave();
        said
    }

    fn said(&self, end: &End) -> Result<Said, String> {
        let into = end.pc - self.seen(BASE);
        let at = self.ram.bytes(Gpa(BASE + into), 4).unwrap();
        if end.signal != libc::SIGILL as u64 || at.read::<u32>(0) != Some(THROUGH) {
            return Err(format!(
                "ended with signal {}, {into:#x} into the machine, in round {}",
                end.signal, end.rounds
            ));
        }
        Ok(Said {
            rounds: end.rounds,
            met: end.met,
            wrong: end.wrong,
            cut_short: 0,
        })
    }
}
