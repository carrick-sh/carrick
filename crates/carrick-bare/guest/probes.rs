//! The reviewer's probes for real hardware. Not to be landed as they are.
use crate::support::*;
use carrick_arch::*;

const CODE: u64 = 0x40_0000;
const SP: u64 = 0x80_0000;
const RW: Rights = Rights {
    write: true,
    execute: false,
};
const RO: Rights = Rights {
    write: false,
    execute: false,
};
fn space(code: &[u8]) -> Space {
    let space = Space::new();
    space.map(SP - 4096, new_frame(), RW);
    space.map_code(CODE, code, 1);
    space.activate();
    space
}
fn go(regs: &mut Regs) -> Trap {
    loop {
        match A::enter_user(regs) {
            Trap::Pending => {
                A::cpu().pending.swap(0, SeqCst);
            }
            other => return other,
        }
    }
}
fn start() -> Regs {
    Regs::start(user(CODE), user(SP))
}

/// One program loads DS, ES, FS and GS. The next one, in a space of its own, reads them.
pub fn selectors(cx: &mut Cx) {
    // mov eax, 0x2b; mov ds, eax; mov es, eax; mov fs, eax; mov gs, eax; syscall
    space(&[
        0xb8, 0x2b, 0, 0, 0, 0x8e, 0xd8, 0x8e, 0xc0, 0x8e, 0xe0, 0x8e, 0xe8, 0x0f, 0x05,
    ]);
    assert_eq!(go(&mut start()), Trap::Syscall { imm: 0 });
    // mov ebx, ds; mov ebp, es; mov esi, fs; mov edi, gs; syscall
    space(&[0x8c, 0xdb, 0x8c, 0xc5, 0x8c, 0xe6, 0x8c, 0xef, 0x0f, 0x05]);
    A::load_extra(&Extra::default());
    let mut regs = start();
    assert_eq!(go(&mut regs), Trap::Syscall { imm: 0 });
    let left = [regs.rbx, regs.rbp, regs.rsi, regs.rdi];
    assert_eq!(left, [0; 4], "the last program's selectors");
    cx.shared.done.store(cx.rounds(), Release);
}

/// A word that starts in the user half and ends past it.
pub fn last_word(cx: &mut Cx) {
    space(&[0x0f, 0x05]).map(UserVa::END - 4096, new_frame(), RO);
    let at = user(UserVa::END - 1);
    assert_eq!(A::user_u32(at, UserOp::Load), Err(Refused));
    cx.shared.done.store(cx.rounds(), Release);
}

/// A program sets AC, and uses a selector with the local table's bit. The CPU looks for that table
/// at address 0, where the program has a page with a data segment in it.
pub fn local_table(cx: &mut Cx) {
    // pushfq; or dword ptr [rsp], 0x40000; popfq; mov eax, 7; mov ds, eax; mov ebx, ds; syscall
    let space = space(&[
        0x9c, 0x81, 0x0c, 0x24, 0, 0, 4, 0, 0x9d, 0xb8, 7, 0, 0, 0, 0x8e, 0xd8, 0x8c, 0xdb, 0x0f,
        0x05,
    ]);
    let table = new_frame();
    // SAFETY: a new frame.
    unsafe { A::window(table).cast::<u64>().write(0x00cf_f300_0000_ffff) };
    space.map(0, table, RW);
    let mut regs = start();
    let trap = go(&mut regs);
    // `Syscall` means that the CPU took the program's own descriptor. Then a call gate works too,
    // and the program can have ring 0.
    assert_eq!(
        trap,
        Trap::Fault(UserFault::GeneralProtection),
        "ds={:#x}",
        regs.rbx
    );
    cx.shared.done.store(cx.rounds(), Release);
}

/// Single steps across SYSCALL. The kernel must never see the step itself.
pub fn step_over_syscall(cx: &mut Cx) {
    // pushfq; or dword ptr [rsp], 0x100; popfq; syscall; nop; syscall
    space(&[
        0x9c, 0x81, 0x0c, 0x24, 0, 1, 0, 0, 0x9d, 0x0f, 0x05, 0x90, 0x0f, 0x05,
    ]);
    for round in 0..cx.rounds() {
        let mut regs = start();
        let mut seen = [(0, Trap::Pending); 3];
        for seen in &mut seen {
            let trap = go(&mut regs);
            *seen = (regs.rip - CODE, trap);
        }
        let (call, step) = (Trap::Syscall { imm: 0 }, Trap::Fault(UserFault::Step));
        assert_eq!(seen, [(11, call), (12, step), (14, call)]);
        cx.shared.done.store(round + 1, Release);
    }
}

const VA: u64 = 0x50_0000_1000;
const SPACES: usize = 3;
const PAGES: u64 = 4;
static ROOTS: [AtomicU64; SPACES] = [const { AtomicU64::new(0) }; SPACES];
static BUSY: [AtomicU64; SPACES] = [const { AtomicU64::new(0) }; SPACES];
static FLOOR: [[AtomicU64; PAGES as usize]; SPACES] =
    [const { [const { AtomicU64::new(0) }; PAGES as usize] }; SPACES];
static LEFT: AtomicU64 = AtomicU64::new(0);
/// A third of the CPUs unmap pages of three spaces, flush, and change what was there. The others go
/// from space to space, read, and idle with and without a space. Nobody may see a page after its
/// flush.
pub fn flush_storm(cx: &mut Cx) {
    let writers = (cx.cpus / 3).max(1);
    if cx.cpu == FIRST {
        for root in &ROOTS {
            let space = Space::new();
            for page in 0..PAGES {
                space.map(VA + 4096 * page, new_frame(), RO);
            }
            root.store(space.table().0, Release);
        }
    }
    let spaces: [Space; SPACES] = core::array::from_fn(|i| {
        loop {
            match ROOTS[i].load(Acquire) {
                0 => core::hint::spin_loop(),
                root => break Space::from_table(Frame(root)),
            }
        }
    });
    let mut round = 0;
    loop {
        let i = cx.chance.below(SPACES as u64) as usize;
        let page = cx.chance.below(PAGES);
        if cx.cpu.0 >= writers {
            spaces[i].activate();
            for _ in 0..cx.chance.below(60) {
                let floor = FLOOR[i][page as usize].load(SeqCst);
                let mut got = 0u64;
                let to = (&raw mut got).cast();
                // SAFETY: a user address, and a word of ours.
                let left = unsafe { A::copy_user(to, (VA + 4096 * page) as *const u8, 8) };
                assert!(
                    left != 0 || got >= floor && got >> 48 == 0,
                    "{got:#x}, {floor:#x}"
                );
                cx.shared.out[0].fetch_add((left == 0) as u64, Relaxed);
            }
            let next = cx.chance.below(6);
            if next < 2 {
                A::activate_kernel();
            }
            if (1..3).contains(&next) {
                A::cpu().pending.swap(0, SeqCst);
                A::alarm(Some(Ticks(A::now().0 + cx.chance.below(200_000))));
                A::idle();
            }
            continue;
        }
        if round == cx.rounds() {
            break;
        }
        round += 1;
        if cx.chance.below(4) == 0 {
            spaces[cx.chance.below(3) as usize].activate();
        }
        while BUSY[i].swap(1, SeqCst) != 0 {
            core::hint::spin_loop();
        }
        let entry = spaces[i].entry(user(VA + 4096 * page));
        let raw = entry.swap(0, SeqCst);
        let Entry::Page(frame, _) = <A as Arch>::Pte::decode(raw) else {
            panic!("no page");
        };
        let start = user(VA);
        let pages = if cx.chance.below(3) == 0 { 40 } else { 4 };
        A::flush(spaces[i].root(), VaRange { start, pages }).wait();
        // SAFETY: all its uses are atomic.
        let word = unsafe { A::window(frame).cast::<AtomicU64>().as_ref() };
        let old = word.swap(0xdead << 48, SeqCst);
        cx.spin(200);
        FLOOR[i][page as usize].store(old + 1, SeqCst);
        word.store(old + 1, SeqCst);
        entry.store(raw, SeqCst);
        BUSY[i].store(0, SeqCst);
        if cx.cpu == FIRST {
            cx.shared.done.store(round, Release);
        }
    }
    LEFT.fetch_add(1, SeqCst);
    while cx.cpu == FIRST && LEFT.load(SeqCst) < writers as u64 {
        core::hint::spin_loop();
    }
}
