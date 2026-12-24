//! What translated code takes of the host's memory. It's a test program of its own, because it asks the host how much memory
//! this process has, and other tests would disturb that.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use carrick_machine::GuestRam;
use carrick_soft::SOFT_TLB_REGIME_SLOTS;
use carrick_soft::budget::{CpuBudget, HostBytes};
use carrick_soft_x86::{
    ExtentRecord, ExtentTable, FrameGpa, GuestCpuidView, LinearPlacement, OwnerGeneration, RootGpa,
    SoftCpu, SoftCpuExit, SoftMachine, SoftMmuMemory, SoftVcpuSeat, reg,
};
use carrick_wire::Gpa;
use std::alloc::{GlobalAlloc, Layout, System};
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The host's allocator, and how much of it is in use.
struct Counting;
#[global_allocator]
static HEAP: Counting = Counting;
static IN_USE: AtomicUsize = AtomicUsize::new(0);

/// What a piece really takes. The allocator has a word before each.
fn taken(piece: *mut u8) -> usize {
    // SAFETY: the system's allocator has made this piece, and it is still there.
    (unsafe { libc::malloc_usable_size(piece.cast()) }) + size_of::<usize>()
}

// SAFETY: all of it is the system's allocator, which only is asked for sizes besides.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's promise.
        let piece = unsafe { System.alloc(layout) };
        IN_USE.fetch_add(taken(piece), Relaxed);
        piece
    }
    unsafe fn dealloc(&self, piece: *mut u8, layout: Layout) {
        IN_USE.fetch_sub(taken(piece), Relaxed);
        // SAFETY: the caller's promise.
        unsafe { System.dealloc(piece, layout) }
    }
}

/// Each test here holds this, so that it finds nothing of another one's in the numbers.
fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How much memory this process has that isn't in a file.
fn resident() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let kib = |name| {
        let line = status.lines().find(|line| line.starts_with(name)).unwrap();
        let kib = line.split_whitespace().nth(1).unwrap();
        kib.parse::<usize>().unwrap()
    };
    (kib("RssAnon") + kib("RssShmem")) * 1024
}

/// Three kinds of blocks, and each fills the budget with something else.
#[derive(Clone, Copy, Debug)]
enum Kind {
    /// Nothing but a jump. It takes the tables, and what there is for each block.
    Short,
    /// POPCNT EAX, EAX, again and again. A helper has to know something about each.
    Helped,
    /// VPADDD YMM0, YMM1, YMM2. That's much code.
    Avx,
}
use Kind::{Avx, Helped, Short};

/// So many pages of 4 KiB have each kind. The guest finds the same code in all of them, so it takes next to nothing itself.
const PAGES: u64 = 128 * 512;
const RAM: u64 = 2 << 20;

struct Memory {
    ram: GuestRam,
    place: LinearPlacement,
    extents: ExtentTable,
}

impl Memory {
    fn new() -> Memory {
        let ram = GuestRam::new(Gpa(0), RAM).unwrap();
        let put = |at: u64, value: u64| {
            let word = ram.bytes(Gpa(at), 8).unwrap();
            word.write(0, &value).unwrap();
        };
        put(0, 0x1007);
        put(0x1000, 0x2007);
        for kind in [Short, Helped, Avx] {
            let (table, page) = (0x3000 + kind as u64 * 0x1000, 0x8000 + kind as u64 * 0x1000);
            for entry in 0..PAGES / 512 {
                put(0x2000 + (kind as u64 * PAGES / 512 + entry) * 8, table | 7);
            }
            for entry in 0..512 {
                put(table + entry * 8, page | 7);
            }
            let mut code: Vec<u8> = match kind {
                Short => vec![],
                Helped => [0xf3, 0x0f, 0xb8, 0xc0].repeat(63),
                Avx => [0xc5, 0xf5, 0xfe, 0xc2].repeat(63),
            };
            code.push(0xe9);
            for (at, byte) in code.iter().enumerate() {
                let place = ram.bytes(Gpa(page + at as u64), 1).unwrap();
                place.write(0, byte).unwrap();
            }
            // A jump to the next page, from its own end.
            let to = page + code.len() as u64;
            let place = ram.bytes(Gpa(to), 4).unwrap();
            place
                .write(0, &(page as u32 + 4096 - (to as u32 + 4)))
                .unwrap();
        }
        let mut extents = ExtentTable::new();
        let all = ExtentRecord::new(FrameGpa::new(0), RAM, OwnerGeneration::FIRST);
        assert!(extents.install(all));
        let root = RootGpa::page_aligned(FrameGpa::new(0)).unwrap();
        assert!(extents.set_root_generation(root, OwnerGeneration::FIRST));
        let (base, len) = ram.mapping();
        // SAFETY: `ram` stays in the same `Memory`.
        let place = unsafe { LinearPlacement::with_x86_defaults(base.as_ptr().addr(), len) };
        Memory {
            ram,
            place: place.unwrap(),
            extents,
        }
    }
}

// SAFETY: `ram` lives as long as the rest, and only one CPU uses it.
unsafe impl SoftMmuMemory for Memory {
    fn with_placement<R>(&self, f: impl FnOnce(&LinearPlacement) -> R) -> R {
        f(&self.place)
    }
    fn with_extents<R>(&self, f: impl FnOnce(&ExtentTable) -> R) -> R {
        f(&self.extents)
    }
    fn with_extents_mut<R>(&mut self, f: impl FnOnce(&mut ExtentTable) -> R) -> R {
        f(&mut self.extents)
    }
    fn is_seat_member(&self, seat: &SoftVcpuSeat) -> bool {
        self.extents.is_member(seat)
    }
}

fn cpu(mem: &Memory, budget: CpuBudget) -> SoftCpu {
    let view = Box::new(GuestCpuidView::default());
    let mut cpu = SoftCpu::with_budget(&mem.extents, view, budget).unwrap();
    let ctx = cpu.context_mut();
    ctx.xcr0 = 7;
    ctx.gpr[reg::RAX] = 1;
    cpu
}

/// Runs the code in these pages of `kind`, one after the other. The most that it counted.
fn run(cpu: &mut SoftCpu, mem: &mut Memory, kind: Kind, pages: Range<u64>) -> HostBytes {
    cpu.context_mut().rip = (kind as u64 * PAGES + pages.start) * 4096;
    let mut most = HostBytes::default();
    for _ in pages {
        let end = cpu.step_block(mem).unwrap();
        let SoftCpuExit::Continue { next_rip } = end else {
            panic!("{end:?}");
        };
        cpu.context_mut().rip = next_rip;
        most = most.max(cpu.translation_bytes());
    }
    most
}

/// Runs through much more code than there is room for, of one kind after the other. What the CPU counts must be within its
/// budget. And the host must not have given more: an allocator that keeps for later what one kind has left would not be counted.
#[test]
fn translated_code_stays_within_its_budget() {
    let _alone = alone();
    let budget = CpuBudget::new(HostBytes::mib(8)).unwrap();
    let most = budget.bytes().get();
    let mut mem = Memory::new();
    // The first blocks bring what a process has once, such as the decoder's tables.
    let mut first = cpu(&mem, budget);
    for kind in [Short, Helped, Avx] {
        run(&mut first, &mut mem, kind, 0..10);
    }
    drop(first);

    let mut smallest = most;
    let every = [(Short, 20_000), (Helped, 4_000), (Avx, 1_500)];
    let after = [Short, Avx, Helped, Short, Helped, Avx, Short].map(|kind| every[kind as usize]);
    for kinds in [&every[..1], &every[1..2], &every[2..], &after] {
        // SAFETY: it only gives back what nobody uses.
        unsafe { libc::malloc_trim(0) };
        let had = resident();
        let mut cpu = cpu(&mem, budget);
        let heap = IN_USE.load(Relaxed);
        println!("{kinds:?}, within {most} bytes:");
        for &(kind, pages) in kinds {
            let evicted = cpu.code_residency().evictions;
            let largest = run(&mut cpu, &mut mem, kind, 0..pages).get();
            let grown = resident().saturating_sub(had);
            let heap = IN_USE.load(Relaxed).saturating_sub(heap);
            let (census, arena) = (cpu.code_residency(), cpu.code_arena());
            println!(
                "  {kind:?}: {} blocks. It counted {largest} at most. Now {} are for code, {} for what goes with it, and the \
                 process has grown by {grown}, the heap by {heap}.",
                census.blocks, arena.mapped_bytes, arena.data_bytes,
            );
            assert!(census.evictions > evicted, "there was room for all");
            assert!(largest <= most, "it counted {largest} bytes, of {most}");
            assert!(grown <= most, "the host has given {grown} bytes, of {most}");
            // Nothing of a block is on the heap. Only the links remember some pages there, and the budget has room for them.
            let pages = budget.for_pages(SOFT_TLB_REGIME_SLOTS).get();
            assert!(
                heap <= pages,
                "the heap has grown by {heap} bytes, of {pages}"
            );
            smallest = smallest.min(largest);
        }
    }
    // It isn't enough to keep little. The budget is there to be used.
    assert!(
        smallest >= most / 5 * 3,
        "it used only {smallest} bytes, of {most}"
    );
    drop(mem.ram);
}

/// A new block needs room, and the one that has just run goes for it, because all others have been used again. Its exit still
/// waits for a link to the new one. That exit is gone now, and nobody may take the new block's own exit for it, or the block
/// leads to itself.
#[test]
fn a_block_may_go_while_the_next_one_comes() {
    let _alone = alone();
    let mem = Memory::new();
    // Two regions for code fit in here. So what goes with the blocks runs out of room first, and a new block looks for that
    // before it has any code.
    let cpu = cpu(&mem, CpuBudget::new(HostBytes::mib(9)).unwrap());
    let mut machine = SoftMachine::from_parts(cpu, mem);
    // Runs so many blocks from `page` on. With `each`, the CPU comes back after each block, and that marks it as used.
    let mut run = |page: u64, blocks: u64, each: bool| {
        let start = (Helped as u64 * PAGES + page) * 4096;
        machine.context_mut().rip = start;
        let mut done = 0;
        while done < blocks {
            let mut running = machine.running();
            let most = if each { 1 } else { blocks - done };
            let launch = running.run_chain(most, &|| false, |_, _| {});
            let launch = launch.unwrap();
            assert_eq!(launch.exit, None);
            done += launch.blocks;
        }
        let end = machine.context().rip;
        assert_eq!(end, start + blocks * 4096, "it went another way");
        machine.cpu().code_residency()
    };
    // As many as there is room for.
    let mut used = 0;
    while run(used, 1, true).evictions == 0 {
        used += 1;
    }
    let mut new = used;
    for _ in 0..100 {
        run(0, used - 1, true);
        let before = run(0, used - 1, true).evictions;
        let after = run(new, 5, false).evictions;
        assert!(after > before, "there was room for all");
        new += 5;
    }
}
