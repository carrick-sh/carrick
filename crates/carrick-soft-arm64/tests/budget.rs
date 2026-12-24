//! What translated code takes of the host's memory. The CPU has to keep to its share of the machine's budget, and to run the
//! guest right all the same. It's a test program of its own, because it asks the host how much memory this process has.
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]

use carrick_machine::GuestRam;
use carrick_soft::budget::{CpuBudget, HostBytes, TranslationBudget};
use carrick_soft_arm64::{
    Gpr, OperandRegister,
    cpu::Cpu,
    dispatch::{RunControl, Stop},
    memory::Shared,
    state::{
        CpuState, ExceptionLevel, ProgramCounter, RegisterValue, Sctlr, StackSelect, SystemValue,
    },
};
use carrick_wire::Gpa;
use host_memory::{alone, resident, trim, used};
use std::{num::NonZeroUsize, sync::Barrier, thread};

#[path = "../../carrick-soft/tests/host_memory/mod.rs"]
mod host_memory;

/// Three kinds of blocks, and each fills the budget with something else. Each adds one to X1 and jumps to the next page.
#[derive(Clone, Copy, Debug)]
enum Kind {
    /// Nothing more. It takes the tables, and what there is for each block.
    Short,
    /// And 60 times NOP.
    Copied,
    /// And 60 times LDR X3, [X2]. Each has an address check, and an exit for the case that it fails.
    Checked,
}
use Kind::{Checked, Copied, Short};

/// So many pages of 4 KiB have each kind. The guest finds the same code in all of them, so it takes next to nothing itself.
const PAGES: u64 = 64 * 512;
const RAM: u64 = 2 << 20;
// Arm ARM D13.2: 4 KiB pages, 39 bits of address in each half, 40 bits of physical address, write-back everywhere.
const TCR: u64 = 0x62_bf10_3f10;
const TABLE: u64 = 3;
/// A page that EL1 may write and run.
const PAGE: u64 = (1 << 10) | (0b11 << 8) | 3;

fn memory() -> GuestRam {
    let ram = GuestRam::new(Gpa(0), RAM).unwrap();
    let put = |at: u64, value: u64| {
        ram.bytes(Gpa(at), 8).unwrap().write(0, &value).unwrap();
    };
    put(0, 0x1000 | TABLE);
    put(0x1000, 0x2000 | TABLE);
    for kind in [Short, Copied, Checked] {
        let (table, page) = (0x3000 + kind as u64 * 0x1000, 0x8000 + kind as u64 * 0x1000);
        for entry in 0..PAGES / 512 {
            put(
                0x2000 + (kind as u64 * PAGES / 512 + entry) * 8,
                table | TABLE,
            );
        }
        for entry in 0..512 {
            put(table + entry * 8, page | PAGE);
        }
        let mut code: Vec<u32> = vec![0x9100_0421]; // add x1, x1, #1
        code.extend(match kind {
            Short => vec![],
            Copied => vec![0xd503_201f; 60],
            Checked => vec![0xf940_0043; 60],
        });
        // A jump to the next page, from its own end.
        code.push(0x1400_0000 | (1024 - code.len() as u32));
        for (at, word) in code.iter().enumerate() {
            let place = ram.bytes(Gpa(page + 4 * at as u64), 4).unwrap();
            place.write(0, word).unwrap();
        }
    }
    ram
}

fn shared(ram: &GuestRam, cpus: usize, machine: HostBytes) -> Shared<'_> {
    let cpus = NonZeroUsize::new(cpus).unwrap();
    let budget = TranslationBudget {
        machine,
        ..TranslationBudget::DEFAULT
    };
    Shared::new(ram, cpus, budget).unwrap()
}

fn register(number: u8) -> OperandRegister {
    OperandRegister::Gpr(Gpr::new(number).unwrap())
}

fn cpu<'m>(shared: &'m Shared<'m>, number: usize, control: &'m RunControl) -> Cpu<'m> {
    let mut state = CpuState::default();
    state.pstate.el = ExceptionLevel::El1;
    state.pstate.sp = StackSelect::El1;
    state.el1.mair = SystemValue(0xff);
    state.el1.tcr = SystemValue(TCR);
    // MMU and caches.
    state.el1.sctlr = Sctlr(1 | (1 << 2) | (1 << 12));
    state.write_operand(register(2), RegisterValue(0x9000));
    Cpu::new(shared, number, control, state).unwrap()
}

/// Runs the code in the first `pages` pages of `kind`, one after the other, and comes back after `part` blocks at the latest.
/// Each page has to add its one. Returns the most that the CPU counted.
fn run(cpu: &mut Cpu<'_>, kind: Kind, pages: u64, part: u64) -> HostBytes {
    let start = kind as u64 * PAGES * 4096;
    let end = start + pages * 4096;
    cpu.state.pc = ProgramCounter(start);
    let sum = |cpu: &Cpu<'_>| cpu.state.read_operand(register(1)).0;
    let before = sum(cpu);
    let mut most = HostBytes::default();
    while cpu.state.pc.0 != end {
        let at = cpu.state.pc.0;
        assert!((start..end).contains(&at), "it went another way: {at:#x}");
        // A page is a block, or more than one if a load needs Rust. So it never runs past the end.
        let left = (end - at).div_ceil(4096);
        let (_, stop) = cpu.run(part.min(left));
        assert_eq!(stop, Stop::Budget);
        most = most.max(cpu.translation_bytes());
    }
    assert_eq!(sum(cpu) - before, pages, "a block ran twice, or not at all");
    most
}

const EVERY: [(Kind, u64); 3] = [(Short, 20_000), (Copied, 12_000), (Checked, 1_500)];

/// Runs through much more code than there is room for, of one kind after the other. What the CPU counts must be within its
/// budget. And the host must not have given more: an allocator that keeps for later what one kind has left would not be counted.
#[test]
fn translated_code_stays_within_its_budget() {
    let _alone = alone();
    let most = CpuBudget::LEAST.get();
    let ram = memory();
    let control = RunControl::default();
    {
        // The first blocks bring what a process has once.
        let shared = shared(&ram, 1, CpuBudget::LEAST);
        let mut first = cpu(&shared, 0, &control);
        for kind in [Short, Copied, Checked] {
            run(&mut first, kind, 10, 1);
        }
    }

    let mut smallest = most;
    let after = [Short, Checked, Copied, Short, Copied, Checked, Short];
    let after = after.map(|kind| EVERY[kind as usize]);
    for kinds in [&EVERY[..1], &EVERY[1..2], &EVERY[2..], &after] {
        trim();
        let had = resident();
        let shared = shared(&ram, 1, CpuBudget::LEAST);
        let heap = used();
        let mut cpu = cpu(&shared, 0, &control);
        // A CPU has a TLB and other things in any case, and they aren't for translated code.
        let anyway = used() - heap;
        println!("A new CPU has {anyway} bytes of the heap.");
        println!("{kinds:?}, within {most} bytes:");
        for &(kind, pages) in kinds {
            // One by one, and in chains, where the blocks lead to each other.
            for part in [1, 1_000] {
                let evicted = cpu.code_residency().evictions;
                let largest = run(&mut cpu, kind, pages, part).get();
                let grown = resident().saturating_sub(had);
                let census = cpu.code_residency();
                println!(
                    "  {kind:?}: {} blocks. It counted {largest} at most. The process has grown by {grown}, the heap by {}.",
                    census.blocks,
                    used().saturating_sub(heap),
                );
                assert!(census.evictions > evicted, "there was room for all");
                assert!(largest <= most, "it counted {largest} bytes, of {most}");
                let may = most + anyway;
                assert!(grown <= may, "the host has given {grown} bytes, of {may}");
                smallest = smallest.min(largest);
            }
        }
    }
    // It isn't enough to keep little. The budget is there to be used.
    assert!(
        smallest >= most / 5 * 3,
        "it used only {smallest} bytes, of {most}"
    );
}

/// A CPU has links for several address spaces at the same time. A block that goes has to go from all of them, and not only
/// from those of the space that is running. Otherwise the links of the others hold its memory, and there is room for fewer
/// blocks.
#[test]
fn a_block_goes_from_every_address_space() {
    let _alone = alone();
    let ram = memory();
    let control = RunControl::default();
    let shared = shared(&ram, 1, CpuBudget::LEAST);
    let mut cpu = cpu(&shared, 0, &control);
    let mut alone = None;
    for turn in 0..3 {
        for (space, kind) in (1..).zip([Copied, Checked, Copied, Checked]) {
            // The same tables, with another ASID in bits 48 to 63.
            cpu.state.named.ttbr0 = SystemValue(space << 48);
            let (kind, pages) = EVERY[kind as usize];
            let largest = run(&mut cpu, kind, pages, 1_000);
            assert!(largest <= CpuBudget::LEAST, "it counted {largest:?}");
            // As much code as there may be, and here it is as much as the first space had for itself.
            let code = cpu.code_residency().code_bytes.get();
            println!("Turn {turn}, space {space}, {kind:?}: {code} bytes of code.");
            let alone = *alone.get_or_insert(code);
            assert!(
                code >= alone / 20 * 19,
                "links hold what has gone: there was room for {code} bytes, and for {alone} at first"
            );
        }
    }
}

/// Four CPUs run out of room again and again, at the same moment. Each makes room among its own blocks, so nobody waits for
/// anybody, and nobody's blocks go for another one's.
#[test]
fn every_cpu_keeps_to_its_share() {
    const CPUS: usize = 4;
    let _alone = alone();
    let machine = CpuBudget::LEAST.times(CPUS);
    let ram = memory();
    let shared = shared(&ram, CPUS, machine);
    let controls: [RunControl; CPUS] = Default::default();
    let heap = used();
    let one = cpu(&shared, 0, &controls[0]);
    // As above: what a CPU has in any case.
    let may = machine.get() + CPUS * (used() - heap);
    drop(one);
    trim();
    let had = resident();
    let ready = Barrier::new(CPUS);
    let cpus: Vec<Cpu<'_>> = thread::scope(|s| {
        let running = controls.iter().enumerate().map(|(number, control)| {
            let (shared, ready) = (&shared, &ready);
            s.spawn(move || {
                let mut cpu = cpu(shared, number, control);
                ready.wait();
                for turn in 0..6 {
                    let (kind, pages) = EVERY[(number + turn) % 3];
                    let evicted = cpu.code_residency().evictions;
                    let largest = run(&mut cpu, kind, pages, 1_000);
                    assert!(cpu.code_residency().evictions > evicted, "there was room");
                    assert!(largest <= CpuBudget::LEAST, "CPU {number}: {largest:?}");
                }
                cpu
            })
        });
        let running: Vec<_> = running.collect();
        running.into_iter().map(|cpu| cpu.join().unwrap()).collect()
    });
    let grown = resident().saturating_sub(had);
    println!("{CPUS} CPUs: the process has grown by {grown}, of {}.", may);
    assert!(grown <= may, "the host has given {grown} bytes");
    drop(cpus);
}

/// A machine whose CPUs would get too little isn't built.
#[test]
fn a_share_that_is_too_small_is_refused() {
    let ram = memory();
    let budget = TranslationBudget {
        machine: CpuBudget::LEAST.times(4),
        ..TranslationBudget::DEFAULT
    };
    let with = |cpus| Shared::new(&ram, NonZeroUsize::new(cpus).unwrap(), budget);
    assert_eq!(with(4).unwrap().budget().bytes(), CpuBudget::LEAST);
    assert!(with(5).is_none());
}
