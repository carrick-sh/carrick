//! What the soft CPU refuses of our own kernel. No kernel runs on it yet, so this gives it each instruction by itself.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use carrick_bare::build_kernel;
use carrick_elf::{Elf, Machine};
use carrick_machine::GuestRam;
use carrick_soft_x86::{
    ExtentRecord, ExtentTable, FrameGpa, GuestCpuidView, LinearPlacement, OwnerGeneration, RootGpa,
    SensitiveOp, SoftCpu, SoftCpuExit, SoftMmuMemory, SoftSegment, SoftVcpuSeat,
    X86ExceptionVector, classify,
};
use carrick_wire::{Cursor, Gpa, record};
use std::collections::BTreeMap;

const PML4: u64 = 0x1000;
/// The instruction that is asked about, with `HLT` after it.
const CODE: u64 = 0x1_0000;
/// Every register points here.
const DATA: u64 = 0x2_0000;
const RAM: u64 = 2 << 20;
const GEN: OwnerGeneration = OwnerGeneration::FIRST;

struct Memory {
    ram: GuestRam,
    place: LinearPlacement,
    extents: ExtentTable,
}
impl Memory {
    /// The first 2 MiB are where they are, for the kernel alone.
    fn new() -> Memory {
        let ram = GuestRam::new(Gpa(0), RAM).unwrap();
        let put = |at, value: u64| ram.bytes(Gpa(at), 8).unwrap().write(0, &value).unwrap();
        put(PML4, 0x2000 | 3);
        put(0x2000, 0x3000 | 3);
        put(0x3000, 1 << 7 | 3);
        let mut extents = ExtentTable::new();
        assert!(extents.install(ExtentRecord::new(FrameGpa::new(0), RAM, GEN)));
        let root = RootGpa::page_aligned(FrameGpa::new(PML4)).unwrap();
        assert!(extents.set_root_generation(root, GEN));
        let (base, len) = ram.mapping();
        // SAFETY: `ram` stays as long as the placement does.
        let place = unsafe { LinearPlacement::with_x86_defaults(base.as_ptr().addr(), len) };
        Memory {
            ram,
            place: place.unwrap(),
            extents,
        }
    }
}
// SAFETY: it has the RAM, and only one thread uses it.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Refused {
    /// The guest hears that there is no such instruction, and we hear that the engine lacks it.
    Lacks,
    /// There is no such instruction.
    Undefined,
    /// The engine gives up, and with it the machine.
    Stops,
}
/// Runs one instruction in the kernel. What it does isn't asked, only whether the engine knows it.
fn refused(bytes: &[u8]) -> Option<Refused> {
    let mut memory = Memory::new();
    let code = memory.ram.bytes(Gpa(CODE), 16).unwrap();
    let padded: [u8; 16] = std::array::from_fn(|i| bytes.get(i).copied().unwrap_or(0xf4));
    code.write(0, &padded).unwrap();
    let mut cpu =
        SoftCpu::with_cpuid_view(&memory.extents, Box::new(GuestCpuidView::default())).unwrap();
    let ctx = cpu.context_mut();
    ctx.cr3 = PML4;
    ctx.cr4 |= 1 << 16; // our kernel turns FSGSBASE on
    ctx.xcr0 = 7;
    ctx.gpr = [DATA; 16];
    ctx.set_cpl(0);
    ctx.cs = SoftSegment::kernel_code64(8);
    ctx.ss = SoftSegment::kernel_data(16);
    ctx.rip = CODE;
    match cpu.step_block(&mut memory).unwrap() {
        SoftCpuExit::Exception(e) if e.vector == X86ExceptionVector::InvalidOpcode => {
            Some(match cpu.lacking() {
                Some(_) => Refused::Lacks,
                None => Refused::Undefined,
            })
        }
        SoftCpuExit::Sensitive {
            op:
                SensitiveOp::InImm { .. }
                | SensitiveOp::InDx { .. }
                | SensitiveOp::OutImm { .. }
                | SensitiveOp::OutDx { .. },
            ..
        } => None,
        SoftCpuExit::Sensitive { .. } => Some(Refused::Stops),
        SoftCpuExit::Continue { .. }
        | SoftCpuExit::Exception(_)
        | SoftCpuExit::Hlt { .. }
        | SoftCpuExit::Syscall { .. }
        | SoftCpuExit::SoftwareInterrupt { .. } => None,
    }
}

record! {
    /// How the file says what its parts are. The kernel is loaded without these: the code segment has constants, too.
    struct Section {
        name: u32,
        kind: u32,
        flags: u64,
        address: u64,
        offset: u64,
        size: u64,
        link: u32,
        info: u32,
        align: u64,
        entry_size: u64,
    }
}
/// `SHF_EXECINSTR`: it holds instructions.
const INSTRUCTIONS: u64 = 4;

/// Every kind of instruction in the file, with the bytes of the first one. Returns how many instructions there are.
fn kinds(file: &[u8], all: &mut BTreeMap<String, Vec<u8>>) -> usize {
    let elf = Elf::parse(file, Machine::X86_64).unwrap();
    let mut table = Cursor::new(&file[elf.header().sections.0 as usize..]);
    let mut count = 0;
    for _ in 0..elf.header().section_count {
        let part = table.take::<Section>().unwrap();
        if part.flags & INSTRUCTIONS == 0 {
            continue;
        }
        let mut rest = &file[part.offset as usize..][..part.size as usize];
        while !rest.is_empty() {
            let insn = classify(rest, CODE).expect("only instructions here");
            let bytes = rest[..insn.len].to_vec();
            all.entry(format!("{:?}", insn.raw.code())).or_insert(bytes);
            rest = &rest[insn.len..];
            count += 1;
        }
    }
    count
}

/// Whoever repairs one takes it out of the list. Until then, no kernel of ours can boot on this engine.
#[test]
fn what_it_refuses_of_our_kernel() {
    let mut all = BTreeMap::new();
    let mut count = 0;
    for (package, program) in [
        ("carrick-ladder", "rows"),
        ("carrick-ladder", "memory"),
        ("carrick-bare", "guest"),
    ] {
        count += kinds(&build_kernel(package, program), &mut all);
    }
    println!("{count} instructions of {} kinds", all.len());
    let refused: Vec<_> = (all.iter())
        .filter_map(|(kind, bytes)| Some((kind.as_str(), refused(bytes)?)))
        .collect();
    use Refused::*;
    let known = [
        // The kernel's entry loads every segment register, and its programs' too (N8 of #4561).
        ("Lldt_r32m16", Stops),
        ("Mov_Sreg_r32m16", Stops),
        ("Mov_Sreg_rm16", Stops),
        ("Mov_r32m16_Sreg", Stops),
        // It finds its own CPU with these (N7).
        ("Rdfsbase_r64", Lacks),
        ("Rdgsbase_r64", Lacks),
        // This one is there to be undefined.
        ("Ud2", Undefined),
        ("Wrfsbase_r64", Lacks),
        ("Wrgsbase_r64", Lacks),
    ];
    assert_eq!(
        refused, known,
        "the engine refuses more or less than we know"
    );
}
