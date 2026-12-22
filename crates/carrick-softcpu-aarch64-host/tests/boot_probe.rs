//! The first production boot probe (#1236 M2-1): the production EL1 image
//! runs from its ELF entry through the native copy-through engine under a
//! block budget, and prints `boots to PC=... after N blocks / fails at ...`.
//! Set CARRICK_A64_ELF to the freshly built carrick-el1-image
//! OUT_DIR/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1.
//! Linux arm64 only (the hosted arm64 job's `--ignored` step).
//!
//! Start at the image entry, after the vector's handoff: EL1h, DAIF masked,
//! x0 = an EL0 SVC trap frame on slot zero's EL1 stack, x30 = a return
//! sentinel. Physical memory holds the image, vectors, EL1 backing and
//! production bootstrap tables. A second, diagnostic pass backs faulting
//! physical pages on demand and reports where it stops.
#![cfg(all(target_arch = "aarch64", target_os = "linux"))]
// Test helpers outside #[test] fns fail loudly on malformed fixtures.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use carrick_aarch64::staged_cpu::{RootBootFields, StagedCpu};
use carrick_el1_abi::{
    ContextGeneration, CurrentTask, DELEGATED_FLAG_READABLE, DELEGATED_FLAG_WRITABLE,
    DELEGATED_STATE_GUEST, DelegatedOpenFile, EL1_CURRENT_TASKS_BASE, EL1_DYNAMIC_METADATA_BASE,
    EL1_DYNAMIC_METADATA_EXTENT_SIZE, EL1_FD_MAP_BASE, EL1_OPEN_FILE_TABLE_BASE,
    EL1_STACK_GUARD_TABLES_BASE, El1TaskId, FdMapSlot, HostObjectBinding, SnapshotGeneration,
    TrapFrame, is_el1_stack_guard, stack_slot_top,
};
use carrick_guest_arch::FrameGpa;
use carrick_mem::arch_sysregs::{MAIR_EL1_BOOTSTRAP, SCTLR_EL1_BOOTSTRAP, TCR_EL1_BOOTSTRAP};
use carrick_mem::memory::{
    Aarch64SyscallMailbox, El1IrqMode, LINUX_CARRIER_MAINT_ROOT_BASE, LINUX_EL0_TRAMPOLINE_BASE,
    LINUX_EL1_KERNEL_BASE, LINUX_EL1_KERNEL_SIZE, LINUX_EL1_MAINT_BASE, LINUX_EL1_VECTORS_BASE,
    LINUX_FD_CEILING_CONTROL_BASE, LINUX_FD_CEILING_CONTROL_SIZE, LINUX_IDENTITY_PAGE_BASE,
    LINUX_IDENTITY_PAGE_SIZE, LINUX_PAGE_TABLES_BASE, LINUX_STACK_TOP,
    LINUX_SYSCALL_MAILBOX_ARENA_SIZE, LINUX_SYSCALL_MAILBOX_BASE, el0_trampoline_bytes,
    el1_maintenance_bytes, el1_stack_guard_tables, el1_vectors_bytes,
    el1_vectors_bytes_mailbox_clock, stage1_carrier_maintenance_page_tables,
    stage1_hvpatch_page_tables, stage1_identity_page_tables,
};
use carrick_softcpu_aarch64::dispatch::{
    BlockMemory, CHAIN_QUANTUM, ChainBudget, ChainExit, Controls, DispatchCache, ExecuteBlock,
    HandoffRule, Report, ResidentBlock, RunControl, RunWork, SpawnExecutor, Stop, Tenure, run,
    run_controlled,
};
use carrick_softcpu_aarch64::handler::{
    CodeGeneration, Event, ExclusiveMonitor, GuestMemory, MemoryFault,
};
use carrick_softcpu_aarch64::state::{
    CpuState, ExceptionLevel, InterruptMasks, ProgramCounter, RegisterValue, SavedPstate, Sctlr,
    StackPointer, StackSelect, SystemValue, VirtualAddress,
};
use carrick_softcpu_aarch64::translate::{
    BlockExit, BlockLimits, ExitReason, InstructionClass, TranslatedBlock,
};
use carrick_softcpu_aarch64::{ExceptionKind, Gpr, OperandRegister};
use carrick_softcpu_aarch64_host::{HostBlockRunner, HostCode, HostError, SoftMemory};
use core::mem::offset_of;
use core::num::NonZeroU64;
use core::sync::atomic::Ordering;
use std::collections::{BTreeMap, VecDeque};

#[path = "fixtures/dynamic_root.rs"]
mod dynamic_root;
use dynamic_root::{DynamicRoot, FixtureRoot};

const PAGE: u64 = 4096;
const INITIAL_METADATA_END: u64 =
    EL1_DYNAMIC_METADATA_BASE + EL1_DYNAMIC_METADATA_EXTENT_SIZE as u64;

/// Fixture instrumentation and loader helpers around the production RAM owner.
struct Pages {
    memory: SoftMemory,
    read_boot_root: bool,
}

impl Default for Pages {
    fn default() -> Self {
        Self {
            memory: SoftMemory::new().expect("physical inventory"),
            read_boot_root: false,
        }
    }
}

impl Pages {
    fn map_zero(&mut self, address: u64) {
        self.memory
            .map_zero(FrameGpa::new(address & !(PAGE - 1)))
            .expect("fixture page");
    }

    fn unmap(&mut self, address: u64) {
        self.memory
            .unmap_frame(FrameGpa::new(address & !(PAGE - 1)))
            .expect("unmap fixture page");
    }

    fn load(&mut self, at: u64, bytes: &[u8]) {
        if !bytes.is_empty() {
            let first = at & !(PAGE - 1);
            let last = (at + bytes.len() as u64 - 1) & !(PAGE - 1);
            for page in (first..=last).step_by(PAGE as usize) {
                self.map_zero(page);
            }
            self.write(VirtualAddress(at), bytes)
                .expect("fixture bytes");
        }
    }
}

impl GuestMemory for Pages {
    fn stage1_is_local(&self) -> bool {
        self.memory.stage1_is_local()
    }

    fn code_cache_domain(&self) -> Option<carrick_softmmu::ExtentTableId> {
        self.memory.code_cache_domain()
    }

    fn fetch(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.memory.fetch(address, bytes)
    }

    fn read(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.memory.read(address, bytes)?;
        if address.0 == LINUX_PAGE_TABLES_BASE && bytes.len() == size_of::<u64>() {
            self.read_boot_root = true;
        }
        Ok(())
    }

    fn write(&mut self, address: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
        self.memory.write(address, bytes)
    }

    fn atomic_load(
        &mut self,
        address: VirtualAddress,
        width: carrick_softcpu_aarch64::handler::AtomicWidth,
        ordering: carrick_softcpu_aarch64::handler::AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        self.memory.atomic_load(address, width, ordering)
    }

    fn atomic_store(
        &mut self,
        address: VirtualAddress,
        width: carrick_softcpu_aarch64::handler::AtomicWidth,
        value: u64,
        ordering: carrick_softcpu_aarch64::handler::AtomicOrdering,
    ) -> Result<(), MemoryFault> {
        self.memory.atomic_store(address, width, value, ordering)
    }

    fn atomic_compare_exchange_value(
        &mut self,
        address: VirtualAddress,
        width: carrick_softcpu_aarch64::handler::AtomicWidth,
        expected: u64,
        desired: u64,
        success: carrick_softcpu_aarch64::handler::AtomicOrdering,
        failure: carrick_softcpu_aarch64::handler::AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        self.memory
            .atomic_compare_exchange_value(address, width, expected, desired, success, failure)
    }

    fn atomic_rmw(
        &mut self,
        address: VirtualAddress,
        width: carrick_softcpu_aarch64::handler::AtomicWidth,
        op: carrick_softcpu_aarch64::AtomicRmwOp,
        operand: u64,
        ordering: carrick_softcpu_aarch64::handler::AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        self.memory
            .atomic_rmw(address, width, op, operand, ordering)
    }

    fn exclusive_load(
        &mut self,
        address: VirtualAddress,
        shape: carrick_softcpu_aarch64::handler::ExclusiveShape,
        ordering: carrick_softcpu_aarch64::handler::AtomicOrdering,
    ) -> Result<
        (
            carrick_softcpu_aarch64::handler::ExclusiveValue,
            carrick_softcpu_aarch64::handler::ExclusiveToken,
        ),
        MemoryFault,
    > {
        self.memory.exclusive_load(address, shape, ordering)
    }

    fn exclusive_store(
        &mut self,
        address: VirtualAddress,
        token: carrick_softcpu_aarch64::handler::ExclusiveToken,
        shape: carrick_softcpu_aarch64::handler::ExclusiveShape,
        value: carrick_softcpu_aarch64::handler::ExclusiveValue,
        ordering: carrick_softcpu_aarch64::handler::AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        self.memory
            .exclusive_store(address, token, shape, value, ordering)
    }

    fn inline_ram_page(
        &self,
        frame: FrameGpa,
        writable: bool,
    ) -> Option<carrick_softmmu::InlineRamPage<'_>> {
        self.memory.inline_ram_page(frame, writable)
    }

    fn enter_inline_run<R>(
        &mut self,
        f: impl for<'a, 'run> FnOnce(
            &'a mut (dyn carrick_softcpu_aarch64::handler::InlineRunMemory<'run> + 'a),
        ) -> R,
    ) -> R {
        struct PagesRunView<'a, 'run> {
            inner: &'a mut (dyn carrick_softcpu_aarch64::handler::InlineRunMemory<'run> + 'a),
            read_boot_root: &'a mut bool,
        }
        impl<'run> carrick_softcpu_aarch64::handler::InlineRunMemory<'run> for PagesRunView<'_, 'run> {
            fn stage1_is_local(&self) -> bool {
                self.inner.stage1_is_local()
            }
            fn code_cache_domain(&self) -> Option<carrick_softmmu::ExtentTableId> {
                self.inner.code_cache_domain()
            }
            fn fetch(
                &mut self,
                address: VirtualAddress,
                bytes: &mut [u8],
            ) -> Result<(), MemoryFault> {
                self.inner.fetch(address, bytes)
            }
            fn read(
                &mut self,
                address: VirtualAddress,
                bytes: &mut [u8],
            ) -> Result<(), MemoryFault> {
                self.inner.read(address, bytes)?;
                if address.0 == LINUX_PAGE_TABLES_BASE && bytes.len() == size_of::<u64>() {
                    *self.read_boot_root = true;
                }
                Ok(())
            }
            fn write(&mut self, address: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
                self.inner.write(address, bytes)
            }
            fn atomic_load(
                &mut self,
                address: VirtualAddress,
                width: carrick_softcpu_aarch64::handler::AtomicWidth,
                ordering: carrick_softcpu_aarch64::handler::AtomicOrdering,
            ) -> Result<u64, MemoryFault> {
                self.inner.atomic_load(address, width, ordering)
            }
            fn atomic_store(
                &mut self,
                address: VirtualAddress,
                width: carrick_softcpu_aarch64::handler::AtomicWidth,
                value: u64,
                ordering: carrick_softcpu_aarch64::handler::AtomicOrdering,
            ) -> Result<(), MemoryFault> {
                self.inner.atomic_store(address, width, value, ordering)
            }
            fn atomic_compare_exchange_value(
                &mut self,
                address: VirtualAddress,
                width: carrick_softcpu_aarch64::handler::AtomicWidth,
                expected: u64,
                desired: u64,
                success: carrick_softcpu_aarch64::handler::AtomicOrdering,
                failure: carrick_softcpu_aarch64::handler::AtomicOrdering,
            ) -> Result<u64, MemoryFault> {
                self.inner.atomic_compare_exchange_value(
                    address, width, expected, desired, success, failure,
                )
            }
            fn atomic_rmw(
                &mut self,
                address: VirtualAddress,
                width: carrick_softcpu_aarch64::handler::AtomicWidth,
                op: carrick_softcpu_aarch64::AtomicRmwOp,
                operand: u64,
                ordering: carrick_softcpu_aarch64::handler::AtomicOrdering,
            ) -> Result<u64, MemoryFault> {
                self.inner.atomic_rmw(address, width, op, operand, ordering)
            }
            fn exclusive_load(
                &mut self,
                address: VirtualAddress,
                shape: carrick_softcpu_aarch64::handler::ExclusiveShape,
                ordering: carrick_softcpu_aarch64::handler::AtomicOrdering,
            ) -> Result<
                (
                    carrick_softcpu_aarch64::handler::ExclusiveValue,
                    carrick_softcpu_aarch64::handler::ExclusiveToken,
                ),
                MemoryFault,
            > {
                self.inner.exclusive_load(address, shape, ordering)
            }
            fn exclusive_store(
                &mut self,
                address: VirtualAddress,
                token: carrick_softcpu_aarch64::handler::ExclusiveToken,
                shape: carrick_softcpu_aarch64::handler::ExclusiveShape,
                value: carrick_softcpu_aarch64::handler::ExclusiveValue,
                ordering: carrick_softcpu_aarch64::handler::AtomicOrdering,
            ) -> Result<bool, MemoryFault> {
                self.inner
                    .exclusive_store(address, token, shape, value, ordering)
            }
            fn invalidate_code_frame(&mut self, frame: FrameGpa) -> Result<bool, MemoryFault> {
                self.inner.invalidate_code_frame(frame)
            }
            fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
                self.inner.code_generation(frame)
            }
            fn record_stage1_walk(&mut self) {
                self.inner.record_stage1_walk();
            }
            fn inline_ram_page_for_run(
                &self,
                frame: FrameGpa,
                writable: bool,
            ) -> Option<carrick_softmmu::InlineRamPage<'run>> {
                self.inner.inline_ram_page_for_run(frame, writable)
            }
        }
        let read_boot_root = &mut self.read_boot_root;
        self.memory.enter_inline_run(|inner| {
            let mut view = PagesRunView {
                inner,
                read_boot_root,
            };
            f(&mut view)
        })
    }

    fn invalidate_code_frame(&mut self, frame: FrameGpa) -> Result<bool, MemoryFault> {
        self.memory.invalidate_code_frame(frame)
    }

    fn mark_code_page(&mut self, frame: FrameGpa) -> Option<CodeGeneration> {
        self.memory.mark_code_page(frame)
    }

    fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
        self.memory.code_generation(frame)
    }
}

fn field(bytes: &[u8], offset: usize, width: usize) -> u64 {
    let mut v = [0u8; 8];
    v[..width].copy_from_slice(&bytes[offset..offset + width]);
    u64::from_le_bytes(v)
}

/// ELF64 program headers per the System V ABI: PT_LOAD file bytes at p_vaddr,
/// zero-filled to p_memsz. Returns e_entry.
fn load_elf(bytes: &[u8], memory: &mut Pages) -> u64 {
    assert_eq!(&bytes[..6], b"\x7fELF\x02\x01");
    assert_eq!(field(bytes, 18, 2), 183, "not AArch64");
    let entry = field(bytes, 24, 8);
    let table = field(bytes, 32, 8) as usize;
    let stride = field(bytes, 54, 2) as usize;
    for i in 0..field(bytes, 56, 2) as usize {
        let h = &bytes[table + i * stride..table + (i + 1) * stride];
        if field(h, 0, 4) != 1 {
            continue;
        }
        let (offset, vaddr) = (field(h, 8, 8) as usize, field(h, 16, 8));
        let (filesz, memsz) = (field(h, 32, 8) as usize, field(h, 40, 8));
        memory.load(vaddr, &bytes[offset..offset + filesz]);
        let mut page = (vaddr + filesz as u64) & !(PAGE - 1);
        while page < vaddr + memsz {
            memory.map_zero(page);
            page += PAGE;
        }
    }
    entry
}

// This probe starts after the vector handoff, so the trampoline page is
// unbacked. It is EL1-executable at stage 1 and stops at the provider fetch.
const RETURN_SENTINEL: u64 = LINUX_EL0_TRAMPOLINE_BASE;
const _: () = assert!(RETURN_SENTINEL == 0x2d_0000_0000);

fn assert_sentinel_return(cpu: &CpuState, strict: &Report<HostError>) {
    assert_eq!(
        strict.pc,
        ProgramCounter(RETURN_SENTINEL),
        "strict probe did not stop at the loader sentinel PC: {strict}"
    );
    assert_eq!(
        strict.stop,
        Stop::Fetch(VirtualAddress(RETURN_SENTINEL)),
        "strict probe did not stop on an instruction fetch from the loader sentinel: {strict}"
    );
    let exit_word = cpu
        .read_operand(OperandRegister::Gpr(Gpr::new(0).unwrap()))
        .0;
    println!("  returned to the loader sentinel: x0 (exit word) = {exit_word:#x}");
    assert_eq!(
        exit_word, 0,
        "strict probe returned non-zero exit word: {strict}"
    );
}

fn x(cpu: &CpuState, n: u8) -> u64 {
    cpu.read_operand(OperandRegister::Gpr(Gpr::new(n).unwrap()))
        .0
}

fn set_x(cpu: &mut CpuState, n: u8, v: u64) {
    cpu.write_operand(OperandRegister::Gpr(Gpr::new(n).unwrap()), RegisterValue(v));
}

/// The frame describes `getpid` (aarch64 nr 172 in x8) by SVC #0 from EL0.
fn enter(elf: &[u8]) -> (CpuState, Pages) {
    let (mut cpu, mut memory) = enter_unstamped(elf);
    carrick_softcpu_aarch64_host::stamp_soft_boot_carrier_capabilities(&mut cpu, |gpa, bytes| {
        memory.load(gpa, bytes);
        Ok(())
    })
    .expect("stamp soft carrier capabilities before EL1 boot");
    (cpu, memory)
}

fn enter_unstamped(elf: &[u8]) -> (CpuState, Pages) {
    let mut memory = Pages::default();
    for page in (LINUX_EL1_KERNEL_BASE..LINUX_EL1_KERNEL_BASE + LINUX_EL1_KERNEL_SIZE)
        .step_by(PAGE as usize)
    {
        if !is_el1_stack_guard(page) {
            memory.map_zero(page);
        }
    }
    // Back the first metadata extent touched by the image. Later grants
    // still have to cross the provider boundary.
    for page in (EL1_DYNAMIC_METADATA_BASE..INITIAL_METADATA_END).step_by(PAGE as usize) {
        memory.map_zero(page);
    }
    let entry = load_elf(elf, &mut memory);
    memory.load(LINUX_PAGE_TABLES_BASE, &stage1_identity_page_tables());
    memory.load(EL1_STACK_GUARD_TABLES_BASE, &el1_stack_guard_tables());
    memory.load(LINUX_EL1_VECTORS_BASE, &el1_vectors_bytes());

    let mut frame = [0u8; size_of::<TrapFrame>()];
    let mut put = |offset: usize, word: u64| {
        frame[offset..offset + size_of::<u64>()].copy_from_slice(&word.to_le_bytes());
    };
    put(
        core::mem::offset_of!(TrapFrame, x) + size_of::<[u64; 8]>(),
        172,
    );
    put(core::mem::offset_of!(TrapFrame, elr), 0x40_1000);
    put(
        core::mem::offset_of!(TrapFrame, esr),
        (0x15 << 26) | (1 << 25),
    );
    let frame_addr = stack_slot_top(0) - frame.len() as u64;
    memory.load(frame_addr, &frame);

    let mut cpu = CpuState::default();
    cpu.pstate.el = ExceptionLevel::El1;
    cpu.pstate.sp = StackSelect::El1;
    cpu.pstate.daif = InterruptMasks::ALL;
    cpu.pstate.pan = true;
    cpu.sp_el1 = StackPointer(frame_addr);
    cpu.pc = ProgramCounter(entry);
    cpu.el1.vbar = VirtualAddress(LINUX_EL1_VECTORS_BASE);
    cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
    cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
    cpu.named.ttbr0 = SystemValue(LINUX_PAGE_TABLES_BASE);
    cpu.named.ttbr1 = SystemValue(LINUX_PAGE_TABLES_BASE);
    cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);
    set_x(&mut cpu, 0, frame_addr);
    set_x(&mut cpu, 30, RETURN_SENTINEL);
    (cpu, memory)
}

fn assert_same_execution(a: &Report<HostError>, b: &Report<HostError>) {
    assert_eq!(a.stop, b.stop);
    assert_eq!(a.pc, b.pc);
    assert_eq!(a.blocks, b.blocks);
    assert_eq!(a.work.executed_blocks, b.work.executed_blocks);
    assert_eq!(a.work.retired_instructions, b.work.retired_instructions);
}

fn print_work(
    report: &Report<HostError>,
    publication: carrick_host_jit::PublicationWork,
    elapsed: std::time::Duration,
    traced: bool,
) {
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let seconds = elapsed.as_secs_f64();
    let work = report.work;
    println!(
        "engine work ({profile}, syscall trace={traced}) PC={:#x} budget_steps={} {work:?} {publication:?} elapsed_ns={} blocks/s={:.0} instr/s={:.0}",
        report.pc.0,
        report.blocks,
        elapsed.as_nanos(),
        work.executed_blocks as f64 / seconds,
        work.retired_instructions as f64 / seconds,
    );
}

fn probe(
    cpu: &mut CpuState,
    memory: &mut Pages,
    runner: &mut HostBlockRunner,
    budget: u64,
) -> Report<HostError> {
    let before = runner.publication_work();
    let start = std::time::Instant::now();
    let report = run(
        cpu,
        &mut ExclusiveMonitor::default(),
        memory,
        runner,
        BlockLimits::default(),
        budget,
    );
    print_work(
        &report,
        runner.publication_work().since(before),
        start.elapsed(),
        false,
    );
    report
}

fn check_chain_differential(
    mut fixture: impl FnMut() -> (CpuState, Pages),
    budget: u64,
    mut check: impl FnMut(&Report<HostError>, &mut Pages),
) {
    let mut previous = None;
    // Benchmark repetitions alternate which mode goes first, to distribute
    // host warmup and fixture setup effects across both sides.
    let first = std::env::var_os("CARRICK_TEST_CHAIN_FIRST").is_some();
    for enabled in [first, !first] {
        let (mut cpu, mut memory) = fixture();
        let mut runner = HostBlockRunner::new().unwrap().with_chaining(enabled);
        println!("production differential: chain={enabled}");
        let report = probe(&mut cpu, &mut memory, &mut runner, budget);
        check(&report, &mut memory);
        if let Some((before, state)) = &previous {
            assert_same_execution(before, &report);
            assert_eq!(&cpu, state);
        } else {
            previous = Some((report, cpu));
        }
    }
}

/// The code-arena contract on the arm64 host (#3710, #4078), through the
/// production dispatcher and `HostBlockRunner`: publishing a translated block
/// edits no host mapping. The only mapping calls a run makes are one `mmap`
/// per arena region and one `munmap` per released one: at most 2 calls at
/// 1,024 and 4,096 blocks (1 x 2 MiB region) and at most 32 calls at 98,304
/// distinct blocks (1.5x the 65,536-block `AARCH64_RESIDENCY` budget, where
/// 65,536 resident blocks occupy 13 x 2 MiB regions and all 32,768 evictions
/// reuse slots in place: 13 `mmap` + 12 `munmap` on drop = 25). No protection
/// ever changes, no arena region in the process is mapped any way but `r-x`
/// shared (no writable alias), and once blocks are gone what stays mapped is
/// within one region of the live code.
#[test]
fn translating_blocks_makes_no_mapping_call_per_block() {
    use carrick_host_jit::REGION_BYTES;
    const PC: u64 = 0x4000;
    let arena_mappings = || -> Vec<String> {
        std::fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .filter(|line| line.contains("memfd:carrick-jit"))
            .map(|line| line.split_whitespace().nth(1).unwrap().to_string())
            .collect()
    };
    let mut census = Vec::new();
    // 98,304 blocks = 1.5x AARCH64_RESIDENCY (65,536), matching x86's
    // `translating_blocks_makes_no_mapping_call_per_block` (#3863, #4078).
    for blocks in [1024u64, 4096, 98_304] {
        let mut memory = Pages::default();
        // `b .+4` per block, then hvc #2.
        for index in 0..blocks {
            memory.load(PC + 4 * index, &0x1400_0001_u32.to_le_bytes());
        }
        memory.load(PC + 4 * blocks, &0xd400_0042_u32.to_le_bytes());
        let mut cpu = CpuState::default();
        cpu.pstate.el = ExceptionLevel::El1;
        cpu.pstate.sp = StackSelect::El1;
        cpu.pc = ProgramCounter(PC);
        let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
        let before = carrick_host_jit::mapping_calls();
        let report = probe(&mut cpu, &mut memory, &mut runner, blocks + 2);
        let calls = carrick_host_jit::mapping_calls().since(before);
        assert!(matches!(
            report.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        assert_eq!(report.pc, ProgramCounter(PC + 4 * blocks + 4));
        assert_eq!(report.work.emitted_blocks, blocks + 1);
        let publication = runner.publication_work();
        assert_eq!(
            (publication.publications, publication.mprotect_calls),
            (blocks + 1, 0)
        );
        let arena = runner.code_arena();
        let maps = arena_mappings();
        // Every arena object mapped in this process, other tests' runners
        // included: this runner's regions are among them, and none is
        // mapped any way but read-execute.
        assert!(maps.len() >= arena.regions, "{maps:?}");
        assert!(maps.iter().all(|perms| perms == "r-xs"), "{maps:?}");
        // Blocks that are gone gave their memory back: what is still mapped
        // is within one region of the code still live.
        assert!(
            arena.mapped_bytes <= arena.live_bytes.next_multiple_of(REGION_BYTES) + REGION_BYTES,
            "{arena:?}"
        );
        census.push((blocks, calls, arena));
    }
    // At 1,024 and 4,096 blocks everything fits in a single 2 MiB region
    // (`<= 2` mapping calls). At 98,304 blocks (1.5x 64K `AARCH64_RESIDENCY`),
    // 65,536 resident AArch64 blocks occupy 13 x 2 MiB regions (`26 MiB`) and
    // reuse evicted slots in-place across all 32,768 evictions (`regions_created
    // == peak_mapped_bytes / REGION_BYTES`, `13 mmap + 12 munmap = 25 <= 32`
    // vs `294,912` per-block calls).
    assert!(
        census.iter().all(|&(blocks, calls, arena)| {
            let max_total = if blocks <= 4096 { 2 } else { 32 };
            calls.mprotect == 0
                && calls.mmap == arena.regions_created
                && calls.munmap == arena.regions_released
                && arena.regions_created <= (arena.peak_mapped_bytes / REGION_BYTES) as u64
                && calls.total() <= max_total
        }),
        "the arm64 host runner edits host mappings per translated block: {census:?}"
    );
}

#[test]
fn resident_loop_translates_only_two_blocks() {
    const PC: u64 = 0x4000;
    let mut counts = Vec::new();
    for iterations in [1, 100, 10_000] {
        let mut memory = Pages::default();
        // subs x0, x0, #1; b.ne back to subs; hvc #2.
        for (index, word) in [0xf100_0400_u32, 0x54ff_ffe1, 0xd400_0042]
            .into_iter()
            .enumerate()
        {
            memory.load(PC + 4 * index as u64, &word.to_le_bytes());
        }
        let mut cpu = CpuState::default();
        cpu.pstate.el = ExceptionLevel::El1;
        cpu.pstate.sp = StackSelect::El1;
        cpu.pc = ProgramCounter(PC);
        set_x(&mut cpu, 0, iterations);
        let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
        let report = probe(&mut cpu, &mut memory, &mut runner, iterations + 2);
        assert!(matches!(
            report.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        assert_eq!(report.pc, ProgramCounter(PC + 12));
        assert_eq!(report.work.executed_blocks, iterations + 1);
        assert_eq!(report.work.retired_instructions, iterations * 2 + 1);
        assert!(
            !runner.chain_blocks()
                || report.work.dispatches <= 4 + iterations.div_ceil(CHAIN_QUANTUM),
            "resident branch loop launched {} times for {iterations} iterations",
            report.work.dispatches,
        );
        let publication = runner.publication_work();
        counts.push((
            report.work.decoded_blocks,
            report.work.emitted_blocks,
            publication.publications,
            publication.mprotect_calls,
            publication.icache_syncs,
        ));
    }
    // The code arena (#3710) publishes without changing any protection.
    assert_eq!(counts, [(2, 2, 2, 0, 2); 3]);
}

#[test]
fn translated_memory_loop_walks_each_page_once() {
    const PC: u64 = LINUX_EL1_KERNEL_BASE;
    const SOURCE: u64 = PC + PAGE;
    const DEST: u64 = SOURCE + PAGE;
    const VALUE: u64 = 0x1122_3344_5566_7788;
    let mut work = Vec::new();
    for iterations in [1, 100, 10_000] {
        let mut memory = Pages::default();
        memory.load(LINUX_PAGE_TABLES_BASE, &stage1_identity_page_tables());
        // ldr x3, [x1]; str x3, [x2]; subs x0, x0, #1; b.ne to ldr; hvc #2.
        for (index, word) in [
            0xf940_0023_u32,
            0xf900_0043,
            0xf100_0400,
            0x54ff_ffa1,
            0xd400_0042,
        ]
        .into_iter()
        .enumerate()
        {
            memory.load(PC + 4 * index as u64, &word.to_le_bytes());
        }
        memory.load(SOURCE, &VALUE.to_le_bytes());
        memory.map_zero(DEST);
        let mut cpu = CpuState::default();
        cpu.pstate.el = ExceptionLevel::El1;
        cpu.pstate.sp = StackSelect::El1;
        cpu.pc = ProgramCounter(PC);
        cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
        cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
        cpu.named.ttbr0 = SystemValue(LINUX_PAGE_TABLES_BASE);
        cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);
        set_x(&mut cpu, 0, iterations);
        set_x(&mut cpu, 1, SOURCE);
        set_x(&mut cpu, 2, DEST);
        let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
        let report = probe(&mut cpu, &mut memory, &mut runner, 3 * iterations + 2);
        assert!(matches!(
            report.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        assert_eq!(report.pc, ProgramCounter(PC + 20));
        assert_eq!(read_u64(&mut memory, DEST), VALUE);
        assert_eq!(report.work.retired_instructions, 4 * iterations + 1);
        if runner.chain_blocks() {
            assert!(report.work.dispatches <= 4 + iterations.div_ceil(CHAIN_QUANTUM));
        } else {
            assert_eq!(report.work.dispatches, report.work.executed_blocks);
        }
        work.push((report.work.stage1_walks, report.work.memory_exits));
    }
    assert_eq!(work, [(3, 2); 3]);
}

fn load_words(memory: &mut Pages, pc: u64, words: &[u32]) {
    for (index, word) in words.iter().enumerate() {
        memory.load(pc + 4 * index as u64, &word.to_le_bytes());
    }
}

fn el1_at(pc: u64) -> CpuState {
    let mut cpu = CpuState::default();
    cpu.pstate.el = ExceptionLevel::El1;
    cpu.pstate.sp = StackSelect::El1;
    cpu.pc = ProgramCounter(pc);
    cpu
}

#[test]
fn indirect_call_and_direct_back_edge_share_a_resident_chain() {
    const CALLER: u64 = 0x4000;
    const CALLEE: u64 = 0x5008;
    const ITERATIONS: u64 = 10_000;
    let mut previous = None;
    for enabled in [false, true] {
        let mut memory = Pages::default();
        // mov x30, x4; blr x30 (target must be read before writing LR).
        load_words(&mut memory, CALLER, &[0xaa04_03fe, 0xd63f_03c0]);
        // subs x0, x0, #1; b.ne caller; hvc #2.
        let displacement = ((CALLER as i64 - (CALLEE + 4) as i64) / 4) as u32;
        let bne = 0x5400_0001 | ((displacement & 0x7ffff) << 5);
        load_words(&mut memory, CALLEE, &[0xf100_0400, bne, 0xd400_0042]);
        let mut cpu = el1_at(CALLER);
        set_x(&mut cpu, 0, ITERATIONS);
        set_x(&mut cpu, 4, CALLEE);
        let mut runner = HostBlockRunner::new().unwrap().with_chaining(enabled);
        let report = probe(&mut cpu, &mut memory, &mut runner, 2 * ITERATIONS + 1);
        assert!(matches!(
            report.stop,
            Stop::Event {
                event: Event::ProviderExit(_),
                ..
            }
        ));
        assert_eq!(x(&cpu, 30), CALLER + 8);
        assert_eq!(x(&cpu, 0), 0);
        assert_eq!(report.work.executed_blocks, 2 * ITERATIONS + 1);
        assert_eq!(report.work.retired_instructions, 4 * ITERATIONS + 1);
        if let Some((before, state)) = &previous {
            assert_same_execution(before, &report);
            assert_eq!(&cpu, state);
            assert!(report.work.dispatches <= 4 + (2 * ITERATIONS).div_ceil(CHAIN_QUANTUM));
            assert_eq!(
                report.work.chain.table_hits(),
                report.work.executed_blocks - report.work.dispatches,
                "every chained block edge is a target-table hit"
            );
            assert_eq!(
                report.work.chain.table_misses(),
                2,
                "initial cold misses to CALLEE and to the fallthrough HVC block"
            );
            assert_eq!(
                report.work.chain.links_written(),
                3,
                "CALLER, CALLEE, and the fallthrough HVC block are each linked once"
            );
            assert_eq!(
                report.work.chain.link_drops(),
                1,
                "only the end-of-run unlink drops occupied records"
            );
        } else {
            assert_eq!(report.work.chain.table_hits(), 0);
            assert_eq!(report.work.chain.table_misses(), 0);
            assert_eq!(report.work.chain.links_written(), 0);
            assert_eq!(report.work.chain.link_drops(), 0);
            previous = Some((report, cpu));
        }
    }
}

#[test]
fn guest_store_unlinks_a_chained_to_code_frame() {
    const CALLER: u64 = 0x4000;
    const TARGET: u64 = 0x5000;
    const WRITER: u64 = 0x6000;
    let mut memory = Pages::default();
    use carrick_softcpu_aarch64::translate::encode::b;
    load_words(&mut memory, CALLER, &[b(TARGET as i64 - CALLER as i64)]);
    // add x5, x5, #1; b writer.
    load_words(
        &mut memory,
        TARGET,
        &[0x9100_04a5, b(WRITER as i64 - (TARGET + 4) as i64)],
    );
    // str w1, [x2]; b caller. Both caller and target have already run.
    load_words(
        &mut memory,
        WRITER,
        &[0xb900_0041, b(CALLER as i64 - (WRITER + 4) as i64)],
    );
    let mut cpu = el1_at(CALLER);
    set_x(&mut cpu, 1, 0xd400_0042);
    set_x(&mut cpu, 2, TARGET);
    let mut runner = HostBlockRunner::new().unwrap().with_chaining(true);
    let report = probe(&mut cpu, &mut memory, &mut runner, 8);
    assert!(
        matches!(
            report.stop,
            Stop::Event { instruction, event: Event::ProviderExit(_) }
                if instruction.pc() == ProgramCounter(TARGET)
        ),
        "{report}"
    );
    // The old ADD retires once before the store and never again.
    assert_eq!(x(&cpu, 5), 1);
    assert_eq!(report.work.executed_blocks, 6);
    assert_eq!(report.work.dispatches, 5);
    assert_eq!(
        memory.code_generation(FrameGpa::new(TARGET & !(PAGE - 1))),
        Some(CodeGeneration(2))
    );
    assert_eq!(
        report
            .work
            .chain
            .link_drops_for(carrick_softcpu_aarch64::slow_path::LinkDropCause::Code),
        1,
        "guest store to TARGET's code frame must attribute one code link drop"
    );
    assert!(report.work.chain.link_drops() >= 1);
    assert!(report.work.chain.links_written() >= 2);
}

/// #3863 seam C2 (slice 2): moving `LinkBank` into `carrick-softmmu::block_cache::TargetTable`
/// preserves exit ownership (`CHAIN_LAST` lookup and `u64::MAX` no-edge sentinel),
/// full-width tag checking on colliding slots, both scalar and SIMD banks, and
/// per-frame unlink. Every phase runs differentially with chaining off vs on.
#[test]
fn target_table_move_preserves_exit_ownership_collision_simd_and_per_frame_unlink() {
    use carrick_softcpu_aarch64::translate::{encode::b, frame};

    let bne_to = |from: u64, to: u64| -> u32 {
        let displacement = ((to as i64 - from as i64) / 4) as u32;
        0x5400_0001 | ((displacement & 0x7ffff) << 5)
    };

    // 1. No-edge sentinel: a single block exits immediately without taking a
    // chained edge (`CHAIN_LAST == u64::MAX`), so `owner_at` returns `None`
    // and the dispatcher resolves the exit against the launch block.
    {
        const NO_EDGE: u64 = 0x3000;
        let mut previous = None;
        for enabled in [false, true] {
            let mut memory = Pages::default();
            // add x1, x1, #7; hvc #2.
            load_words(&mut memory, NO_EDGE, &[0x9100_1c21, 0xd400_0042]);
            let mut cpu = el1_at(NO_EDGE);
            let mut runner = HostBlockRunner::new().unwrap().with_chaining(enabled);
            let report = probe(&mut cpu, &mut memory, &mut runner, 4);
            assert!(matches!(
                report.stop,
                Stop::Event {
                    instruction,
                    event: Event::ProviderExit(_),
                } if instruction.pc() == ProgramCounter(NO_EDGE + 4)
            ));
            assert_eq!(x(&cpu, 1), 7);
            assert_eq!(report.work.executed_blocks, 1);
            assert_eq!(report.work.dispatches, 1);
            if let Some((before, state)) = &previous {
                assert_same_execution(before, &report);
                assert_eq!(&cpu, state);
            } else {
                previous = Some((report, cpu));
            }
        }
    }

    // 2. Colliding tags on distinct frames: `COLLIDE_A` and `COLLIDE_B` share
    // the same 16-bit `TargetTable` slot (`frame::chain_slot == 0x1400`). Toggling
    // between them forces full-width tag checks on every edge; omitting the
    // tag compare would run the wrong block and corrupt `x5`.
    {
        const DISPATCH: u64 = 0x4000;
        const COLLIDE_A: u64 = 0x5000;
        const COLLIDE_B: u64 = 0x4_5004;
        const ITERATIONS: u64 = 20;
        assert_eq!(
            frame::chain_slot(COLLIDE_A),
            frame::chain_slot(COLLIDE_B),
            "targets must collide in the same 16-bit target-table slot"
        );
        assert_ne!(COLLIDE_A & !(PAGE - 1), COLLIDE_B & !(PAGE - 1));

        let mut previous = None;
        for enabled in [false, true] {
            let mut memory = Pages::default();
            // DISPATCH: eor x4, x4, x6; blr x4 (1 exit: index 0).
            load_words(&mut memory, DISPATCH, &[0xca06_0084, 0xd63f_0080]);
            // COLLIDE_A: add x5, x5, #0x11; subs x0, x0, #1; b.ne DISPATCH; hvc #2.
            load_words(
                &mut memory,
                COLLIDE_A,
                &[
                    0x9100_44a5,
                    0xf100_0400,
                    bne_to(COLLIDE_A + 8, DISPATCH),
                    0xd400_0042,
                ],
            );
            // COLLIDE_B: add x5, x5, #0x100; subs x0, x0, #1; b.ne DISPATCH; hvc #2.
            load_words(
                &mut memory,
                COLLIDE_B,
                &[
                    0x9104_00a5,
                    0xf100_0400,
                    bne_to(COLLIDE_B + 8, DISPATCH),
                    0xd400_0042,
                ],
            );
            let mut cpu = el1_at(DISPATCH);
            set_x(&mut cpu, 0, ITERATIONS);
            set_x(&mut cpu, 4, COLLIDE_B);
            set_x(&mut cpu, 6, COLLIDE_A ^ COLLIDE_B);
            let mut runner = HostBlockRunner::new().unwrap().with_chaining(enabled);
            let report = probe(&mut cpu, &mut memory, &mut runner, 2 * ITERATIONS + 4);
            assert!(matches!(
                report.stop,
                Stop::Event {
                    instruction,
                    event: Event::ProviderExit(_),
                } if instruction.pc() == ProgramCounter(COLLIDE_B + 12)
            ));
            assert_eq!(x(&cpu, 5), 10 * 0x11 + 10 * 0x100);
            assert_eq!(x(&cpu, 0), 0);
            if let Some((before, state)) = &previous {
                assert_same_execution(before, &report);
                assert_eq!(&cpu, state);
                // Direct back-edges to DISPATCH chain even when COLLIDE_A/B miss.
                assert!(report.work.dispatches < before.work.dispatches);
            } else {
                previous = Some((report, cpu));
            }
        }
    }

    // 3. Distinct exit indices + `CHAIN_LAST` ownership on the SIMD bank:
    // a 3-block SIMD ring (`SIMD_A` -> `SIMD_B` -> `SIMD_C`) entered at
    // `SIMD_B` runs `87` passes of `SIMD_C` (`1 + 1 + 3 * 86 = 260` blocks
    // before the final `hvc #2`). The cold launches at `SIMD_B` and `SIMD_C`
    // miss their successors, so the first warm launch enters at `SIMD_A`
    // (1 exit: `b SIMD_B`), chains in SIMD bank 1 through `SIMD_B` (1 exit:
    // `blr x4`) to `SIMD_C` (2 exits: exit 0 = `b.ne SIMD_A`, exit 1 =
    // fallthrough to `hvc #2`) for the whole ring (#4171: a closed-monitor
    // launch is bounded only by the budget), and leaves on exit index 1 —
    // proving `CHAIN_LAST` lookup selects `SIMD_C`'s pinned owner, not
    // `SIMD_A`, which has no exit 1.
    {
        const SIMD_A: u64 = 0x7000;
        const SIMD_B: u64 = 0x7804;
        const SIMD_C: u64 = 0x8008;
        const ITERATIONS: u64 = 87;
        assert_ne!(frame::chain_slot(SIMD_A), frame::chain_slot(SIMD_B));
        assert_ne!(frame::chain_slot(SIMD_A), frame::chain_slot(SIMD_C));
        assert_ne!(frame::chain_slot(SIMD_B), frame::chain_slot(SIMD_C));
        let lane_a = (0x0000_0003_0000_0001_u128) | (0x0000_0007_0000_0005_u128 << 64);
        let lane_b = (0x0000_000b_0000_0002_u128) | (0x0000_0013_0000_000d_u128 << 64);

        let mut previous = None;
        for enabled in [false, true] {
            let mut memory = Pages::default();
            // SIMD_A: add v0.2d, v0.2d, v1.2d; b SIMD_B (1 exit: index 0).
            load_words(
                &mut memory,
                SIMD_A,
                &[0x4ee1_8400, b(SIMD_B as i64 - (SIMD_A + 4) as i64)],
            );
            // SIMD_B: add v0.2d, v0.2d, v1.2d; blr x4 (1 exit: index 0).
            load_words(&mut memory, SIMD_B, &[0x4ee1_8400, 0xd63f_0080]);
            // SIMD_C: add v0.2d, v0.2d, v2.2d; subs x0, x0, #1; b.ne SIMD_A; hvc #2.
            load_words(
                &mut memory,
                SIMD_C,
                &[
                    0x4ee2_8400,
                    0xf100_0400,
                    bne_to(SIMD_C + 8, SIMD_A),
                    0xd400_0042,
                ],
            );
            let mut cpu = el1_at(SIMD_B);
            set_x(&mut cpu, 0, ITERATIONS);
            set_x(&mut cpu, 4, SIMD_C);
            cpu.vectors[0] = 0;
            cpu.vectors[1] = lane_a;
            cpu.vectors[2] = lane_b;
            let mut runner = HostBlockRunner::new().unwrap().with_chaining(enabled);
            let report = probe(&mut cpu, &mut memory, &mut runner, 3 * ITERATIONS + 4);
            assert!(matches!(
                report.stop,
                Stop::Event {
                    instruction,
                    event: Event::ProviderExit(_),
                } if instruction.pc() == ProgramCounter(SIMD_C + 12)
            ));
            // `SIMD_A` and `SIMD_B` add `v1` on every pass but the first,
            // which skips `SIMD_A`; `SIMD_C` adds `v2` on every pass.
            let lo = (lane_a as u64)
                .wrapping_mul(2 * ITERATIONS - 1)
                .wrapping_add((lane_b as u64).wrapping_mul(ITERATIONS));
            let hi = ((lane_a >> 64) as u64)
                .wrapping_mul(2 * ITERATIONS - 1)
                .wrapping_add(((lane_b >> 64) as u64).wrapping_mul(ITERATIONS));
            assert_eq!(cpu.vectors[0], u128::from(lo) | (u128::from(hi) << 64));
            // `SIMD_B`, `SIMD_C`, 86 warm passes, then the `hvc #2` block.
            assert_eq!(
                report.work.executed_blocks,
                1 + 1 + 3 * (ITERATIONS - 1) + 1
            );
            if let Some((before, state)) = &previous {
                assert_same_execution(before, &report);
                assert_eq!(&cpu, state);
                // `SIMD_B` and `SIMD_C` cold, the warm ring from `SIMD_A`,
                // then the `hvc #2` block.
                assert_eq!(report.work.dispatches, 4);
                assert_eq!(report.work.quantum_exits, 0);
            } else {
                previous = Some((report, cpu));
            }
        }
    }

    // 4. Per-frame unlink: writing to `TARGET`'s frame unlinks `TARGET` while
    // `KEEP` and `WRITER` live on other frames; the next visit to `TARGET`
    // observes the rewritten `hvc #2` instead of stale linked code.
    {
        const KEEP: u64 = 0x9000;
        const TARGET: u64 = 0xa000;
        const WRITER: u64 = 0xb000;
        let mut previous = None;
        for enabled in [false, true] {
            let mut memory = Pages::default();
            // KEEP: add x5, x5, #1; b TARGET.
            load_words(
                &mut memory,
                KEEP,
                &[0x9100_04a5, b(TARGET as i64 - (KEEP + 4) as i64)],
            );
            // TARGET: add x6, x6, #1; b WRITER.
            load_words(
                &mut memory,
                TARGET,
                &[0x9100_04c6, b(WRITER as i64 - (TARGET + 4) as i64)],
            );
            // WRITER: str w1, [x2]; b KEEP.
            load_words(
                &mut memory,
                WRITER,
                &[0xb900_0041, b(KEEP as i64 - (WRITER + 4) as i64)],
            );
            let mut cpu = el1_at(KEEP);
            set_x(&mut cpu, 1, 0xd400_0042);
            set_x(&mut cpu, 2, TARGET);
            let mut runner = HostBlockRunner::new().unwrap().with_chaining(enabled);
            let report = probe(&mut cpu, &mut memory, &mut runner, 8);
            assert!(matches!(
                report.stop,
                Stop::Event {
                    instruction,
                    event: Event::ProviderExit(_),
                } if instruction.pc() == ProgramCounter(TARGET)
            ));
            assert_eq!(x(&cpu, 5), 2);
            assert_eq!(x(&cpu, 6), 1);
            if let Some((before, state)) = &previous {
                assert_same_execution(before, &report);
                assert_eq!(&cpu, state);
            } else {
                previous = Some((report, cpu));
            }
        }
    }
}

struct RequestAtLaunch<'a> {
    inner: HostBlockRunner,
    control: &'a RunControl,
    request: Option<fn(&RunControl)>,
}

impl ExecuteBlock for RequestAtLaunch<'_> {
    type Error = String;
    type Code = HostCode;

    fn chain_blocks(&self) -> bool {
        true
    }

    fn link_block(&mut self, resident: &std::sync::Arc<ResidentBlock<HostCode>>) -> bool {
        self.inner.link_block(resident)
    }

    fn unlink(&mut self, frame: Option<FrameGpa>) -> bool {
        self.inner.unlink(frame)
    }

    fn prepare(&mut self, block: &TranslatedBlock) -> Result<HostCode, String> {
        self.inner.prepare(block).map_err(|e| format!("{e:?}"))
    }

    fn execute(
        &mut self,
        block: &TranslatedBlock,
        code: &HostCode,
        cpu: &mut CpuState,
    ) -> Result<usize, String> {
        self.inner
            .execute(block, code, cpu)
            .map_err(|e| format!("{e:?}"))
    }

    fn execute_chain(
        &mut self,
        block: &TranslatedBlock,
        code: &HostCode,
        cpu: &mut CpuState,
        memory: BlockMemory<'_>,
        budget: ChainBudget<'_>,
    ) -> Result<ChainExit<HostCode>, String> {
        // Raise the request after the initial dispatcher check. The native
        // self edge is already linked, so skipping its check spends a quantum.
        if let Some(request) = self.request.take() {
            request(self.control);
        }
        self.inner
            .execute_chain(block, code, cpu, memory, budget)
            .map_err(|e| format!("{e:?}"))
    }
}

impl SpawnExecutor for RequestAtLaunch<'_> {
    type Spawner = ();

    fn spawner(&self) -> Self::Spawner {}

    fn spawn(_spawner: &Self::Spawner) -> Result<Self, Self::Error> {
        Err("RequestAtLaunch cannot seat a sibling".to_owned())
    }
}

/// Raises `launched` on the first launch granted more than one step, just
/// before the native chain starts, so another thread can act while it spins.
struct FlagAtLongLaunch<'a> {
    inner: HostBlockRunner,
    launched: &'a std::sync::atomic::AtomicBool,
}

impl ExecuteBlock for FlagAtLongLaunch<'_> {
    type Error = String;
    type Code = HostCode;

    fn chain_blocks(&self) -> bool {
        true
    }

    fn link_block(&mut self, resident: &std::sync::Arc<ResidentBlock<HostCode>>) -> bool {
        self.inner.link_block(resident)
    }

    fn unlink(&mut self, frame: Option<FrameGpa>) -> bool {
        self.inner.unlink(frame)
    }

    fn prepare(&mut self, block: &TranslatedBlock) -> Result<HostCode, String> {
        self.inner.prepare(block).map_err(|e| format!("{e:?}"))
    }

    fn execute(
        &mut self,
        block: &TranslatedBlock,
        code: &HostCode,
        cpu: &mut CpuState,
    ) -> Result<usize, String> {
        self.inner
            .execute(block, code, cpu)
            .map_err(|e| format!("{e:?}"))
    }

    fn execute_chain(
        &mut self,
        block: &TranslatedBlock,
        code: &HostCode,
        cpu: &mut CpuState,
        memory: BlockMemory<'_>,
        budget: ChainBudget<'_>,
    ) -> Result<ChainExit<HostCode>, String> {
        if budget.steps > 1 {
            self.launched
                .store(true, std::sync::atomic::Ordering::Release);
        }
        self.inner
            .execute_chain(block, code, cpu, memory, budget)
            .map_err(|e| format!("{e:?}"))
    }
}

impl SpawnExecutor for FlagAtLongLaunch<'_> {
    type Spawner = ();

    fn spawner(&self) -> Self::Spawner {}

    fn spawn(_spawner: &Self::Spawner) -> Result<Self, Self::Error> {
        Err("FlagAtLongLaunch cannot seat a sibling".to_owned())
    }
}

/// #4171: a closed-monitor native chain is granted the whole run budget, and
/// what bounds it is the per-link poll in `chain_tail`. A kick, or an IRQ
/// request with `PSTATE.I` clear, raised by another thread while the chain
/// spins ends that same launch at its next link, far inside a budget that
/// would otherwise run for seconds; the dispatcher then serves it.
#[test]
fn a_kick_or_irq_from_another_thread_ends_a_closed_monitor_native_chain() {
    use std::sync::atomic::{AtomicBool, Ordering};
    const LOOP: u64 = 0x4000;
    const VBAR: u64 = 0x8000;
    const IRQ_VECTOR: u64 = VBAR + 0x280; // Current EL with SP_EL1.
    const BUDGET: u64 = 1 << 33;
    for (request, kick) in [
        (RunControl::kick as fn(&RunControl), true),
        (RunControl::request_irq, false),
    ] {
        let control = RunControl::default();
        let launched = AtomicBool::new(false);
        let mut runner = FlagAtLongLaunch {
            inner: HostBlockRunner::new().unwrap(),
            launched: &launched,
        };
        let mut memory = Pages::default();
        // add x5, x5, #1; b to add.
        load_words(&mut memory, LOOP, &[0x9100_04a5, 0x17ff_ffff]);
        load_words(&mut memory, IRQ_VECTOR, &[0xd400_0042]);
        let mut cpu = el1_at(LOOP);
        cpu.el1.vbar = VirtualAddress(VBAR);
        let mut tenure = Tenure::new(HandoffRule {
            quantum: core::num::NonZeroU64::MIN,
            ..HandoffRule::DEFAULT
        });
        let report = std::thread::scope(|scope| {
            scope.spawn(|| {
                while !launched.load(Ordering::Acquire) {
                    std::hint::spin_loop();
                }
                request(&control);
            });
            let report = run_controlled(
                &mut cpu,
                &mut ExclusiveMonitor::default(),
                &mut memory,
                &mut runner,
                BlockLimits::default(),
                BUDGET,
                Controls {
                    control: &control,
                    tenure: &mut tenure,
                },
                &mut DispatchCache::default(),
            );
            // Release the requester even if no long launch ever started.
            launched.store(true, Ordering::Release);
            report
        });
        assert!(
            report.blocks < BUDGET,
            "the request ended the chain inside the budget: {report}"
        );
        assert_eq!(report.work.quantum_exits, 0, "{report}");
        assert!(
            report.work.dispatches <= 3,
            "the tenure launch, the long launch the request cut, and the vector: {report}"
        );
        if kick {
            assert_eq!(report.stop, Stop::Kicked, "{report}");
            assert_eq!(report.pc, ProgramCounter(LOOP));
        } else {
            assert!(
                matches!(
                    report.stop,
                    Stop::Event {
                        instruction,
                        event: Event::ProviderExit(_),
                    } if instruction.pc() == ProgramCounter(IRQ_VECTOR)
                ),
                "the IRQ was taken at the next link: {report}"
            );
            assert_eq!(cpu.el1.elr, ProgramCounter(LOOP));
        }
    }
}

#[test]
fn native_back_edge_services_pending_kick_and_timer_irq() {
    const LOOP: u64 = 0x4000;
    const VBAR: u64 = 0x8000;
    const IRQ_VECTOR: u64 = VBAR + 0x280; // Current EL with SP_EL1.
    for (request, kick) in [
        (RunControl::kick as fn(&RunControl), true),
        (RunControl::request_irq, false),
    ] {
        let control = RunControl::default();
        let mut runner = RequestAtLaunch {
            inner: HostBlockRunner::new().unwrap(),
            control: &control,
            request: Some(request),
        };
        let mut memory = Pages::default();
        // add x5, x5, #1; b to add.
        load_words(&mut memory, LOOP, &[0x9100_04a5, 0x17ff_ffff]);
        load_words(&mut memory, IRQ_VECTOR, &[0xd400_0042]);
        let mut cpu = el1_at(LOOP);
        cpu.el1.vbar = VirtualAddress(VBAR);
        let report = run_controlled(
            &mut cpu,
            &mut ExclusiveMonitor::default(),
            &mut memory,
            &mut runner,
            BlockLimits::default(),
            CHAIN_QUANTUM + 1,
            Controls {
                control: &control,
                tenure: &mut Tenure::new(HandoffRule::DEFAULT),
            },
            &mut DispatchCache::default(),
        );
        assert_eq!(x(&cpu, 5), 1);
        if kick {
            assert_eq!(report.stop, Stop::Kicked);
            assert_eq!(report.pc, ProgramCounter(LOOP));
            assert_eq!((report.blocks, report.work.retired_instructions), (1, 2));
        } else {
            assert!(matches!(
                report.stop,
                Stop::Event {
                    event: Event::ProviderExit(_),
                    ..
                }
            ));
            assert_eq!(cpu.el1.elr, ProgramCounter(LOOP));
            assert_eq!(report.pc, ProgramCounter(IRQ_VECTOR + 4));
            assert_eq!((report.blocks, report.work.retired_instructions), (2, 3));
        }
    }
}

/// #3392 item 2, the native chain: with a hand-off requested and the
/// exclusive monitor open, a chained loop inside the LDXR/STXR window does
/// not exit at every block (each exit would be one more withheld boundary,
/// and `CAP` of them would force the hand-off and fail the STXR). The window
/// runs 64 loop blocks, far past `CAP`, its STXR succeeds, and the hand-off
/// is served at the boundary after it.
#[test]
fn a_withheld_hand_off_does_not_end_every_chained_block() {
    const LOOP: u64 = 0x4000;
    const DATA: u64 = 0x9000;
    let control = RunControl::default();
    control.request_handoff();
    let mut memory = Pages::default();
    // ldxr x1, [x0]; l: subs x9, x9, #1; b.ne l; stxr w2, x3, [x0]; hvc #2.
    load_words(
        &mut memory,
        LOOP,
        &[
            0xc85f_7c01,
            0xf100_0529,
            0x54ff_ffe1,
            0xc802_7c03,
            0xd400_0042,
        ],
    );
    memory.load(DATA, &0x1111_u64.to_le_bytes());
    let mut cpu = el1_at(LOOP);
    for (n, v) in [(0, DATA), (2, 7), (3, 0xaaaa), (9, 64)] {
        set_x(&mut cpu, n, v);
    }
    let mut runner = HostBlockRunner::new().unwrap().with_chaining(true);
    // Q = 1, so the request is due from the first boundary on and only the
    // open monitor withholds it.
    let mut tenure = Tenure::new(HandoffRule {
        quantum: core::num::NonZeroU64::MIN,
        ..HandoffRule::DEFAULT
    });
    let report = run_controlled(
        &mut cpu,
        &mut ExclusiveMonitor::default(),
        &mut memory,
        &mut runner,
        BlockLimits::default(),
        4 * CHAIN_QUANTUM,
        Controls {
            control: &control,
            tenure: &mut tenure,
        },
        &mut DispatchCache::default(),
    );
    // The STXR closes the window, so the still-pending request is served at
    // the next boundary, before the `hvc`.
    assert_eq!(
        (report.stop, report.pc, x(&cpu, 9), x(&cpu, 2)),
        (Stop::Handoff, ProgramCounter(LOOP + 0x10), 0, 0),
        "the window ran out its loop and its STXR succeeded, and only then was the hand-off \
         served: {} withheld",
        tenure.withheld()
    );
    assert!(
        tenure.withheld() < u64::from(HandoffRule::DEFAULT.cap),
        "the chain did not exit for the withheld hand-off at each block: {} withheld",
        tenure.withheld()
    );
}

/// #4171, the bound a closed-monitor launch dropped and an open-monitor
/// launch keeps: an LDXR window that never reaches its STXR, with a
/// hand-off requested and `Q = 1`, runs native chains that each stop at
/// [`CHAIN_QUANTUM`], so the hand-off is withheld `CAP` times and then
/// forced within `Q + CAP * CHAIN_QUANTUM` blocks. Granted the whole budget
/// instead, the chain would spin to the budget and the waiter would starve.
#[test]
fn an_open_monitor_chain_forces_the_hand_off_within_cap_chain_quanta() {
    const LOOP: u64 = 0x4000;
    const DATA: u64 = 0x9000;
    let control = RunControl::default();
    control.request_handoff();
    let mut memory = Pages::default();
    // ldxr x1, [x0]; l: add x5, x5, #1; b l.
    load_words(&mut memory, LOOP, &[0xc85f_7c01, 0x9100_04a5, 0x17ff_ffff]);
    memory.load(DATA, &0x1111_u64.to_le_bytes());
    let mut cpu = el1_at(LOOP);
    set_x(&mut cpu, 0, DATA);
    let mut monitor = ExclusiveMonitor::default();
    let mut runner = HostBlockRunner::new().unwrap().with_chaining(true);
    let rule = HandoffRule {
        quantum: core::num::NonZeroU64::MIN,
        ..HandoffRule::DEFAULT
    };
    let mut tenure = Tenure::new(rule);
    let report = run_controlled(
        &mut cpu,
        &mut monitor,
        &mut memory,
        &mut runner,
        BlockLimits::default(),
        64 * CHAIN_QUANTUM,
        Controls {
            control: &control,
            tenure: &mut tenure,
        },
        &mut DispatchCache::default(),
    );
    assert_eq!(report.stop, Stop::Handoff, "{report}");
    assert_eq!(tenure.withheld(), u64::from(rule.cap));
    let bound = rule.quantum.get() + u64::from(rule.cap) * CHAIN_QUANTUM;
    assert!(
        report.blocks <= bound,
        "the waiter waited {} blocks (bound Q + CAP * CHAIN_QUANTUM = {bound})",
        report.blocks
    );
    assert!(monitor.is_open(), "the forced hand-off cut the window");
    assert!(
        report.work.quantum_exits >= u64::from(rule.cap) - 1,
        "each withheld boundary after the first came from a quantum exit: {report}"
    );
}

/// #3392 item 2, the quantum on a native chain: with a hand-off requested
/// and `Q = 4`, a resident self loop launched before its quantum is bounded
/// to end where the quantum is met, and the hand-off is served there, after
/// exactly `Q` blocks, not after a full chain quantum.
#[test]
fn a_chained_launch_before_the_quantum_ends_where_the_quantum_is_met() {
    const LOOP: u64 = 0x4000;
    const Q: u64 = 4;
    let control = RunControl::default();
    control.request_handoff();
    let mut memory = Pages::default();
    load_words(&mut memory, LOOP, &[0x9100_04a5, 0x17ff_ffff]); // add x5, x5, #1; b to add.
    let mut cpu = el1_at(LOOP);
    let mut runner = HostBlockRunner::new().unwrap().with_chaining(true);
    let mut tenure = Tenure::new(HandoffRule {
        quantum: core::num::NonZeroU64::new(Q).unwrap(),
        ..HandoffRule::DEFAULT
    });
    let report = run_controlled(
        &mut cpu,
        &mut ExclusiveMonitor::default(),
        &mut memory,
        &mut runner,
        BlockLimits::default(),
        4 * CHAIN_QUANTUM,
        Controls {
            control: &control,
            tenure: &mut tenure,
        },
        &mut DispatchCache::default(),
    );
    assert_eq!(
        (report.stop, report.blocks, x(&cpu, 5)),
        (Stop::Handoff, Q, Q),
        "the hand-off was served after exactly Q blocks"
    );
}

/// #4171 one-host A/B workload (`scripts/mutants/4171-ab-pairs.sh` times it
/// against the parent's launch bound): a resident native loop through the
/// production `run_controlled` with the monitor closed, for
/// `CARRICK_A64_CHAIN_BENCH_BLOCKS` blocks (default 2^28). It asserts only
/// that the run spent its budget, and prints its work and elapsed time.
#[test]
#[ignore = "one-host A/B workload for #4171, run by scripts/mutants/4171-ab-pairs.sh"]
fn closed_monitor_chain_throughput() {
    const LOOP: u64 = 0x4000;
    let blocks = std::env::var("CARRICK_A64_CHAIN_BENCH_BLOCKS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1u64 << 28);
    let control = RunControl::default();
    let mut memory = Pages::default();
    // add x5, x5, #1; eor x6, x6, x5; b to add.
    load_words(&mut memory, LOOP, &[0x9100_04a5, 0xca05_00c6, 0x17ff_fffe]);
    let mut cpu = el1_at(LOOP);
    let mut runner = HostBlockRunner::new().unwrap().with_chaining(true);
    let mut tenure = Tenure::new(HandoffRule::DEFAULT);
    let start = std::time::Instant::now();
    let report = run_controlled(
        &mut cpu,
        &mut ExclusiveMonitor::default(),
        &mut memory,
        &mut runner,
        BlockLimits::default(),
        blocks,
        Controls {
            control: &control,
            tenure: &mut tenure,
        },
        &mut DispatchCache::default(),
    );
    let elapsed = start.elapsed();
    assert_eq!(
        (report.stop, report.blocks, x(&cpu, 5)),
        (Stop::Budget, blocks, blocks)
    );
    println!(
        "CHAIN_BENCH blocks={blocks} dispatches={} quantum_exits={} elapsed_ns={}",
        report.work.dispatches,
        report.work.quantum_exits,
        elapsed.as_nanos()
    );
}

/// #4171: a closed-monitor chained launch is bounded by the step budget, not
/// by [`CHAIN_QUANTUM`]: a resident self loop spends any budget in exactly one
/// launch, and stops on it exactly.
#[test]
fn chain_stops_on_exact_step_budget() {
    const LOOP: u64 = 0x4000;
    for budget in [
        0,
        1,
        CHAIN_QUANTUM,
        CHAIN_QUANTUM + 1,
        8 * CHAIN_QUANTUM + 3,
    ] {
        let mut memory = Pages::default();
        load_words(&mut memory, LOOP, &[0x9100_04a5, 0x17ff_ffff]); // add x5, x5, #1; b to add.
        let mut cpu = el1_at(LOOP);
        let mut runner = HostBlockRunner::new().unwrap().with_chaining(true);
        let report = probe(&mut cpu, &mut memory, &mut runner, budget);
        assert_eq!(report.stop, Stop::Budget);
        assert_eq!(report.pc, ProgramCounter(LOOP));
        assert_eq!(x(&cpu, 5), budget);
        assert_eq!(report.blocks, budget);
        assert_eq!(report.work.executed_blocks, budget);
        assert_eq!(report.work.retired_instructions, budget * 2);
        assert_eq!(report.work.dispatches, budget.min(1));
        assert_eq!(report.work.quantum_exits, 0);
    }
}

#[test]
fn marking_code_revokes_the_inline_store_loan() {
    const WRITER: u64 = LINUX_EL1_KERNEL_BASE;
    const TARGET: u64 = WRITER + PAGE;
    let mut memory = Pages::default();
    memory.load(LINUX_PAGE_TABLES_BASE, &stage1_identity_page_tables());
    // str w1, [x2]; movz w1, #0x42; movk w1, #0xd400, lsl #16; br x2.
    for (index, word) in [0xb900_0041_u32, 0x5280_0841, 0x72ba_8001, 0xd61f_0040]
        .into_iter()
        .enumerate()
    {
        memory.load(WRITER + 4 * index as u64, &word.to_le_bytes());
    }
    memory.load(TARGET, &0xd61f_0060_u32.to_le_bytes()); // br x3.
    let mut cpu = CpuState::default();
    cpu.pstate.el = ExceptionLevel::El1;
    cpu.pstate.sp = StackSelect::El1;
    cpu.pc = ProgramCounter(WRITER);
    cpu.el1.mair = SystemValue(MAIR_EL1_BOOTSTRAP);
    cpu.el1.tcr = SystemValue(TCR_EL1_BOOTSTRAP);
    cpu.named.ttbr0 = SystemValue(LINUX_PAGE_TABLES_BASE);
    cpu.el1.sctlr = Sctlr(SCTLR_EL1_BOOTSTRAP);
    set_x(&mut cpu, 1, 0xd61f_0060);
    set_x(&mut cpu, 2, TARGET);
    set_x(&mut cpu, 3, WRITER);
    let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
    let report = probe(&mut cpu, &mut memory, &mut runner, 8);
    let Stop::Event {
        instruction,
        event: Event::ProviderExit(hvc),
    } = report.stop
    else {
        panic!("{report}");
    };
    assert_eq!(instruction.pc(), ProgramCounter(TARGET));
    assert_eq!(hvc.immediate.value(), 2);
    assert_eq!(report.work.memory_exits, 2);
    assert_eq!(
        memory.code_generation(FrameGpa::new(TARGET)),
        Some(CodeGeneration(2))
    );
}

#[test]
fn ic_ivau_recompiles_only_the_target_code_frame() {
    const DRIVER: u64 = 0x4000;
    const TARGET: u64 = 0x5000;
    const PEER: u64 = 0x6000;
    let mut memory = Pages::default();
    // blr x0; blr x1; ic ivau, x0; blr x0; blr x1; hvc #2.
    for (index, word) in [
        0xd63f_0000_u32,
        0xd63f_0020,
        0xd50b_7520,
        0xd63f_0000,
        0xd63f_0020,
        0xd400_0042,
    ]
    .into_iter()
    .enumerate()
    {
        memory.load(DRIVER + 4 * index as u64, &word.to_le_bytes());
    }
    for pc in [TARGET, PEER] {
        memory.load(pc, &0xd65f_03c0_u32.to_le_bytes()); // ret
    }
    let mut cpu = CpuState::default();
    cpu.pstate.el = ExceptionLevel::El1;
    cpu.pstate.sp = StackSelect::El1;
    cpu.pc = ProgramCounter(DRIVER);
    set_x(&mut cpu, 0, TARGET);
    set_x(&mut cpu, 1, PEER);
    let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
    let report = probe(&mut cpu, &mut memory, &mut runner, 10);
    assert!(matches!(
        report.stop,
        Stop::Event {
            event: Event::ProviderExit(_),
            ..
        }
    ));
    assert_eq!(report.work.retired_instructions, 10);
    assert_eq!(report.work.emitted_blocks, 9);
    assert_eq!(
        memory.code_generation(FrameGpa::new(TARGET)),
        Some(CodeGeneration(2))
    );
    assert_eq!(
        memory.code_generation(FrameGpa::new(PEER)),
        Some(CodeGeneration(1))
    );
}

#[test]
fn remap_and_exec_loader_write_advance_code_incarnations() {
    const PC: u64 = 0x4000;
    let frame = FrameGpa::new(PC);
    let mut memory = SoftMemory::new().expect("physical inventory");
    memory.map_zero(frame).unwrap();
    let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
    let mut run_at_entry = |memory: &mut SoftMemory| {
        let mut cpu = CpuState::default();
        cpu.pstate.el = ExceptionLevel::El1;
        cpu.pstate.sp = StackSelect::El1;
        cpu.pc = ProgramCounter(PC);
        run(
            &mut cpu,
            &mut ExclusiveMonitor::default(),
            memory,
            &mut runner,
            BlockLimits::default(),
            2,
        )
    };
    for generation in 1..=3 {
        let word = 0xd400_0002_u32 | (generation as u32) << 5;
        memory
            .write(VirtualAddress(PC), &word.to_le_bytes())
            .unwrap();
        let report = run_at_entry(&mut memory);
        let Stop::Event {
            event: Event::ProviderExit(hvc),
            ..
        } = report.stop
        else {
            panic!("{report}");
        };
        assert_eq!(u64::from(hvc.immediate.value()), generation);
        assert_eq!(
            memory.code_generation(frame),
            Some(CodeGeneration(generation))
        );
        if generation == 1 {
            memory.unmap_frame(frame).unwrap();
            assert_eq!(memory.code_generation(frame), None);
            assert_eq!(
                run_at_entry(&mut memory).stop,
                Stop::Fetch(VirtualAddress(PC))
            );
            memory.map_zero(frame).unwrap();
        }
    }
}

#[test]
fn guest_code_write_replaces_the_resident_translation() {
    const CODE: u64 = 0x4000;
    const WRITER: u64 = 0x5000;
    let mut memory = Pages::default();
    // movz x5, #1; br x3
    memory.load(CODE, &[0x25, 0x00, 0x80, 0xd2, 0x60, 0x00, 0x1f, 0xd6]);
    // str w1, [x2]; br x4
    memory.load(WRITER, &[0x41, 0x00, 0x00, 0xb9, 0x80, 0x00, 0x1f, 0xd6]);
    let mut cpu = CpuState::default();
    cpu.pstate.el = ExceptionLevel::El1;
    cpu.pstate.sp = StackSelect::El1;
    cpu.pc = ProgramCounter(CODE);
    set_x(&mut cpu, 1, 0xd400_0042); // hvc #2 overwrites movz
    set_x(&mut cpu, 2, CODE);
    set_x(&mut cpu, 3, WRITER);
    set_x(&mut cpu, 4, CODE);
    assert_eq!(memory.code_generation(FrameGpa::new(CODE)), None);
    let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
    let report = probe(&mut cpu, &mut memory, &mut runner, 8);
    let Stop::Event {
        instruction,
        event: Event::ProviderExit(hvc),
    } = report.stop
    else {
        panic!("{report}");
    };
    assert_eq!(instruction.pc(), ProgramCounter(CODE));
    assert_eq!(hvc.immediate.value(), 2);
    assert_eq!(
        cpu.read_operand(OperandRegister::Gpr(Gpr::new(5).unwrap())),
        RegisterValue(1)
    );
    assert_eq!(report.work.executed_blocks, 4);
    assert_eq!(report.work.retired_instructions, 5);
    assert_eq!(report.work.emitted_blocks, 4);
    assert_eq!(
        memory.code_generation(FrameGpa::new(CODE)),
        Some(CodeGeneration(2))
    );
}

#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the rebuilt production EL1 ELF"]
fn production_el1_image_boot_probe() {
    let path = std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF");
    let elf = std::fs::read(path).expect("read the production EL1 ELF");
    let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
    const BUDGET: u64 = 1_000_000;

    let (mut cpu, mut memory) = enter(&elf);
    let entry = cpu.pc;
    let strict = probe(&mut cpu, &mut memory, &mut runner, BUDGET);
    println!(
        "boot probe (strict stage-1 memory) from entry {:#x}: {strict}",
        entry.0
    );
    println!(
        "  EL1 stop state: ESR={:#x} FAR={:#x} ELR={:#x}",
        cpu.el1.esr.0, cpu.el1.far.0, cpu.el1.elr.0
    );
    assert_ne!(
        strict.stop,
        Stop::Budget,
        "probe exhausted its block budget"
    );
    assert!(
        memory.read_boot_root,
        "the probe never read its stage-1 root"
    );
    if strict.stop != Stop::Fetch(VirtualAddress(RETURN_SENTINEL)) {
        // Diagnostic pass: demand-zero pages, to show what comes after.
        let (mut cpu, mut memory) = enter(&elf);
        let mut blocks = 0;
        let mut demand = Vec::new();
        let last = loop {
            let report = probe(&mut cpu, &mut memory, &mut runner, BUDGET - blocks);
            blocks += report.blocks;
            match report.stop {
                Stop::Event {
                    event: Event::MemoryFault(fault),
                    ..
                } if demand.len() < 64 => {
                    demand.push((report.pc.0, fault.address.0 & !(PAGE - 1)));
                    memory.map_zero(fault.address.0);
                }
                _ => break report,
            }
        };
        for (pc, page) in &demand {
            println!("  demand-zero page {page:#x} (first touch at PC={pc:#x})");
        }
        println!(
            "boot probe (demand-zero, {} pages) total {blocks} blocks; last run: {last}",
            demand.len()
        );
        if last.stop == Stop::Fetch(VirtualAddress(RETURN_SENTINEL)) {
            println!(
                "  returned to the loader sentinel: x0 (exit word) = {:#x}",
                cpu.read_operand(OperandRegister::Gpr(Gpr::new(0).unwrap()))
                    .0
            );
        }
    }
    assert_sentinel_return(&cpu, &strict);
}

#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the rebuilt production EL1 ELF"]
fn unstamped_el1_image_boot_probe_fails_closed_with_hvc3() {
    let path = std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF");
    let elf = std::fs::read(path).expect("read the production EL1 ELF");
    let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
    const BUDGET: u64 = 1_000_000;

    let (mut cpu, mut memory) = enter_unstamped(&elf);
    let report = probe(&mut cpu, &mut memory, &mut runner, BUDGET);
    assert!(
        matches!(
            report.stop,
            Stop::Event {
                event: Event::ProviderExit(exit),
                ..
            } if exit.immediate.value() == 3
        ),
        "unstamped EL1 boot must fail closed with HVC #3 (CarrierCapabilitiesMissing), got {report}"
    );
}

const USER_HELLO_ELF: &[u8] =
    include_bytes!("../../carrick-vmm-kvm/fixtures/hello-aarch64/hello-aarch64");

fn read_u32(memory: &mut Pages, at: u64) -> u32 {
    let mut b = [0u8; 4];
    memory.read(VirtualAddress(at), &mut b).unwrap();
    u32::from_le_bytes(b)
}

fn read_u64(memory: &mut Pages, at: u64) -> u64 {
    let mut b = [0u8; 8];
    memory.read(VirtualAddress(at), &mut b).unwrap();
    u64::from_le_bytes(b)
}

/// Production StagedCpu::initial_root + PersistentExecutor slot-0 handoff:
/// boot at LINUX_EL0_TRAMPOLINE_BASE (0x2d00000000) in EL1h with SP_EL1 bound
/// to slot 0's Aarch64SyscallMailbox, drop via eret to `user_elf` at EL0, trap
/// its `svc #0` through the mailbox/EL1 vector hook into `carrick_el1_syscall`,
/// and reach the first guest-visible carrier exit (`HVC #2`).
fn enter_carrier_root(el1_elf: &[u8], user_elf: &[u8]) -> (CpuState, Pages, u64) {
    let user_entry = field(user_elf, 24, 8);
    let (cpu, mut memory) = enter_carrier(el1_elf, user_entry);
    assert_eq!(load_elf(user_elf, &mut memory), user_entry);
    (cpu, memory, user_entry)
}

fn enter_carrier(el1_elf: &[u8], user_entry: u64) -> (CpuState, Pages) {
    let mut memory = Pages::default();
    for page in (LINUX_EL1_KERNEL_BASE..LINUX_EL1_KERNEL_BASE + LINUX_EL1_KERNEL_SIZE)
        .step_by(PAGE as usize)
    {
        if !is_el1_stack_guard(page) {
            memory.map_zero(page);
        }
    }
    for page in (EL1_DYNAMIC_METADATA_BASE..INITIAL_METADATA_END).step_by(PAGE as usize) {
        memory.map_zero(page);
    }
    for (base, size) in [
        (LINUX_IDENTITY_PAGE_BASE, LINUX_IDENTITY_PAGE_SIZE),
        (LINUX_SYSCALL_MAILBOX_BASE, LINUX_SYSCALL_MAILBOX_ARENA_SIZE),
        (LINUX_FD_CEILING_CONTROL_BASE, LINUX_FD_CEILING_CONTROL_SIZE),
        (LINUX_STACK_TOP - 2 * PAGE, 2 * PAGE),
    ] {
        for page in (base..base + size).step_by(PAGE as usize) {
            memory.map_zero(page);
        }
    }

    let _el1_entry = load_elf(el1_elf, &mut memory);
    memory.load(LINUX_EL0_TRAMPOLINE_BASE, &el0_trampoline_bytes());
    memory.load(
        LINUX_EL1_VECTORS_BASE,
        &el1_vectors_bytes_mailbox_clock(true, true, El1IrqMode::Gic),
    );
    memory.load(LINUX_PAGE_TABLES_BASE, &stage1_hvpatch_page_tables());
    memory.load(EL1_STACK_GUARD_TABLES_BASE, &el1_stack_guard_tables());
    memory.load(LINUX_EL1_MAINT_BASE, &el1_maintenance_bytes());
    memory.load(
        LINUX_CARRIER_MAINT_ROOT_BASE,
        &stage1_carrier_maintenance_page_tables(),
    );

    let root = StagedCpu::initial_root(&RootBootFields {
        entry: user_entry,
        initial_stack_pointer: Some(LINUX_STACK_TOP - 16),
        el0_trampoline_entry: Some(LINUX_EL0_TRAMPOLINE_BASE),
        el1_vectors_base: Some(LINUX_EL1_VECTORS_BASE),
        stage1_page_tables_base: Some(LINUX_PAGE_TABLES_BASE),
    })
    .snapshot();
    let mut cpu = CpuState::default();
    cpu.pstate.el = ExceptionLevel::El1;
    cpu.pstate.sp = StackSelect::El1;
    cpu.pstate.daif = InterruptMasks::ALL;
    assert_eq!(cpu.pstate.save().0, root.pstate);
    cpu.sp_el0 = StackPointer(root.sp_el0);
    // The persistent executor supplies this slot-local stack after staging.
    cpu.sp_el1 = StackPointer(LINUX_SYSCALL_MAILBOX_BASE);
    cpu.pc = ProgramCounter(root.pc);
    cpu.el1.elr = ProgramCounter(root.elr_el1);
    cpu.el1.spsr = SavedPstate(root.spsr_el1);
    cpu.el1.vbar = VirtualAddress(root.vbar);
    cpu.el1.mair = SystemValue(root.mair);
    cpu.el1.tcr = SystemValue(root.tcr);
    cpu.named.ttbr0 = SystemValue(root.ttbr0);
    cpu.named.ttbr1 = SystemValue(root.ttbr1);
    cpu.el1.sctlr = Sctlr(root.sctlr);
    cpu.el1.cntkctl = SystemValue(root.cntkctl_el1);
    carrick_softcpu_aarch64_host::stamp_soft_boot_carrier_capabilities(&mut cpu, |gpa, bytes| {
        memory.load(gpa, bytes);
        Ok(())
    })
    .expect("stamp soft carrier capabilities before EL1 carrier boot");
    (cpu, memory)
}

fn check_forwarded_write_exit(
    report: &Report<HostError>,
    memory: &mut Pages,
    user_entry: u64,
) -> Result<(), String> {
    let Stop::Event {
        instruction,
        event: Event::ProviderExit(exit),
    } = report.stop
    else {
        return Err(format!("expected HVC provider exit, got {report}"));
    };
    if exit.immediate.value() != 2 {
        return Err(format!(
            "expected HVC #2 syscall forward, got HVC #{} at PC={:#x}: {report}",
            exit.immediate.value(),
            instruction.pc().0
        ));
    }
    let mb = LINUX_SYSCALL_MAILBOX_BASE;
    let state = read_u32(
        memory,
        mb + core::mem::offset_of!(Aarch64SyscallMailbox, state) as u64,
    );
    let trap_kind = read_u32(
        memory,
        mb + core::mem::offset_of!(Aarch64SyscallMailbox, trap_kind) as u64,
    );
    let native_nr = read_u64(
        memory,
        mb + core::mem::offset_of!(Aarch64SyscallMailbox, native_nr) as u64,
    );
    let args_off = mb + core::mem::offset_of!(Aarch64SyscallMailbox, args) as u64;
    let (fd, buf, len) = (
        read_u64(memory, args_off),
        read_u64(memory, args_off + 8),
        read_u64(memory, args_off + 16),
    );
    let resume_pc = read_u64(
        memory,
        mb + core::mem::offset_of!(Aarch64SyscallMailbox, resume_pc) as u64,
    );
    if state != 1 || trap_kind != 1 {
        return Err(format!(
            "expected published mailbox request (state=1, trap_kind=1), got state={state} trap_kind={trap_kind}"
        ));
    }
    if (native_nr, fd, len, resume_pc) != (64, 1, 3, user_entry + 20) {
        return Err(format!(
            "unexpected forwarded syscall fields: nr={native_nr} fd={fd} len={len} resume_pc={resume_pc:#x}"
        ));
    }
    let mut payload = [0u8; 3];
    memory
        .read(VirtualAddress(buf), &mut payload)
        .map_err(|f| format!("unreadable write buffer {:#x}: {:?}", buf, f))?;
    if &payload != b"ok\n" {
        return Err(format!("unexpected write payload {payload:?}"));
    }
    Ok(())
}

#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the rebuilt production EL1 ELF"]
fn production_el1_image_boots_past_trampoline_to_first_guest_hvc() {
    let path = std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF");
    let elf = std::fs::read(path).expect("read the production EL1 ELF");
    let mut runner = HostBlockRunner::new().expect("Linux arm64 host runner");
    const BUDGET: u64 = 1_000_000;

    let (mut cpu, mut memory, user_entry) = enter_carrier_root(&elf, USER_HELLO_ELF);
    check_chain_differential(
        || {
            let (cpu, memory, _) = enter_carrier_root(&elf, USER_HELLO_ELF);
            (cpu, memory)
        },
        BUDGET,
        |report, memory| check_forwarded_write_exit(report, memory, user_entry).unwrap(),
    );
    let boot_pc = cpu.pc.0;
    let report = probe(&mut cpu, &mut memory, &mut runner, BUDGET);
    println!("carrier boot probe from {boot_pc:#x} (user ELF entry {user_entry:#x}): {report}");
    assert!(
        memory.read_boot_root,
        "carrier boot probe never walked the stage-1 root"
    );
    if let Stop::Event {
        instruction,
        event: Event::ProviderExit(exit),
    } = report.stop
    {
        let mb = LINUX_SYSCALL_MAILBOX_BASE;
        let state = read_u32(
            &mut memory,
            mb + core::mem::offset_of!(Aarch64SyscallMailbox, state) as u64,
        );
        let trap_kind = read_u32(
            &mut memory,
            mb + core::mem::offset_of!(Aarch64SyscallMailbox, trap_kind) as u64,
        );
        let native_nr = read_u64(
            &mut memory,
            mb + core::mem::offset_of!(Aarch64SyscallMailbox, native_nr) as u64,
        );
        let args_off = mb + core::mem::offset_of!(Aarch64SyscallMailbox, args) as u64;
        let (fd, buf, len) = (
            read_u64(&mut memory, args_off),
            read_u64(&mut memory, args_off + 8),
            read_u64(&mut memory, args_off + 16),
        );
        let resume_pc = read_u64(
            &mut memory,
            mb + core::mem::offset_of!(Aarch64SyscallMailbox, resume_pc) as u64,
        );
        let mut payload = [0u8; 3];
        let _ = memory.read(VirtualAddress(buf), &mut payload);
        println!(
            "  first guest-visible host call: HVC #{} at PC={:#x} (word {:#010x})",
            exit.immediate.value(),
            instruction.pc().0,
            instruction.word()
        );
        println!(
            "  mailbox[0] @ {mb:#x}: state={state} trap_kind={trap_kind} native_nr={native_nr} args=[{fd:#x}, {buf:#x}, {len:#x}] resume_pc={resume_pc:#x} payload={:?}",
            String::from_utf8_lossy(&payload)
        );
    }
    check_forwarded_write_exit(&report, &mut memory, user_entry).unwrap();

    // Mutation control: an EL0 UDF #0 at user_entry also exits via HVC #2
    // (NotSvc), with mailbox.state == 0; the forwarded-write check must reject it.
    let (mut fault_cpu, mut fault_mem, fault_entry) = enter_carrier_root(&elf, USER_HELLO_ELF);
    fault_mem.load(fault_entry, &0u32.to_le_bytes());
    let fault_report = probe(&mut fault_cpu, &mut fault_mem, &mut runner, BUDGET);
    assert!(
        check_forwarded_write_exit(&fault_report, &mut fault_mem, fault_entry).is_err(),
        "EL0 UDF mutation must not pass as a forwarded SYS_write: {fault_report}"
    );
}

const MAX_RETIRED_BRANCHES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RetiredBranch {
    from: u64,
    to: u64,
    lr: u64,
    sp: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RetiredSyscall {
    pc: u64,
    lr: u64,
    sp: u64,
    nr: u64,
    args: [u64; 6],
    ret: Option<i64>,
}

#[derive(Debug, Clone, Copy)]
struct El0Fault {
    pc: u64,
    esr: u64,
    far: u64,
}

struct TracingRunner {
    inner: HostBlockRunner,
    branches: VecDeque<RetiredBranch>,
    syscalls: Vec<RetiredSyscall>,
    pending_svc: Option<RetiredSyscall>,
    tpidr_writes: Vec<(u64, u64)>,
    first_el0_fault: Option<El0Fault>,
}

impl TracingRunner {
    fn new() -> Result<Self, HostError> {
        Ok(Self {
            inner: HostBlockRunner::new()?,
            branches: VecDeque::with_capacity(MAX_RETIRED_BRANCHES),
            syscalls: Vec::new(),
            pending_svc: None,
            tpidr_writes: Vec::new(),
            first_el0_fault: None,
        })
    }

    fn finish_pending(&mut self) {
        if let Some(svc) = self.pending_svc.take() {
            self.syscalls.push(svc);
        }
    }
}

impl ExecuteBlock for TracingRunner {
    type Error = HostError;
    type Code = HostCode;

    fn retain_blocks(&self) -> bool {
        self.inner.retain_blocks()
    }

    fn retain_stage1(&self) -> bool {
        self.inner.retain_stage1()
    }

    fn inline_memory(&self) -> bool {
        self.inner.inline_memory()
    }

    fn prepare(&mut self, block: &TranslatedBlock) -> Result<HostCode, HostError> {
        self.inner.prepare(block)
    }

    fn execute(
        &mut self,
        block: &TranslatedBlock,
        code: &HostCode,
        cpu: &mut CpuState,
    ) -> Result<usize, HostError> {
        self.execute_with_memory(block, code, cpu, BlockMemory::default())
    }

    fn execute_with_memory(
        &mut self,
        block: &TranslatedBlock,
        code: &HostCode,
        cpu: &mut CpuState,
        memory: BlockMemory<'_>,
    ) -> Result<usize, HostError> {
        let user = cpu.pstate.el == ExceptionLevel::El0;
        // Arm D1.10: 0x400 is the synchronous vector from lower EL in AArch64.
        // Record before the vector runs and HVC overwrites ESR_EL1.
        if !user && cpu.pc.0 == cpu.el1.vbar.0 + 0x400 && (cpu.el1.esr.0 >> 26) & 0x3f != 0x15 {
            self.first_el0_fault.get_or_insert(El0Fault {
                pc: cpu.el1.elr.0,
                esr: cpu.el1.esr.0,
                far: cpu.el1.far.0,
            });
        }
        if user {
            if let Some(mut svc) = self.pending_svc.take() {
                svc.ret = Some(x(cpu, 0) as i64);
                self.syscalls.push(svc);
            } else if let Some(last) = self.syscalls.last_mut()
                && last.ret.is_none()
            {
                last.ret = Some(x(cpu, 0) as i64);
            }
        }
        let exit_idx = self.inner.execute_with_memory(block, code, cpu, memory)?;
        if user {
            let sp = cpu.sp().0;
            let lr = x(cpu, 30);
            match block.exits().get(exit_idx).copied() {
                Some(BlockExit::Continue(target)) => {
                    if let Some(term) = block.guest().terminator()
                        && matches!(term.class(), InstructionClass::Branch(_))
                        && target != block.guest().next_pc()
                    {
                        if self.branches.len() == MAX_RETIRED_BRANCHES {
                            self.branches.pop_front();
                        }
                        self.branches.push_back(RetiredBranch {
                            from: term.pc().0,
                            to: target.0,
                            lr,
                            sp,
                        });
                    }
                }
                Some(BlockExit::Handler(ins)) => {
                    if matches!(
                        ins.class(),
                        InstructionClass::Exit(ExitReason::Exception(ExceptionKind::Svc))
                    ) {
                        self.pending_svc = Some(RetiredSyscall {
                            pc: ins.pc().0,
                            lr,
                            sp,
                            nr: x(cpu, 8),
                            args: core::array::from_fn(|n| x(cpu, n as u8)),
                            ret: None,
                        });
                    } else if ins.word() & 0xffff_ffe0 == 0xd51b_d040 {
                        // DDI0487G.a C6.2.196: MSR TPIDR_EL0, Xt (S3_3_C13_C0_2).
                        let rt = (ins.word() & 31) as u8;
                        let val = if rt == 31 { 0 } else { x(cpu, rt) };
                        self.tpidr_writes.push((ins.pc().0, val));
                    }
                }
                Some(BlockExit::Indirect) | None => {}
            }
        }
        Ok(exit_idx)
    }
}

impl SpawnExecutor for TracingRunner {
    type Spawner = ();

    fn spawner(&self) -> Self::Spawner {}

    fn spawn(_spawner: &Self::Spawner) -> Result<Self, Self::Error> {
        Self::new()
    }
}

fn probe_traced(
    cpu: &mut CpuState,
    memory: &mut Pages,
    runner: &mut TracingRunner,
    budget: u64,
) -> Report<HostError> {
    let before = runner.inner.publication_work();
    let start = std::time::Instant::now();
    let report = run(
        cpu,
        &mut ExclusiveMonitor::default(),
        memory,
        runner,
        BlockLimits::default(),
        budget,
    );
    print_work(
        &report,
        runner.inner.publication_work().since(before),
        start.elapsed(),
        true,
    );
    runner.finish_pending();
    report
}

#[repr(C, align(64))]
struct AlignedRecord<const N: usize>([u8; N]);

/// Populate a zero-valid `#[repr(C)]` ABI record through its typed atomic
/// methods and write the resulting bytes into guest physical `Pages`.
fn load_abi_record<T, const N: usize>(memory: &mut Pages, at: u64, init: impl FnOnce(&T)) {
    assert_eq!(N, core::mem::size_of::<T>());
    assert!(core::mem::align_of::<AlignedRecord<N>>() >= core::mem::align_of::<T>());
    let mut buf = AlignedRecord([0u8; N]);
    let ptr = buf.0.as_mut_ptr().cast::<T>();
    // SAFETY: `AlignedRecord<N>` has size `size_of::<T>()` and >=64-byte
    // alignment, and all-zero bytes are the initialized `::new()` state of
    // `CurrentTask`, `DelegatedOpenFile`, and `FdMapSlot`. `ptr` derives
    // mutable provenance over `buf.0`, and the shared borrow ends before
    // `buf.0` is copied into `memory`.
    unsafe { init(&*ptr) };
    memory.load(at, &buf.0);
}

/// Admit slot 0's root task (`CurrentTask[0]`) and bind guest fds 0..=2 to the
/// carrier's stdio streams (`FdMap` + `DelegatedOpenFile`), matching the minimum
/// host publication `PendingFamilies::poll` / `file_write` authenticate before
/// forwarding host-backed stdio crossings via `HVC #2`.
fn admit_root_task_with_stdio(memory: &mut Pages) {
    load_abi_record::<CurrentTask, { core::mem::size_of::<CurrentTask>() }>(
        memory,
        EL1_CURRENT_TASKS_BASE,
        |task| {
            task.mm.thread_generation.store(1, Ordering::Relaxed);
            task.publish_host_loaded(1, ContextGeneration::new(NonZeroU64::new(1).unwrap()));
            task.set(El1TaskId::from_linux_tid(1), SnapshotGeneration::INITIAL, 1);
        },
    );
    for (fd, (flags, binding)) in [
        (0u32, (DELEGATED_FLAG_READABLE, HostObjectBinding::STDIN)),
        (1u32, (DELEGATED_FLAG_WRITABLE, HostObjectBinding::STDOUT)),
        (2u32, (DELEGATED_FLAG_WRITABLE, HostObjectBinding::STDERR)),
    ] {
        bind_host_fixture_fd(memory, fd, flags, binding, false);
    }
}

fn bind_host_fixture_fd(
    memory: &mut Pages,
    fd: u32,
    flags: u32,
    binding: HostObjectBinding,
    cloexec: bool,
) {
    use carrick_mem::linux_abi::LINUX_FD_CLOEXEC;
    let handle = fd + 1;
    load_abi_record::<DelegatedOpenFile, { core::mem::size_of::<DelegatedOpenFile>() }>(
        memory,
        EL1_OPEN_FILE_TABLE_BASE + u64::from(fd) * core::mem::size_of::<DelegatedOpenFile>() as u64,
        |open| {
            open.flags.store(flags, Ordering::Relaxed);
            open.generation.store(1, Ordering::Relaxed);
            open.bind_host_object(binding);
            open.state.store(DELEGATED_STATE_GUEST, Ordering::Release);
        },
    );
    load_abi_record::<FdMapSlot, { core::mem::size_of::<FdMapSlot>() }>(
        memory,
        EL1_FD_MAP_BASE + u64::from(fd) * core::mem::size_of::<FdMapSlot>() as u64,
        |slot| {
            let fd_flags = if cloexec { LINUX_FD_CLOEXEC as u32 } else { 0 };
            slot.set_with_flags(1, fd, handle, 1, fd_flags);
        },
    );
}

fn unbind_host_fixture_fd(memory: &mut Pages, fd: u32) {
    load_abi_record::<FdMapSlot, { size_of::<FdMapSlot>() }>(
        memory,
        EL1_FD_MAP_BASE + u64::from(fd) * size_of::<FdMapSlot>() as u64,
        FdMapSlot::clear,
    );
}

fn complete_mailbox_syscall(memory: &mut Pages, return_value: i64) {
    let mb = LINUX_SYSCALL_MAILBOX_BASE;
    memory.load(
        mb + core::mem::offset_of!(Aarch64SyscallMailbox, return_value) as u64,
        &(return_value as u64).to_le_bytes(),
    );
    memory.load(
        mb + core::mem::offset_of!(Aarch64SyscallMailbox, response_action) as u64,
        &1u32.to_le_bytes(),
    );
    memory.load(
        mb + core::mem::offset_of!(Aarch64SyscallMailbox, state) as u64,
        &2u32.to_le_bytes(),
    );
}

fn read_cstr(memory: &mut Pages, mut at: u64, max: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < max {
        let mut b = [0u8; 1];
        if memory.read(VirtualAddress(at), &mut b).is_err() || b[0] == 0 {
            break;
        }
        out.push(b[0]);
        at += 1;
    }
    out
}

fn read_initial_stack_auxv(memory: &mut Pages, sp: u64) -> (u64, Vec<u8>, Vec<(u64, u64)>) {
    let argc = read_u64(memory, sp);
    let argv0_ptr = read_u64(memory, sp + 8);
    let argv0 = read_cstr(memory, argv0_ptr, 64);
    let mut cursor = sp + 8 * (1 + argc + 1);
    while read_u64(memory, cursor) != 0 {
        cursor += 8;
    }
    cursor += 8;
    let mut auxv = Vec::new();
    loop {
        let a_type = read_u64(memory, cursor);
        let a_val = read_u64(memory, cursor + 8);
        cursor += 16;
        if a_type == 0 {
            break;
        }
        auxv.push((a_type, a_val));
    }
    (argc, argv0, auxv)
}

#[test]
#[ignore = "requires production CARRICK_A64_ELF and the pinned arm64 musl rust-std target"]
fn production_el1_image_runs_static_musl_hello_to_first_carrier_call() {
    use carrick_mem::{
        elf::plan_elf_load_bytes,
        linux_abi::{
            LINUX_AT_HWCAP, LINUX_AT_HWCAP2, LINUX_AT_PAGESZ, LINUX_AT_RANDOM,
            LINUX_AT_SYSINFO_EHDR,
        },
        memory::{build_linux_initial_stack, linux_auxv_from_load_plan_with_vdso},
    };
    use carrick_softcpu_aarch64::GUEST_CPU_PROFILE;

    let elf = std::fs::read(std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF"))
        .expect("read the production EL1 ELF");
    let user_elf = compile_static_musl_hello("probe");

    assert_eq!(field(&user_elf, 16, 2), 2, "musl hello must be ET_EXEC");
    let plan = plan_elf_load_bytes(&user_elf).unwrap();
    // No vvar/vDSO pages are mapped in this carrier-root fixture.
    let mut auxv = linux_auxv_from_load_plan_with_vdso(&plan, None, false);
    for entry in &mut auxv {
        match entry.a_type {
            LINUX_AT_HWCAP => entry.a_val = GUEST_CPU_PROFILE.hwcap().bits(),
            LINUX_AT_HWCAP2 => entry.a_val = GUEST_CPU_PROFILE.hwcap2().bits(),
            _ => {}
        }
    }
    let (stack, sp, _) = build_linux_initial_stack(
        vec![b"musl-hello".to_vec()],
        Vec::new(),
        &auxv,
        None,
        LINUX_STACK_TOP,
        4 * PAGE,
    )
    .unwrap();
    let build_guest = || {
        let (mut cpu, mut memory, entry) = enter_carrier_root(&elf, &user_elf);
        let (offset, bytes) = stack.shared_initialized_bytes();
        memory.load(stack.start + offset, &bytes);
        cpu.sp_el0 = StackPointer(sp);
        (cpu, memory, entry, sp)
    };

    // 1. Mutation / pre-admission control: when CurrentTask[0] is unissued
    // (all-zero), EL1 refuses every ring-owned syscall in-ring with -ENOSYS
    // (-38): set_tid_address (96), then sanitize_standard_fds's ppoll (73),
    // which causes std::rt::lang_start_internal to call musl abort() and fault
    // on `strb wzr, [x0]` (FAR=0, ESR=0x92000047, mailbox.state=0).
    let (mut unadmitted_cpu, mut unadmitted_mem, _, sp) = build_guest();
    let (argc, argv0, auxv) = read_initial_stack_auxv(&mut unadmitted_mem, sp);
    assert_eq!(argc, 1);
    assert_eq!(argv0, b"musl-hello");
    assert_eq!(
        auxv.iter()
            .find(|(k, _)| *k == LINUX_AT_PAGESZ)
            .map(|(_, v)| *v),
        Some(PAGE)
    );
    assert!(
        auxv.iter()
            .find(|(k, _)| *k == LINUX_AT_RANDOM)
            .is_some_and(|(_, v)| *v != 0)
    );
    for (key, expected) in [
        (LINUX_AT_HWCAP, GUEST_CPU_PROFILE.hwcap().bits()),
        (LINUX_AT_HWCAP2, GUEST_CPU_PROFILE.hwcap2().bits()),
    ] {
        assert_eq!(
            auxv.iter().find(|(k, _)| *k == key).map(|(_, val)| *val),
            Some(expected)
        );
    }
    assert!(
        !auxv.iter().any(|(k, _)| *k == LINUX_AT_SYSINFO_EHDR),
        "AT_SYSINFO_EHDR must not be advertised without mapped vDSO pages"
    );

    let mut unadmitted_trace = TracingRunner::new().expect("Linux arm64 host runner");
    let unadmitted_report = probe_traced(
        &mut unadmitted_cpu,
        &mut unadmitted_mem,
        &mut unadmitted_trace,
        1_000_000,
    );
    let mb = LINUX_SYSCALL_MAILBOX_BASE;
    let unadmitted_state = read_u32(
        &mut unadmitted_mem,
        mb + core::mem::offset_of!(Aarch64SyscallMailbox, state) as u64,
    );
    println!(
        "musl hello (unadmitted CurrentTask[0] control): {unadmitted_report}; ESR={:#x} ELR={:#x} FAR={:#x} TPIDR_EL0={:#x} mailbox.state={unadmitted_state}",
        unadmitted_cpu.el1.esr.0,
        unadmitted_cpu.el1.elr.0,
        unadmitted_cpu.el1.far.0,
        unadmitted_cpu.named.tpidrel0.0,
    );
    for (pc, val) in &unadmitted_trace.tpidr_writes {
        println!("  unadmitted MSR TPIDR_EL0 @ {pc:#x} <= {val:#x}");
    }
    for (idx, sc) in unadmitted_trace.syscalls.iter().enumerate() {
        println!(
            "  unadmitted svc[{idx}]: pc={:#x} lr={:#x} nr={} args=[{:#x}, {:#x}, {:#x}, {:#x}] -> {:?}",
            sc.pc, sc.lr, sc.nr, sc.args[0], sc.args[1], sc.args[2], sc.args[3], sc.ret
        );
    }
    let tail_start = unadmitted_trace.branches.len().saturating_sub(16);
    for br in unadmitted_trace.branches.iter().skip(tail_start) {
        println!(
            "  unadmitted el0 branch: {:#x} -> {:#x} (lr={:#x}, sp={:#x})",
            br.from, br.to, br.lr, br.sp
        );
    }
    assert_ne!(unadmitted_cpu.named.tpidrel0.0, 0);
    assert!(!unadmitted_trace.tpidr_writes.is_empty());
    let unadmitted_nrs: Vec<(u64, Option<i64>)> = unadmitted_trace
        .syscalls
        .iter()
        .map(|s| (s.nr, s.ret))
        .collect();
    assert_eq!(
        unadmitted_nrs,
        vec![
            (96, Some(-38)),
            (73, Some(-38)),
            (135, Some(-38)),
            (130, Some(-38)),
            (135, Some(-38)),
            (135, Some(-38)),
            (134, Some(-38)),
            (130, Some(-38)),
            (135, Some(-38)),
        ],
        "unadmitted root task must refuse ring-owned syscalls with -ENOSYS and trigger abort"
    );
    assert_eq!(
        (
            unadmitted_state,
            unadmitted_cpu.el1.esr.0,
            unadmitted_cpu.el1.far.0
        ),
        (0, 0x9200_0047, 0)
    );

    // 2. Admitted root task + stdio fds: set_tid_address (96) is still ignored
    // by __init_tp (-38 without Aarch64NativeProcessService), and
    // sanitize_standard_fds's ppoll([0, 1, 2], 3, {0, 0}, NULL, 8) (nr=73)
    // reaches PendingFamilies::poll and forwards cleanly via HVC #2.
    check_chain_differential(
        || {
            let (cpu, mut memory, _, _) = build_guest();
            admit_root_task_with_stdio(&mut memory);
            (cpu, memory)
        },
        1_000_000,
        |report, memory| {
            assert!(
                matches!(
                    report.stop,
                    Stop::Event { event: Event::ProviderExit(exit), .. } if exit.immediate.value() == 2
                ),
                "{report}"
            );
            let args = mb + core::mem::offset_of!(Aarch64SyscallMailbox, args) as u64;
            assert_eq!(
                read_u32(
                    memory,
                    mb + core::mem::offset_of!(Aarch64SyscallMailbox, state) as u64
                ),
                1
            );
            assert_eq!(
                read_u64(
                    memory,
                    mb + core::mem::offset_of!(Aarch64SyscallMailbox, native_nr) as u64
                ),
                73
            );
            assert_eq!(read_u64(memory, args + 8), 3);
        },
    );
    let (mut cpu, mut memory, entry, _) = build_guest();
    admit_root_task_with_stdio(&mut memory);
    let mut runner = TracingRunner::new().expect("Linux arm64 host runner");
    let report = probe_traced(&mut cpu, &mut memory, &mut runner, 1_000_000);
    let state = read_u32(
        &mut memory,
        mb + core::mem::offset_of!(Aarch64SyscallMailbox, state) as u64,
    );
    let trap_kind = read_u32(
        &mut memory,
        mb + core::mem::offset_of!(Aarch64SyscallMailbox, trap_kind) as u64,
    );
    let nr = read_u64(
        &mut memory,
        mb + core::mem::offset_of!(Aarch64SyscallMailbox, native_nr) as u64,
    );
    let args_off = mb + core::mem::offset_of!(Aarch64SyscallMailbox, args) as u64;
    let nfds = read_u64(&mut memory, args_off + 8);
    let resume = read_u64(
        &mut memory,
        mb + core::mem::offset_of!(Aarch64SyscallMailbox, resume_pc) as u64,
    );
    println!(
        "musl hello entry {entry:#x}: {report}; ESR={:#x} ELR={:#x} FAR={:#x} TPIDR_EL0={:#x}; mailbox state={state} trap_kind={trap_kind} nr={nr} nfds={nfds} resume_pc={resume:#x}",
        cpu.el1.esr.0, cpu.el1.elr.0, cpu.el1.far.0, cpu.named.tpidrel0.0
    );
    for (idx, sc) in runner.syscalls.iter().enumerate() {
        println!(
            "  admitted svc[{idx}]: pc={:#x} lr={:#x} nr={} args=[{:#x}, {:#x}, {:#x}, {:#x}] -> {:?}",
            sc.pc, sc.lr, sc.nr, sc.args[0], sc.args[1], sc.args[2], sc.args[3], sc.ret
        );
    }
    assert!(memory.read_boot_root);
    assert_ne!(cpu.named.tpidrel0.0, 0);
    assert!(
        matches!(
            report.stop,
            Stop::Event { event: Event::ProviderExit(exit), .. } if exit.immediate.value() == 2
        ),
        "{report}"
    );
    assert_eq!((state, trap_kind, cpu.el1.esr.0), (1, 1, 0x5600_0000));
    assert_eq!(
        (nr, nfds),
        (73, 3),
        "expected first carrier crossing to be SYS_ppoll on stdio [0, 1, 2]"
    );
    assert_eq!(
        runner
            .syscalls
            .iter()
            .map(|s| (s.nr, s.ret))
            .collect::<Vec<_>>(),
        vec![(96, Some(-38)), (73, None)]
    );

    // 3. Diagnostic continuation past SYS_ppoll=0: sanitize_standard_fds
    // succeeds without aborting, and lang_start_internal immediately invokes
    // signal(SIGPIPE, SIG_IGN) -> rt_sigaction(13, ..., 8) (nr=134). With
    // CurrentTask[0] issued but shared-carrier ZoneTables / SignalTable absent,
    // dispatch::dispatch forwards Family::Signal(RtSigaction) via HVC #2
    // (ForwardReason::FamilyFallback) to the host carrier.
    complete_mailbox_syscall(&mut memory, 0);
    let after_ppoll = probe_traced(&mut cpu, &mut memory, &mut runner, 1_000_000);
    let next_state = read_u32(
        &mut memory,
        mb + core::mem::offset_of!(Aarch64SyscallMailbox, state) as u64,
    );
    let next_trap = read_u32(
        &mut memory,
        mb + core::mem::offset_of!(Aarch64SyscallMailbox, trap_kind) as u64,
    );
    let next_nr = read_u64(
        &mut memory,
        mb + core::mem::offset_of!(Aarch64SyscallMailbox, native_nr) as u64,
    );
    let signum = read_u64(&mut memory, args_off);
    let sigsetsize = read_u64(&mut memory, args_off + 24);
    println!(
        "musl hello after ppoll=0: {after_ppoll}; mailbox state={next_state} trap_kind={next_trap} nr={next_nr} signum={signum} sigsetsize={sigsetsize}",
    );
    for (idx, sc) in runner.syscalls.iter().skip(2).enumerate() {
        println!(
            "  post-ppoll svc[{}]: pc={:#x} lr={:#x} nr={} args=[{:#x}, {:#x}, {:#x}, {:#x}] -> {:?}",
            idx + 2,
            sc.pc,
            sc.lr,
            sc.nr,
            sc.args[0],
            sc.args[1],
            sc.args[2],
            sc.args[3],
            sc.ret
        );
    }
    assert!(
        matches!(
            after_ppoll.stop,
            Stop::Event { event: Event::ProviderExit(exit), .. } if exit.immediate.value() == 2
        ),
        "{after_ppoll}"
    );
    assert_eq!((next_state, next_trap, cpu.el1.esr.0), (1, 1, 0x5600_0000));
    assert_eq!(
        (next_nr, signum, sigsetsize),
        (134, 13, 8),
        "expected post-ppoll carrier crossing to be SYS_rt_sigaction(SIGPIPE, ..., 8)"
    );
    assert_eq!(
        runner
            .syscalls
            .iter()
            .map(|s| (s.nr, s.ret))
            .collect::<Vec<_>>(),
        vec![(96, Some(-38)), (73, Some(0)), (134, None)]
    );
}

fn assert_fixture_sha256(path: &str, bytes: &[u8], expected: &str) {
    use sha2::{Digest, Sha256};

    assert_eq!(format!("{:x}", Sha256::digest(bytes)), expected, "{path}");
}

fn read_pinned_fixture(root: &FixtureRoot, path: &str, sha256: &str) -> Vec<u8> {
    let bytes = root
        .read(path)
        .unwrap_or_else(|err| panic!("read fixture {path}: {err}"));
    assert_fixture_sha256(path, &bytes, sha256);
    bytes
}

const GLIBC_LOADER: &str = "/lib/ld-linux-aarch64.so.1";
const GLIBC_LOADER_SHA256: &str =
    "393ca646b316f6cb31dc82dc72becff344bf6491458f98c07036fea73f1db55e";
const GLIBC_LIBC: &str = "/lib/libc.so.6";
const GLIBC_LIBC_SHA256: &str = "ce67859ef338d8558a7fd7cff9a1effe5677ff9f7eea90641a2c051c51fab7ac";

/// Every `HVC #2` reply came from a production responder (the EL1 ring, the
/// production `SyscallDispatcher`, or a counted runner refusal): the census
/// accounts for each dispatched syscall, and the kernel answered at least
/// `kernel_floor` of them.
fn assert_production_replies(
    census: &carrick_softcpu_aarch64_host::Hvc2ReplyCensus,
    syscalls_dispatched: u64,
    kernel_floor: u64,
) {
    assert_eq!(
        census.total(),
        syscalls_dispatched,
        "every dispatched syscall must have one production reply, got census={census:?}"
    );
    assert!(
        census.kernel_dispatched >= kernel_floor,
        "expected at least {kernel_floor} production kernel replies, got census={census:?}"
    );
}

/// The exact counted `ENOSYS` set `(ordinal, count)` a single-process run
/// still owes. Decrease-only: a new refusal fails, and a retired one fails
/// until it is removed from the caller's list.
#[track_caller]
fn assert_counted_enosys(counted: &[(u64, &'static str, u64)], known: &[(u64, u64)], what: &str) {
    let actual: Vec<(u64, u64)> = counted.iter().map(|&(nr, _, count)| (nr, count)).collect();
    assert_eq!(
        actual, known,
        "{what}: counted ENOSYS {counted:?} differs from the known set"
    );
}

fn assert_production_glibc_relocations_and_ifuncs(
    program: &carrick_mem::elf::ElfProgram<'_>,
    libc_bytes: &[u8],
    run: &carrick_softcpu_aarch64_host::SoftProcessRun,
    compiler: &str,
) {
    use carrick_aarch64::Aarch64Vmm as _;
    use goblin::elf::{reloc::R_AARCH64_JUMP_SLOT, sym::STT_GNU_IFUNC};
    use std::collections::BTreeSet;

    let interpreter = program
        .interpreter
        .as_ref()
        .expect("dynamic glibc interpreter");
    let exe_ranges: Vec<(u64, u64)> = program
        .executable
        .segments
        .iter()
        .map(|s| (s.virtual_address, s.virtual_address + s.memory_size))
        .collect();
    let interp_ranges: Vec<(u64, u64)> = interpreter
        .plan
        .segments
        .iter()
        .map(|s| (s.virtual_address, s.virtual_address + s.memory_size))
        .collect();
    let overlaps = |ranges: &[(u64, u64)], addr: u64| {
        ranges
            .iter()
            .any(|&(start, end)| (start..end).contains(&addr))
    };

    let in_libc_exec = |target: u64| -> bool {
        !overlaps(&exe_ranges, target)
            && !overlaps(&interp_ranges, target)
            && run.vmas.iter().any(|vma| {
                vma.access.executable && (vma.start.raw()..vma.end.raw()).contains(&target)
            })
    };

    let read_guest_u64 = |va: u64| -> Option<u64> {
        // After exit_group(0) EL1 parks the carrier on the maintenance root
        // (which maps no user space), so read the exited process's segment
        // directly from the carrier's backing (resolving host aliases).
        let bytes = run.engine.vm().translated_read(va, va, 8).ok()?;
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    };

    let elf = goblin::elf::Elf::parse(program.executable_bytes).unwrap();
    for name in ["memcpy", "strlen", "memset"] {
        let slot = elf
            .pltrelocs
            .iter()
            .find(|rel| {
                rel.r_type == R_AARCH64_JUMP_SLOT
                    && elf
                        .dynsyms
                        .get(rel.r_sym)
                        .and_then(|sym| elf.dynstrtab.get_at(sym.st_name))
                        == Some(name)
            })
            .unwrap_or_else(|| {
                panic!("missing {name} R_AARCH64_JUMP_SLOT in fixture built with {compiler}")
            });
        let target = read_guest_u64(program.executable.load_bias + slot.r_offset)
            .unwrap_or_else(|| panic!("unreadable {name} GOT slot"));
        assert!(
            in_libc_exec(target),
            "unexpected {name} target {target:#x} outside libc executable VMAs: {:?}",
            run.vmas
        );
    }

    let libc_elf = goblin::elf::Elf::parse(libc_bytes).unwrap();
    let ifuncs: BTreeSet<&str> = libc_elf
        .dynsyms
        .iter()
        .filter(|sym| sym.st_type() == STT_GNU_IFUNC)
        .filter_map(|sym| libc_elf.dynstrtab.get_at(sym.st_name))
        .collect();

    let mut ifunc_count = 0usize;
    for (label, bytes, bias) in [
        (
            "/hello",
            program.executable_bytes,
            program.executable.load_bias,
        ),
        (
            GLIBC_LOADER,
            interpreter.bytes.as_slice(),
            interpreter.plan.load_bias,
        ),
    ] {
        let img_elf = goblin::elf::Elf::parse(bytes).unwrap();
        for rel in img_elf.pltrelocs.iter().chain(img_elf.dynrelas.iter()) {
            let Some(name) = img_elf
                .dynsyms
                .get(rel.r_sym)
                .and_then(|sym| img_elf.dynstrtab.get_at(sym.st_name))
                .filter(|name| ifuncs.contains(name))
            else {
                continue;
            };
            let Some(target) = read_guest_u64(bias + rel.r_offset) else {
                continue;
            };
            if in_libc_exec(target) {
                println!("IFUNC {label} {name}: guest={target:#x}");
                ifunc_count += 1;
            }
        }
    }
    assert_eq!(
        ifunc_count, 3,
        "expected 3 resolved libc STT_GNU_IFUNC relocations"
    );
}

/// Engine witness: dynamic glibc hello runs on the soft CPU through the
/// production EL1 vectors and trap path (`CARRICK_A64_ELF`) against a pinned
/// `CARRICK_A64_DYN_ROOT` (`scripts/ci/fetch-arm64-cross-libc.sh`).
/// HVC #2 replies come from a test fixture (`DynamicRoot` in
/// `tests/fixtures/dynamic_root.rs`), not from the production
/// carrick-kernel / carrick-personality-linux dispatch. Kept alongside
/// `soft_cpu_runs_dynamic_glibc_hello_through_production_dispatch` until
/// `.github/retired-tests.toml` retires the fixture witnesses.
#[test]
#[ignore = "requires CARRICK_A64_DYN_ROOT and CARRICK_A64_ELF"]
fn soft_cpu_runs_dynamic_glibc_hello_through_el1_vectors_with_fixture_replies() {
    let root = std::env::var_os("CARRICK_A64_DYN_ROOT").expect("set CARRICK_A64_DYN_ROOT");
    let root = FixtureRoot::new(root.into());
    let hello = root.read("/hello").expect("read dynamic hello");
    let compiler = String::from_utf8(
        root.read("/hello.compiler")
            .expect("read hello.compiler from scripts/ci/fetch-arm64-cross-libc.sh"),
    )
    .expect("utf-8 hello.compiler");
    let compiler = compiler.lines().next().expect("fixture compiler version");
    read_pinned_fixture(&root, GLIBC_LIBC, GLIBC_LIBC_SHA256);
    let program = carrick_mem::elf::ElfProgram::load(&hello, 183, &|path| {
        assert_eq!(path, GLIBC_LOADER);
        Some(read_pinned_fixture(&root, path, GLIBC_LOADER_SHA256))
    })
    .expect("plan glibc hello and its interpreter");
    let (mut cpu, mut memory) = stage_dynamic(&program, vec![b"/hello".to_vec()], Vec::new());
    let mut replies = DynamicRoot::new(root, "/hello");
    let result = run_dynamic_glibc(&mut cpu, &mut memory, &mut replies, 1_000_000);
    assert_eq!(result, Ok(0));
    assert_eq!(replies.stdout, b"dynamic glibc hello\n");
    assert_glibc_jump_slots(&program, &mut memory, &replies, compiler);
    assert_eq!(replies.report_ifuncs(&mut memory, &program), 3);
}

static SOFT_CARRIER_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_soft_carrier_test() -> std::sync::MutexGuard<'static, ()> {
    SOFT_CARRIER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct HelloDispatchReceipt {
    exit_code: i32,
    stdout: Vec<u8>,
    syscalls_dispatched: u64,
    census: carrick_softcpu_aarch64_host::Hvc2ReplyCensus,
    counted_enosys: Vec<(u64, &'static str, u64)>,
    production_run: Option<carrick_softcpu_aarch64_host::SoftProcessRun>,
}

fn run_production_soft_root(
    config: &carrick_softcpu_aarch64_host::SoftSingleProcessConfig<'_>,
) -> Result<carrick_softcpu_aarch64_host::SoftProcessRun, String> {
    let (run, metrics) =
        carrick_runtime::vcpu_loop::executor::carrier::soft_a64::run_soft_a64_root(config, None)?;
    assert!(
        metrics.executor_entries > 0,
        "boot_probe must execute through the shared executor pool"
    );
    Ok(run)
}

fn run_hello_via_hvc2_dispatch(
    config: &carrick_softcpu_aarch64_host::SoftSingleProcessConfig<'_>,
) -> Result<HelloDispatchReceipt, String> {
    let run = run_production_soft_root(config)?;
    Ok(HelloDispatchReceipt {
        exit_code: run.exit_code,
        stdout: run.stdout.clone(),
        syscalls_dispatched: run.syscalls_dispatched,
        census: run.reply_census,
        counted_enosys: run.counted_enosys.clone(),
        production_run: Some(run),
    })
}

/// Engine witness: dynamic glibc hello runs on the soft CPU through the
/// production EL1 vectors and trap path (`CARRICK_A64_ELF`) and production
/// `carrick-kernel` / `carrick-personality-linux` dispatch against a pinned
/// `CARRICK_A64_DYN_ROOT` (`scripts/ci/fetch-arm64-cross-libc.sh`), with zero
/// `HVC #2` syscalls answered by the test fixture (`DynamicRoot`).
#[test]
#[ignore = "requires CARRICK_A64_DYN_ROOT and CARRICK_A64_ELF"]
fn soft_cpu_runs_dynamic_glibc_hello_through_production_dispatch() {
    let _carrier_lock = lock_soft_carrier_test();
    let el1_elf = std::fs::read(std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF"))
        .expect("read the production EL1 ELF");
    let root_dir = std::path::PathBuf::from(
        std::env::var_os("CARRICK_A64_DYN_ROOT").expect("set CARRICK_A64_DYN_ROOT"),
    );
    let root = FixtureRoot::new(root_dir.clone());
    let hello = root.read("/hello").expect("read dynamic hello");
    let compiler = String::from_utf8(
        root.read("/hello.compiler")
            .expect("read hello.compiler from scripts/ci/fetch-arm64-cross-libc.sh"),
    )
    .expect("utf-8 hello.compiler");
    let compiler = compiler.lines().next().expect("fixture compiler version");
    let libc_bytes = read_pinned_fixture(&root, GLIBC_LIBC, GLIBC_LIBC_SHA256);
    let program = carrick_mem::elf::ElfProgram::load(&hello, 183, &|path| {
        assert_eq!(path, GLIBC_LOADER);
        Some(read_pinned_fixture(&root, path, GLIBC_LOADER_SHA256))
    })
    .expect("plan glibc hello and its interpreter");

    let config = carrick_softcpu_aarch64_host::SoftSingleProcessConfig {
        elf_bytes: &hello,
        executable_path: "/hello",
        argv: vec![b"/hello".to_vec()],
        envp: Vec::new(),
        rootfs_dir: Some(&root_dir),
        upper_dir: None,
        workdir: None,
        el1_elf_override: Some(&el1_elf),
        max_syscalls: 4096,
        stdio: carrick_kernel::dispatch::StdioMode::Captured,
    };
    let receipt = run_hello_via_hvc2_dispatch(&config)
        .expect("dynamic glibc hello must complete through production kernel dispatch");
    println!(
        "glibc hello exit={} syscalls_dispatched={} census={:?} counted_enosys={:?}",
        receipt.exit_code, receipt.syscalls_dispatched, receipt.census, receipt.counted_enosys
    );
    assert_production_replies(&receipt.census, receipt.syscalls_dispatched, 15);
    assert_eq!(receipt.exit_code, 0);
    assert_eq!(receipt.stdout, b"dynamic glibc hello\n");
    let run = receipt
        .production_run
        .as_ref()
        .expect("production SoftProcessRun must back glibc relocation and IFUNC inspection");
    assert_production_glibc_relocations_and_ifuncs(&program, &libc_bytes, run, compiler);
    // The in-ring root process owner serves `set_tid_address` (96) and
    // `prlimit64` (261) (#2645); `rseq` (293) is an accepted refusal (#1906).
    assert_counted_enosys(&receipt.counted_enosys, &[(293, 1)], "glibc hello");
}

/// Root-publication witness on the production soft entry: before the dynamic
/// glibc hello's first instruction, the production EL1 image
/// (`CARRICK_A64_ELF`) sees the root's thread lifecycle page and control slot
/// mapped into its dynamic metadata aperture and a carrier-bound MM portal,
/// and the run's guest-visible result is unchanged by the publication.
#[test]
#[ignore = "requires CARRICK_A64_DYN_ROOT and CARRICK_A64_ELF"]
fn soft_cpu_runs_dynamic_glibc_hello_with_published_root_lifecycle_through_production_dispatch() {
    let _carrier_lock = lock_soft_carrier_test();
    let el1_elf = std::fs::read(std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF"))
        .expect("read the production EL1 ELF");
    let root_dir = std::path::PathBuf::from(
        std::env::var_os("CARRICK_A64_DYN_ROOT").expect("set CARRICK_A64_DYN_ROOT"),
    );
    let root = FixtureRoot::new(root_dir.clone());
    let hello = root.read("/hello").expect("read dynamic hello");
    let config = carrick_softcpu_aarch64_host::SoftSingleProcessConfig {
        elf_bytes: &hello,
        executable_path: "/hello",
        argv: vec![b"/hello".to_vec()],
        envp: Vec::new(),
        rootfs_dir: Some(&root_dir),
        upper_dir: None,
        workdir: None,
        el1_elf_override: Some(&el1_elf),
        max_syscalls: 4096,
        stdio: carrick_kernel::dispatch::StdioMode::Captured,
    };
    let mut entry = None;
    let run = common::run_pool(
        &config,
        HostBlockRunner::new().expect("native arm64 block runner"),
        |engine| {
            entry = Some(carrick_softcpu_aarch64_host::sample_root_publication(
                engine,
            )?);
            Ok(())
        },
    )
    .expect("dynamic glibc hello must complete through production kernel dispatch");
    let entry = entry.expect("setup sampled the pre-entry publication");
    let served = carrick_softcpu_aarch64_host::sample_el1_served(&run.engine);
    println!(
        "glibc hello root publication={entry:?} exit={} census={:?} counted_enosys={:?} el1_served={served:?}",
        run.exit_code, run.reply_census, run.counted_enosys
    );
    assert!(
        entry.ring_ready(),
        "the root's lifecycle and MM portal must be what the ring expects: {entry:?}"
    );
    // The mapped control slot names the task loaded on the slot as its own
    // PID namespace sees it (`ThreadControlSlot::visible_tid` is the
    // namespace identity, as on HVF and x86 CPL0): the soft root boots in a
    // private PID namespace and is TID 1 there (#3339), while `task_tid` is
    // its internal kernel key, a different domain (#3377).
    assert_eq!(entry.control_visible_tid, Some(1), "{entry:?}");
    assert_ne!(
        entry.task_tid, 1,
        "the internal task key is not the namespace tid: {entry:?}"
    );
    assert_eq!(run.exit_code, 0);
    assert_eq!(run.stdout, b"dynamic glibc hello\n");
    // The ring serves `set_robust_list` (99) from the published control
    // slot, and the admitted root process owner serves `set_tid_address`
    // (96), the delegated root's `brk` (214), `prlimit64` (261) and the
    // terminal `exit_group` (94).
    assert_eq!(
        served
            .iter()
            .map(|&(nr, _, count)| (nr, count))
            .collect::<Vec<_>>(),
        [(94, 1), (96, 1), (99, 1), (214, 1), (261, 1)]
    );
    assert_counted_enosys(&run.counted_enosys, &[(293, 1)], "glibc hello");
    let after = carrick_softcpu_aarch64_host::sample_root_publication(&run.engine)
        .expect("sample the retired publication");
    assert_eq!((after.lifecycle_page, after.control_slot), (0, 0));
}

/// Engine witness: static musl hello runs to exit on the soft CPU through the
/// production EL1 vectors and trap path (`CARRICK_A64_ELF`) and production
/// `carrick-kernel` / `carrick-personality-linux` dispatch, with zero `HVC #2`
/// syscalls answered by the test fixture.
fn compile_static_musl_hello(tag: &str) -> Vec<u8> {
    compile_static_musl_fixture("musl_hello.rs", tag)
}

/// Build `tests/fixtures/<source>` as a static aarch64 musl binary.
fn compile_static_musl_fixture(source: &str, tag: &str) -> Vec<u8> {
    use std::process::Command;

    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(source);
    let out = std::env::temp_dir().join(format!("carrick-musl-{tag}-{}", std::process::id()));
    let mut rustc = Command::new("rustc");
    rustc.args([
        "--target",
        "aarch64-unknown-linux-musl",
        "-C",
        "relocation-model=static",
        "-C",
        "debuginfo=2",
    ]);
    if let Some(linker) = std::env::var_os("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER")
        .or_else(|| std::env::var_os("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER"))
    {
        let mut arg = std::ffi::OsString::from("linker=");
        arg.push(linker);
        rustc.arg("-C").arg(arg);
    }
    let status = rustc
        .arg("-o")
        .arg(&out)
        .arg(&fixture)
        .status()
        .expect("compile static musl hello with the pinned toolchain");
    assert!(status.success());
    let user_elf = std::fs::read(&out).expect("read musl hello");
    std::fs::remove_file(&out).expect("remove compiled musl hello");
    user_elf
}

#[test]
#[ignore = "requires production CARRICK_A64_ELF and the pinned arm64 musl rust-std target"]
fn soft_cpu_runs_static_musl_hello_through_production_dispatch() {
    let _carrier_lock = lock_soft_carrier_test();
    let el1_elf = std::fs::read(std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF"))
        .expect("read the production EL1 ELF");
    let user_elf = compile_static_musl_hello("full");

    let config = carrick_softcpu_aarch64_host::SoftSingleProcessConfig {
        elf_bytes: &user_elf,
        executable_path: "/musl-hello",
        argv: vec![b"/musl-hello".to_vec()],
        envp: Vec::new(),
        rootfs_dir: None,
        upper_dir: None,
        workdir: None,
        el1_elf_override: Some(&el1_elf),
        max_syscalls: 4096,
        stdio: carrick_kernel::dispatch::StdioMode::Captured,
    };
    let receipt = run_hello_via_hvc2_dispatch(&config)
        .expect("static musl hello must complete through production kernel dispatch");
    let served = receipt
        .production_run
        .as_ref()
        .map(|run| carrick_softcpu_aarch64_host::sample_el1_served(&run.engine));
    println!(
        "musl hello exit={} syscalls_dispatched={} census={:?} counted_enosys={:?} el1_served={served:?}",
        receipt.exit_code, receipt.syscalls_dispatched, receipt.census, receipt.counted_enosys
    );
    assert_production_replies(&receipt.census, receipt.syscalls_dispatched, 5);
    assert_eq!(receipt.exit_code, 0);
    assert_eq!(receipt.stdout, b"hello, aarch64 world\n");
    // The admitted root process owner serves `set_tid_address` (96), all
    // five of Rust std's `rt_sigaction` (134) calls (its queries and its
    // `SIGSEGV`/`SIGBUS` guard handler installs: the soft root's MM is
    // admitted, so its owner can deliver a caught signal, #2814), the
    // delegated root's `brk` (214), and the terminal `exit_group` (94) in the
    // ring. The resident root's `ppoll` (73) of its standard descriptors is
    // the ring's too (#4258, M1). The root's control slot serves the guard's
    // `sigaltstack` (132) and `rt_sigprocmask` (135). Nothing is refused.
    assert_counted_enosys(&receipt.counted_enosys, &[], "musl hello");
    assert_eq!(
        served.map(|served| served
            .into_iter()
            .map(|(nr, _, count)| (nr, count))
            .collect::<Vec<_>>()),
        Some(vec![
            (73, 1),
            (94, 1),
            (96, 1),
            (132, 3),
            (134, 5),
            (135, 1),
            (214, 1)
        ]),
        "musl hello: the root's calls served in ring"
    );
}

/// Run `tests/fixtures/read_only_alias.rs` in `shape` as the soft root
/// through production dispatch, and natively when the host is Linux arm64
/// (the oracle), and assert both run the `SIGSEGV` handler and print Linux's
/// line: the store faults `SIGSEGV`/`SEGV_ACCERR` (code 2) at the target, the
/// mapping sits at its free high hint, and the byte the store aimed at is
/// unchanged (`before`).
fn run_read_only_alias(shape: &str, before: u8) {
    run_alias_fixture(
        shape,
        &format!("{shape} placed=hint signo=11 code=2 at_target=1 value={before}\n"),
    );
}

/// Run `read_only_alias.rs` in `shape` natively (on Linux arm64) and as the
/// soft root, and assert both print `expected` and exit 0.
fn run_alias_fixture(shape: &str, expected: &str) {
    let _carrier_lock = lock_soft_carrier_test();
    let el1_elf = std::fs::read(std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF"))
        .expect("read the production EL1 ELF");
    let user_elf = compile_static_musl_fixture("read_only_alias.rs", &format!("roa-{shape}"));
    let expected = expected.as_bytes().to_vec();
    if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        let dir = tempfile::tempdir().expect("native oracle directory");
        let path = dir.path().join("read-only-alias");
        carrick_test_support::executable::write_executable_mode(&path, &user_elf, 0o755);
        let native = std::process::Command::new(&path)
            .arg(shape)
            .output()
            .expect("run the native oracle");
        println!(
            "read-only alias {shape}: native status={} stdout={:?}",
            native.status,
            String::from_utf8_lossy(&native.stdout)
        );
        assert_eq!(
            (native.status.code(), native.stdout.as_slice()),
            (Some(0), expected.as_slice()),
            "read-only alias {shape}: the native oracle disagrees with the known answer"
        );
    }
    let config = carrick_softcpu_aarch64_host::SoftSingleProcessConfig {
        elf_bytes: &user_elf,
        executable_path: "/read-only-alias",
        argv: vec![b"/read-only-alias".to_vec(), shape.as_bytes().to_vec()],
        envp: Vec::new(),
        rootfs_dir: None,
        upper_dir: None,
        workdir: None,
        el1_elf_override: Some(&el1_elf),
        max_syscalls: 4096,
        stdio: carrick_kernel::dispatch::StdioMode::Captured,
    };
    let run = run_production_soft_root(&config)
        .unwrap_or_else(|error| panic!("read-only alias {shape}: the carrier failed: {error}"));
    println!(
        "read-only alias {shape}: exit={} fault={:?} stdout={:?} stderr={:?} counted_enosys={:?}",
        run.exit_code,
        run.terminating_fault,
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
        run.counted_enosys
    );
    assert!(
        run.exit_code == 0 && run.terminating_fault.is_none() && run.stdout == expected,
        "read-only alias {shape}: soft disagrees with Linux (exit {}, fault {:?}, stdout {:?}, expected {:?})",
        run.exit_code,
        run.terminating_fault,
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&expected)
    );
}

/// #3299 converse: a shared `PROT_READ` alias widened by
/// `mprotect(PROT_READ|PROT_WRITE)` takes the store and reads it back, as
/// on Linux. Its leaves are now published read-only, so this holds only if
/// the widening restores the write.
#[test]
#[ignore = "requires production CARRICK_A64_ELF and the pinned arm64 musl rust-std target"]
fn soft_cpu_store_after_shared_read_only_alias_upgrade_lands() {
    run_alias_fixture(
        "shared-upgrade",
        "shared-upgrade placed=hint stored value=90\n",
    );
}

/// #3305: a caught `SIGSEGV` on a downgraded shared host-alias page invokes
/// the `SA_SIGINFO` handler with `SEGV_ACCERR` at the fault address, widens
/// the page via `mprotect`, returns through `rt_sigreturn`, and lands the
/// retried store.
#[test]
#[ignore = "requires production CARRICK_A64_ELF and the pinned arm64 musl rust-std target"]
fn soft_cpu_caught_sigsegv_shared_downgrade_alias_resumes_after_mprotect() {
    run_alias_fixture(
        "shared-downgrade-resume",
        "shared-downgrade-resume placed=hint caught=1 signo=11 code=2 at_target=1 value=90\n",
    );
}

/// #3305: a caught `SIGSEGV` on a `PROT_NONE` shared host-alias page upgrades
/// the stage-1 translation fault to `SEGV_ACCERR`, invokes the handler,
/// widens the page via `mprotect`, and resumes through `rt_sigreturn`.
#[test]
#[ignore = "requires production CARRICK_A64_ELF and the pinned arm64 musl rust-std target"]
fn soft_cpu_caught_sigsegv_shared_prot_none_alias_reports_accerr_and_resumes() {
    run_alias_fixture(
        "shared-prot-none-resume",
        "shared-prot-none-resume placed=hint caught=1 signo=11 code=2 at_target=1 value=90\n",
    );
}

/// #3305: a caught `SIGSEGV` on an unmapped high-VA host-alias address
/// delivers `SEGV_MAPERR` (not `SEGV_ACCERR`), maps the page inside the
/// handler, and resumes through `rt_sigreturn`.
#[test]
#[ignore = "requires production CARRICK_A64_ELF and the pinned arm64 musl rust-std target"]
fn soft_cpu_caught_sigsegv_unmapped_high_alias_reports_maperr_and_resumes() {
    run_alias_fixture(
        "shared-unmapped-maperr-resume",
        "shared-unmapped-maperr-resume placed=hint caught=1 signo=11 code=1 at_target=1 value=90\n",
    );
}

/// Run `read_only_alias.rs` in a `*-default` shape (no `SIGSEGV` handler) both
/// natively (on Linux arm64) and as the soft root through production EL1, and
/// assert default-action termination with `SIGSEGV` (`exit_code == 139`) and
/// the expected `si_code` at `HINT`.
fn run_default_sigsegv_alias_fixture(shape: &str, expected_si_code: i32) {
    use std::os::unix::process::ExitStatusExt;

    const HINT: u64 = 0x2100_0000_0000;
    const SIGSEGV: i32 = 11;

    let _carrier_lock = lock_soft_carrier_test();
    let el1_elf = std::fs::read(std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF"))
        .expect("read the production EL1 ELF");
    let user_elf = compile_static_musl_fixture("read_only_alias.rs", &format!("roa-{shape}"));
    if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        let dir = tempfile::tempdir().expect("native oracle directory");
        let path = dir.path().join("read-only-alias");
        carrick_test_support::executable::write_executable_mode(&path, &user_elf, 0o755);
        let native = std::process::Command::new(&path)
            .arg(shape)
            .output()
            .expect("run the native oracle");
        println!(
            "read-only alias {shape}: native status={} signal={:?} stdout={:?}",
            native.status,
            native.status.signal(),
            String::from_utf8_lossy(&native.stdout)
        );
        assert_eq!(
            (native.status.signal(), native.stdout.as_slice()),
            (Some(SIGSEGV), b"".as_slice()),
            "read-only alias {shape}: the native oracle did not terminate with SIGSEGV"
        );
    }
    let config = carrick_softcpu_aarch64_host::SoftSingleProcessConfig {
        elf_bytes: &user_elf,
        executable_path: "/read-only-alias",
        argv: vec![b"/read-only-alias".to_vec(), shape.as_bytes().to_vec()],
        envp: Vec::new(),
        rootfs_dir: None,
        upper_dir: None,
        workdir: None,
        el1_elf_override: Some(&el1_elf),
        max_syscalls: 4096,
        stdio: carrick_kernel::dispatch::StdioMode::Captured,
    };
    let run = run_production_soft_root(&config)
        .unwrap_or_else(|error| panic!("read-only alias {shape}: the carrier failed: {error}"));
    println!(
        "read-only alias {shape}: exit={} fault={:?} stdout={:?} stderr={:?} counted_enosys={:?}",
        run.exit_code,
        run.terminating_fault,
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
        run.counted_enosys
    );
    assert_eq!(
        run.exit_code,
        128 + SIGSEGV,
        "read-only alias {shape}: expected default SIGSEGV exit 139"
    );
    assert!(
        run.stdout.is_empty(),
        "read-only alias {shape}: expected empty stdout on default SIGSEGV, got {:?}",
        String::from_utf8_lossy(&run.stdout)
    );
    let fault = run
        .terminating_fault
        .expect("default SIGSEGV must record SoftFaultTermination");
    assert_eq!(fault.signum, SIGSEGV, "expected SIGSEGV");
    assert_eq!(
        fault.si_code, expected_si_code,
        "expected si_code {expected_si_code} for {shape}"
    );
    assert_eq!(
        fault.fault_addr, HINT,
        "expected fault_addr at high-VA hint for {shape}"
    );
}

/// #3305: an uncaught `SIGSEGV` on a downgraded shared host-alias page flows
/// through the production EL1 native signal owner and retires with default
/// `SIGSEGV` (`exit_code == 139`, `SEGV_ACCERR`).
#[test]
#[ignore = "requires production CARRICK_A64_ELF and the pinned arm64 musl rust-std target"]
fn soft_cpu_default_sigsegv_shared_downgrade_alias_terminates() {
    run_default_sigsegv_alias_fixture("shared-downgrade-default", 2);
}

/// #3305: an uncaught `SIGSEGV` on a `PROT_NONE` shared host-alias page
/// upgrades the stage-1 translation fault to `SEGV_ACCERR`, flows through the
/// production EL1 native signal owner, and retires with default `SIGSEGV`
/// (`exit_code == 139`, `SEGV_ACCERR`).
#[test]
#[ignore = "requires production CARRICK_A64_ELF and the pinned arm64 musl rust-std target"]
fn soft_cpu_default_sigsegv_shared_prot_none_alias_terminates_with_accerr() {
    run_default_sigsegv_alias_fixture("shared-prot-none-default", 2);
}

/// One #3299 witness per shared shape of `tests/fixtures/read_only_alias.rs`
/// (host aliases on the soft root). Its private high-hint shapes are served
/// by the ring's external reservation, which the soft carrier cannot back
/// yet (#3294); their rows land with that fix.
macro_rules! read_only_alias_witness {
    ($name:ident, $shape:literal, $before:literal, $doc:literal) => {
        #[doc = $doc]
        #[test]
        #[ignore = "requires production CARRICK_A64_ELF and the pinned arm64 musl rust-std target"]
        fn $name() {
            run_read_only_alias($shape, $before);
        }
    };
}
read_only_alias_witness!(
    soft_cpu_store_to_fresh_shared_read_only_alias_faults_accerr,
    "shared-read",
    0,
    "#3299: a fresh `MAP_SHARED|MAP_ANONYMOUS` `PROT_READ` page at a high hint (a host alias)."
);
read_only_alias_witness!(
    soft_cpu_store_after_shared_alias_downgrade_faults_accerr,
    "shared-downgrade",
    17,
    "#3299: a written shared anonymous alias page after `mprotect(PROT_READ)`."
);
read_only_alias_witness!(
    soft_cpu_store_to_shared_reservation_committed_read_only_faults_accerr,
    "shared-reserve-read",
    0,
    "#3299: a shared `PROT_NONE` reservation's head committed by `mprotect(PROT_READ)`."
);

/// Engine witness: CPython 3.12.16 runs through the production EL1 vectors and
/// trap path (`CARRICK_A64_ELF`) with fixture syscall replies against a pinned
/// `CARRICK_A64_PYTHON_ROOT` (`scripts/ci/fetch-arm64-python.sh`).
/// 523 of 545 syscalls (`brk`, `mmap`, `mprotect`, files, clocks, `futex`,
/// signals) are answered by `tests/fixtures/dynamic_root.rs`, not by the
/// production carrick-kernel / carrick-personality-linux dispatch.
#[test]
#[ignore = "requires CARRICK_A64_PYTHON_ROOT and CARRICK_A64_ELF"]
fn soft_cpu_runs_dynamic_cpython_through_el1_vectors_with_fixture_replies() {
    let root = std::env::var_os("CARRICK_A64_PYTHON_ROOT").expect("set CARRICK_A64_PYTHON_ROOT");
    let root = FixtureRoot::new(root.into());
    let executable = CPYTHON_EXECUTABLE;
    let python = read_pinned_cpython(&root);
    let program = carrick_mem::elf::ElfProgram::load(&python, 183, &|path| {
        assert_eq!(path, GLIBC_LOADER);
        Some(read_pinned_fixture(&root, path, CPYTHON_LOADER_SHA256))
    })
    .expect("plan CPython and its interpreter");
    let (mut cpu, mut memory) = stage_dynamic(
        &program,
        vec![
            executable.as_bytes().to_vec(),
            b"-c".to_vec(),
            b"import sys; print(sys.version.split()[0])".to_vec(),
        ],
        vec![b"HOME=/tmp".to_vec()],
    );
    let mut replies = DynamicRoot::new(root, executable);
    let result = run_dynamic_glibc(&mut cpu, &mut memory, &mut replies, 100_000_000);
    replies.report_ifuncs(&mut memory, &program);
    assert_eq!(result, Ok(0));
    assert_eq!(replies.stdout, b"3.12.16\n");
    println!(
        "guest stdout={:?} exit_group(0) fixture_answered={}",
        String::from_utf8_lossy(&replies.stdout),
        replies.answered
    );
}

/// Pinned `python:3.12-slim` arm64 CPython under `CARRICK_A64_PYTHON_ROOT`.
const CPYTHON_EXECUTABLE: &str = "/usr/local/bin/python3";
const CPYTHON_LOADER_SHA256: &str =
    "1b882eddacd494b060413a8aa4f0a4754ee3f84775e68cecbf8a86092b59cca6";

fn read_pinned_cpython(root: &FixtureRoot) -> Vec<u8> {
    read_pinned_fixture(
        root,
        "/.carrick-image-manifest.json",
        "c61cffc3bacb94ed026ff8b45d5114b7693dd0420baca0a1ace0e3d0ce9035fd",
    );
    read_pinned_fixture(
        root,
        "/usr/local/lib/libpython3.12.so.1.0",
        "b47ddc5feba01ab2d2af3384f9ff1f43d569fe9af183e848c948b8c055850279",
    );
    read_pinned_fixture(
        root,
        "/usr/lib/aarch64-linux-gnu/libc.so.6",
        "70fa4c4cf57eabeb96097cce47582d02379c4cd1de3db3e98ade4dd7089a1b13",
    );
    read_pinned_fixture(root, GLIBC_LOADER, CPYTHON_LOADER_SHA256);
    read_pinned_fixture(
        root,
        CPYTHON_EXECUTABLE,
        "36727872f3be3469d83c23705431d90ab2b408a0ba1e3008ba3d4dd337b7f481",
    )
}

/// Engine witness: the same pinned CPython 3.12.16 program as
/// `soft_cpu_runs_dynamic_cpython_through_el1_vectors_with_fixture_replies`,
/// with every `HVC #2` syscall answered by the production carrick-kernel /
/// carrick-personality-linux dispatch and none by the test fixture.
#[test]
#[ignore = "requires CARRICK_A64_PYTHON_ROOT and CARRICK_A64_ELF"]
fn soft_cpu_runs_dynamic_cpython_through_production_dispatch() {
    let _carrier_lock = lock_soft_carrier_test();
    let el1_elf = std::fs::read(std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF"))
        .expect("read the production EL1 ELF");
    let root_dir = std::path::PathBuf::from(
        std::env::var_os("CARRICK_A64_PYTHON_ROOT").expect("set CARRICK_A64_PYTHON_ROOT"),
    );
    let python = read_pinned_cpython(&FixtureRoot::new(root_dir.clone()));
    let config = carrick_softcpu_aarch64_host::SoftSingleProcessConfig {
        elf_bytes: &python,
        executable_path: CPYTHON_EXECUTABLE,
        argv: vec![
            CPYTHON_EXECUTABLE.as_bytes().to_vec(),
            b"-c".to_vec(),
            b"import sys; print(sys.version.split()[0])".to_vec(),
        ],
        envp: vec![b"HOME=/tmp".to_vec()],
        rootfs_dir: Some(&root_dir),
        upper_dir: None,
        workdir: None,
        el1_elf_override: Some(&el1_elf),
        max_syscalls: 4096,
        stdio: carrick_kernel::dispatch::StdioMode::Captured,
    };
    let started = std::time::Instant::now();
    let run = run_production_soft_root(&config)
        .expect("CPython must complete through production kernel dispatch");
    let elapsed = started.elapsed().as_secs_f64();
    let work = run.engine.vcpu().run_work();
    let routes = carrick_softcpu_aarch64_host::sample_el1_routes(&run.engine)
        .expect("sample EL1 route counters");
    println!(
        "cpython production dispatch: exit={} syscalls_dispatched={} census={:?} ring={routes:?} \
         elapsed={elapsed:.3}s retired_instructions={} executed_blocks={} \
         decoded_blocks={} dispatches={} instr/s={:.0} blocks/s={:.0}",
        run.exit_code,
        run.syscalls_dispatched,
        run.reply_census,
        work.retired_instructions,
        work.executed_blocks,
        work.decoded_blocks,
        work.dispatches,
        work.retired_instructions as f64 / elapsed,
        work.executed_blocks as f64 / elapsed,
    );
    println!(
        "cpython code residency: {:?} decoded/executed={:.4}%",
        run.engine.vcpu().code_residency(),
        100.0 * work.decoded_blocks as f64 / work.executed_blocks.max(1) as f64,
    );
    for (nr, name, count) in &run.counted_enosys {
        println!("cpython counted ENOSYS: nr={nr} name={name} count={count}");
    }
    assert_eq!(run.terminating_fault, None);
    assert_eq!(
        (run.exit_code, run.stdout.as_slice(), run.stderr.as_slice()),
        (0, b"3.12.16\n".as_slice(), b"".as_slice())
    );
    assert_production_replies(&run.reply_census, run.syscalls_dispatched, 400);
    assert_counted_enosys(
        &run.counted_enosys,
        CPYTHON_COUNTED_ENOSYS,
        "CPython startup",
    );
}

/// #4151: real CPython 3.12 `_xxinterpchannels` cross-thread send/recv with
/// `time.sleep` (`clock_gettime(CLOCK_MONOTONIC)` + ring-served
/// `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, ...)` while the main thread
/// parks on a futex waiting for the worker). On `origin/main` this hung every
/// time because Soft A64 zeroed `CNTVCT_EL0` at VM boot.
#[test]
#[ignore = "requires CARRICK_A64_PYTHON_ROOT and CARRICK_A64_ELF"]
fn soft_cpu_runs_cpython_xxinterpchannels_thread_sleep() {
    let _carrier_lock = lock_soft_carrier_test();
    let el1_elf = std::fs::read(std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF"))
        .expect("read the production EL1 ELF");
    let root_dir = std::path::PathBuf::from(
        std::env::var_os("CARRICK_A64_PYTHON_ROOT").expect("set CARRICK_A64_PYTHON_ROOT"),
    );
    let python = read_pinned_cpython(&FixtureRoot::new(root_dir.clone()));
    let script = concat!(
        "import _xxinterpchannels as ch, threading, time\n",
        "cid = ch.create()\n",
        "def worker():\n",
        "    time.sleep(0.02)\n",
        "    ch.send(cid, 'ok')\n",
        "t = threading.Thread(target=worker)\n",
        "t.start()\n",
        "t.join()\n",
        "val = ch.recv(cid)\n",
        "ch.destroy(cid)\n",
        "print(val)\n",
    );
    let config = carrick_softcpu_aarch64_host::SoftSingleProcessConfig {
        elf_bytes: &python,
        executable_path: CPYTHON_EXECUTABLE,
        argv: vec![
            CPYTHON_EXECUTABLE.as_bytes().to_vec(),
            b"-c".to_vec(),
            script.as_bytes().to_vec(),
        ],
        envp: vec![b"HOME=/tmp".to_vec()],
        rootfs_dir: Some(&root_dir),
        upper_dir: None,
        workdir: None,
        el1_elf_override: Some(&el1_elf),
        max_syscalls: 8192,
        stdio: carrick_kernel::dispatch::StdioMode::Captured,
    };
    let started = std::time::Instant::now();
    let run = run_production_soft_root(&config)
        .expect("CPython _xxinterpchannels thread sleep must complete through production dispatch");
    let elapsed = started.elapsed();
    assert_eq!(run.terminating_fault, None);
    assert_eq!(
        (run.exit_code, run.stdout.as_slice(), run.stderr.as_slice()),
        (0, b"ok\n".as_slice(), b"".as_slice()),
        "cpython _xxinterpchannels thread sleep failed after {elapsed:?}"
    );
    assert!(
        elapsed >= std::time::Duration::from_millis(20),
        "cpython thread sleep completed too early: {elapsed:?}"
    );
}

/// Row witness (#1906): the pip parity row's commands, found the way
/// `carrick debug soft-run` finds them (`rootfs_command`: the row's `PATH`,
/// symlinks resolved inside the pinned `CARRICK_A64_PYTHON_ROOT`, and a `#!`
/// line), with the row's interpreter run on the soft CPU through the
/// production EL1 image and the production kernel dispatch.
///
/// `pip --version` must resolve to the image's CPython running pip's script;
/// running it whole is out of this job's budget at the soft CPU's current
/// rate, so the run is the row's `python` command, `python --version`
/// (`/usr/local/bin/python` -> `python3` -> `python3.12`).
#[test]
#[ignore = "requires CARRICK_A64_PYTHON_ROOT and CARRICK_A64_ELF"]
fn soft_run_resolves_the_pip_row_and_runs_its_python_through_production_dispatch() {
    use carrick_softcpu_aarch64_host::rootfs_command::{env_path, resolve_command};

    let _carrier_lock = lock_soft_carrier_test();
    let el1_elf = std::fs::read(std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF"))
        .expect("read the production EL1 ELF");
    let root_dir = std::path::PathBuf::from(
        std::env::var_os("CARRICK_A64_PYTHON_ROOT").expect("set CARRICK_A64_PYTHON_ROOT"),
    );
    read_pinned_cpython(&FixtureRoot::new(root_dir.clone()));
    // The python image's PATH (its config's `Env`), as the row runs it.
    let env = [
        "PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
        "HOME=/root".to_owned(),
    ];
    let words = |words: &[&str]| words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();

    let pip = resolve_command(&root_dir, &words(&["pip", "--version"]), env_path(&env))
        .expect("pip --version resolves inside the python rootfs");
    assert!(
        pip.executable.starts_with("/usr/local/bin/python3"),
        "pip's #! names the image's CPython: {pip:?}"
    );
    assert_eq!(
        pip.argv[pip.argv.len() - 2..],
        words(&["/usr/local/bin/pip", "--version"]),
        "the script and its arguments follow the interpreter: {pip:?}"
    );

    let python = resolve_command(&root_dir, &words(&["python", "--version"]), env_path(&env))
        .expect("python --version resolves inside the python rootfs");
    assert_eq!(python.executable, "/usr/local/bin/python3.12", "{python:?}");
    assert_eq!(python.argv, words(&["python", "--version"]));
    let elf_bytes =
        std::fs::read(python.host_executable(&root_dir)).expect("read the resolved CPython");
    let config = carrick_softcpu_aarch64_host::SoftSingleProcessConfig {
        elf_bytes: &elf_bytes,
        executable_path: &python.executable,
        argv: python.argv.iter().map(|a| a.as_bytes().to_vec()).collect(),
        envp: env.iter().map(|e| e.as_bytes().to_vec()).collect(),
        rootfs_dir: Some(&root_dir),
        upper_dir: None,
        workdir: None,
        el1_elf_override: Some(&el1_elf),
        max_syscalls: 4096,
        stdio: carrick_kernel::dispatch::StdioMode::Captured,
    };
    let run = run_production_soft_root(&config)
        .expect("python --version must complete through production kernel dispatch");
    println!(
        "soft-run pip row: python --version exit={} syscalls_dispatched={} census={:?} \
         counted_enosys={:?} stdout={:?} stderr={:?}",
        run.exit_code,
        run.syscalls_dispatched,
        run.reply_census,
        run.counted_enosys,
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
    assert_eq!(run.terminating_fault, None);
    assert_eq!(
        (run.exit_code, run.stdout.as_slice(), run.stderr.as_slice()),
        (0, b"Python 3.12.16\n".as_slice(), b"".as_slice())
    );
    assert_production_replies(&run.reply_census, run.syscalls_dispatched, 10);
}

/// Counted `ENOSYS` the production-dispatch CPython startup still owes, each
/// with the issue that retires it (decrease-only; see `assert_counted_enosys`).
const CPYTHON_COUNTED_ENOSYS: &[(u64, u64)] = &[
    // The SIGINT handler install is served: the soft root's MM is admitted,
    // so its owner can deliver a caught signal (#2814).
    // rseq: accepted counted refusal (#1906).
    (293, 1),
];

fn stage_dynamic(
    program: &carrick_mem::elf::ElfProgram<'_>,
    argv: Vec<Vec<u8>>,
    envp: Vec<Vec<u8>>,
) -> (CpuState, Pages) {
    use carrick_mem::{
        elf::LoadPlan,
        linux_abi::{
            LINUX_AT_BASE, LINUX_AT_ENTRY, LINUX_AT_EXECFN, LINUX_AT_HWCAP, LINUX_AT_HWCAP2,
            LINUX_AT_PAGESZ, LINUX_AT_PHDR, LINUX_AT_PHENT, LINUX_AT_PHNUM, LINUX_AT_RANDOM,
            LINUX_AT_SECURE,
        },
        memory::{
            LINUX_STACK_SIZE, build_linux_initial_stack, linux_auxv_from_load_plan_with_vdso,
        },
    };
    use carrick_softcpu_aarch64::GUEST_CPU_PROFILE;

    let el1 = std::fs::read(std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF"))
        .expect("read the production EL1 ELF");
    let interpreter = program.interpreter.as_ref().expect("dynamic fixture");
    let (mut cpu, mut memory) = enter_carrier(&el1, program.entry());

    fn map_plan(memory: &mut Pages, plan: &LoadPlan, bytes: &[u8]) {
        for segment in &plan.segments {
            let start = segment.virtual_address;
            let end = start + segment.memory_size;
            for page in (start & !(PAGE - 1)..end).step_by(PAGE as usize) {
                memory.map_zero(page);
            }
            let offset = segment.file_offset as usize;
            memory.load(start, &bytes[offset..offset + segment.file_size as usize]);
        }
    }
    map_plan(&mut memory, &program.executable, program.executable_bytes);
    map_plan(&mut memory, &interpreter.plan, &interpreter.bytes);

    let mut auxv =
        linux_auxv_from_load_plan_with_vdso(&program.executable, program.interpreter_base(), false);
    for entry in &mut auxv {
        match entry.a_type {
            LINUX_AT_HWCAP => entry.a_val = GUEST_CPU_PROFILE.hwcap().bits(),
            LINUX_AT_HWCAP2 => entry.a_val = GUEST_CPU_PROFILE.hwcap2().bits(),
            _ => {}
        }
    }
    let expected_argc = argv.len() as u64;
    let expected_argv0 = argv[0].clone();
    let (stack, sp, _) =
        build_linux_initial_stack(argv, envp, &auxv, None, LINUX_STACK_TOP, LINUX_STACK_SIZE)
            .unwrap();
    let (offset, bytes) = stack.shared_initialized_bytes();
    for page in (stack.start..LINUX_STACK_TOP).step_by(PAGE as usize) {
        memory.map_zero(page);
    }
    memory.load(stack.start + offset, &bytes);
    cpu.sp_el0 = StackPointer(sp);
    let (argc, argv0, auxv) = read_initial_stack_auxv(&mut memory, sp);
    assert_eq!(argc, expected_argc);
    assert_eq!(argv0, expected_argv0);
    let aux = |key| auxv.iter().find(|(tag, _)| *tag == key).unwrap().1;
    assert_eq!(
        aux(LINUX_AT_PHDR),
        program.executable.program_header_address.unwrap()
    );
    assert_eq!(
        aux(LINUX_AT_PHENT),
        u64::from(program.executable.program_header_entry_size)
    );
    assert_eq!(
        aux(LINUX_AT_PHNUM),
        u64::from(program.executable.program_header_count)
    );
    assert_eq!(aux(LINUX_AT_ENTRY), program.executable.entry);
    assert_eq!(aux(LINUX_AT_BASE), interpreter.plan.load_bias);
    assert_eq!(aux(LINUX_AT_PAGESZ), PAGE);
    assert_eq!(aux(LINUX_AT_SECURE), 0);
    assert_eq!(aux(LINUX_AT_HWCAP), GUEST_CPU_PROFILE.hwcap().bits());
    assert_eq!(aux(LINUX_AT_HWCAP2), GUEST_CPU_PROFILE.hwcap2().bits());
    assert_eq!(
        read_cstr(&mut memory, aux(LINUX_AT_EXECFN), 128),
        expected_argv0
    );
    memory
        .read(VirtualAddress(aux(LINUX_AT_RANDOM)), &mut [0; 16])
        .unwrap();
    println!(
        "auxv HWCAP={:#x} HWCAP2={:#x}",
        aux(LINUX_AT_HWCAP),
        aux(LINUX_AT_HWCAP2)
    );

    admit_root_task_with_stdio(&mut memory);
    (cpu, memory)
}

fn assert_glibc_jump_slots(
    program: &carrick_mem::elf::ElfProgram<'_>,
    memory: &mut Pages,
    replies: &DynamicRoot,
    compiler: &str,
) {
    use goblin::elf::reloc::R_AARCH64_JUMP_SLOT;

    let elf = goblin::elf::Elf::parse(program.executable_bytes).unwrap();
    for name in ["memcpy", "strlen", "memset"] {
        let slot = elf
            .pltrelocs
            .iter()
            .find(|rel| {
                rel.r_type == R_AARCH64_JUMP_SLOT
                    && elf
                        .dynsyms
                        .get(rel.r_sym)
                        .and_then(|sym| elf.dynstrtab.get_at(sym.st_name))
                        == Some(name)
            })
            .unwrap_or_else(|| {
                panic!("missing {name} R_AARCH64_JUMP_SLOT in fixture built with {compiler}")
            });
        let target = read_u64(memory, program.executable.load_bias + slot.r_offset);
        let Some((path, _)) = replies.image_at(target) else {
            panic!("unresolved {name}: {target:#x}");
        };
        assert!(
            path.ends_with("libc.so.6"),
            "unexpected {name} target {target:#x} in {}",
            path.display()
        );
    }
}

fn run_dynamic_glibc(
    cpu: &mut CpuState,
    memory: &mut Pages,
    replies: &mut DynamicRoot,
    budget: u64,
) -> Result<u64, String> {
    use carrick_mem::linux_abi::syscall::lookup_aarch64;
    let mut runner = TracingRunner::new().unwrap();
    let mut blocks = 0;
    let mut work = RunWork::default();
    let mut undefined = 0;
    let mut traced = 0;
    let mut counts = BTreeMap::<u64, u64>::new();
    let mut forwarded = BTreeMap::<u64, u64>::new();
    let mut monitor = ExclusiveMonitor::default();
    let started = std::time::Instant::now();
    let result = loop {
        let report = run(
            cpu,
            &mut monitor,
            memory,
            &mut runner,
            BlockLimits::default(),
            budget - blocks,
        );
        blocks += report.blocks;
        work.retired_instructions += report.work.retired_instructions;
        work.dispatches += report.work.dispatches;
        work.executed_blocks += report.work.executed_blocks;
        work.decoded_blocks += report.work.decoded_blocks;
        work.emitted_blocks += report.work.emitted_blocks;
        work.stage1_walks += report.work.stage1_walks;
        work.memory_exits += report.work.memory_exits;
        undefined += report.undefined_el0_deliveries;
        runner.finish_pending();
        for svc in &runner.syscalls[traced..] {
            let name = lookup_aarch64(svc.nr).map_or("unknown", |call| call.name);
            println!(
                "  svc {} {name} @ {:#x} args={:x?} ret={:?}",
                svc.nr, svc.pc, svc.args, svc.ret
            );
            *counts.entry(svc.nr).or_default() += 1;
            if name == "close" && svc.ret == Some(0) {
                replies.retire_ring_close(svc.args[0]);
            }
        }
        traced = runner.syscalls.len();
        println!(
            "  {report}; ESR={:#x} ELR={:#x} FAR={:#x}",
            cpu.el1.esr.0, cpu.el1.elr.0, cpu.el1.far.0
        );
        if let Some(El0Fault { pc, esr, far }) = runner.first_el0_fault {
            // The diagnostic image has identity-mapped guest code.
            let mut bytes = [0; 4];
            let word = memory
                .read(VirtualAddress(pc), &mut bytes)
                .ok()
                .map(|()| u32::from_le_bytes(bytes));
            break Err(format!(
                "EL0 sync fault image={:?} ELR={pc:#x} ESR={esr:#x} FAR={far:#x} word={word:08x?}: {report}",
                replies.image_at(pc)
            ));
        }
        if report.undefined_el0_deliveries != 0 {
            break Err(format!(
                "EL0 undefined delivery without a traced vector: {report}"
            ));
        }
        let Stop::Event {
            event: Event::ProviderExit(exit),
            ..
        } = report.stop
        else {
            break Err(format!(
                "EL1 boot probe stopped at PC={:#x} image={:?}: {report}",
                report.pc.0,
                replies.image_at(report.pc.0)
            ));
        };
        if exit.immediate.value() != 2 {
            break Err(format!("unexpected provider exit: {report}"));
        }
        let mb = LINUX_SYSCALL_MAILBOX_BASE;
        let state = read_u32(memory, mb + offset_of!(Aarch64SyscallMailbox, state) as u64);
        let kind = read_u32(
            memory,
            mb + offset_of!(Aarch64SyscallMailbox, trap_kind) as u64,
        );
        let nr = read_u64(
            memory,
            mb + offset_of!(Aarch64SyscallMailbox, native_nr) as u64,
        );
        let args = core::array::from_fn(|i| {
            read_u64(
                memory,
                mb + offset_of!(Aarch64SyscallMailbox, args) as u64 + 8 * i as u64,
            )
        });
        println!("  mailbox state={state} kind={kind} nr={nr} args={args:x?}");
        let Some(svc) = runner.syscalls.last() else {
            break Err(format!("mailbox without an EL0 SVC: {report}"));
        };
        if (state, kind, nr, args) != (1, 1, svc.nr, svc.args) || svc.ret.is_some() {
            break Err(format!("unexpected mailbox for EL0 SVC {svc:?}: {report}"));
        }
        let name = lookup_aarch64(nr).map_or("unknown", |call| call.name);
        *forwarded.entry(nr).or_default() += 1;
        // exit_group is terminal: the mailbox request supplies its status.
        if name == "exit_group" {
            replies.count_terminal_exit();
            break Ok(args[0]);
        }
        match replies.reply(memory, name, args) {
            Ok(value) => {
                println!("    synthetic {nr} {name} -> {value} ({value:#x})");
                complete_mailbox_syscall(memory, value);
            }
            Err(error) => break Err(format!("{error}, nr={nr} PC={:#x}", svc.pc)),
        }
    };
    let elapsed = started.elapsed().as_secs_f64();
    replies.report_opens();
    println!("engine work={work:?}");
    for (nr, count) in &counts {
        let name = lookup_aarch64(*nr).map_or("unknown", |call| call.name);
        let mailbox = forwarded.get(nr).copied().unwrap_or(0);
        println!("syscall {nr:3} {name:16} total={count:3} mailbox={mailbox:3}");
    }
    println!(
        "dynamic result={result:?} blocks={blocks} retired={} undefined={} syscalls={} elapsed={elapsed:.6}s blocks/s={:.0} instr/s={:.0}",
        work.retired_instructions,
        undefined,
        counts.values().sum::<u64>(),
        blocks as f64 / elapsed,
        work.retired_instructions as f64 / elapsed
    );
    println!(
        "guest stdout={:?}",
        String::from_utf8_lossy(&replies.stdout)
    );
    result
}

#[test]
fn pages_forwards_code_cache_domain_and_nx_fetch_to_soft_memory() {
    let mut pages = Pages::default();
    assert_eq!(
        pages.code_cache_domain(),
        pages.memory.stage2().code_cache_domain()
    );
    assert!(pages.code_cache_domain().is_some());
    let base = 0x0040_0000u64;
    pages.map_zero(base);
    pages
        .memory
        .stage2_mut()
        .protect_stage2(
            base,
            PAGE,
            carrick_hal::MemPerms {
                read: true,
                write: true,
                exec: false,
            },
        )
        .expect("protect NX");
    let mut buf = [0u8; 4];
    assert!(pages.fetch(VirtualAddress(base), &mut buf).is_err());
}

/// Production-entry witness for #3627 (diagnosed in #3535): `sched_getaffinity`
/// (aarch64 nr 123) must be served in-ring on the soft A64 carrier instead of
/// returning counted ENOSYS, so CPython's `os.sched_getaffinity(0)` (called by
/// `regrtest`'s `display_header`) succeeds and reports the carrier's single CPU.
#[test]
#[ignore = "requires CARRICK_A64_PYTHON_ROOT and CARRICK_A64_ELF"]
fn soft_cpu_cpython_sched_getaffinity_succeeds_through_production_dispatch() {
    let _carrier_lock = lock_soft_carrier_test();
    let el1_elf = std::fs::read(std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF"))
        .expect("read the production EL1 ELF");
    let root_dir = std::path::PathBuf::from(
        std::env::var_os("CARRICK_A64_PYTHON_ROOT").expect("set CARRICK_A64_PYTHON_ROOT"),
    );
    let python = read_pinned_cpython(&FixtureRoot::new(root_dir.clone()));
    let config = carrick_softcpu_aarch64_host::SoftSingleProcessConfig {
        elf_bytes: &python,
        executable_path: CPYTHON_EXECUTABLE,
        argv: vec![
            CPYTHON_EXECUTABLE.as_bytes().to_vec(),
            b"-c".to_vec(),
            b"import os; print(sorted(os.sched_getaffinity(0)))".to_vec(),
        ],
        envp: vec![b"HOME=/tmp".to_vec()],
        rootfs_dir: Some(&root_dir),
        upper_dir: None,
        workdir: None,
        el1_elf_override: Some(&el1_elf),
        max_syscalls: 4096,
        stdio: carrick_kernel::dispatch::StdioMode::Captured,
    };
    let run = run_production_soft_root(&config)
        .expect("CPython os.sched_getaffinity(0) must complete through production dispatch");
    assert_eq!(run.terminating_fault, None);
    assert_eq!(
        (run.exit_code, run.stdout.as_slice(), run.stderr.as_slice()),
        (0, b"[0]\n".as_slice(), b"".as_slice()),
        "stdout={:?} stderr={:?} counted_enosys={:?}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
        run.counted_enosys,
    );
    assert!(
        !run.counted_enosys.iter().any(|&(nr, _, _)| nr == 123),
        "sched_getaffinity (123) must not be answered with ENOSYS: {:?}",
        run.counted_enosys
    );
}
