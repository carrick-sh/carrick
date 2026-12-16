//! Production soft-AArch64 witnesses for #3294: private anonymous mappings
//! placed at high guest VAs (>= 1 TiB) on the soft root through the production
//! `SoftAarch64Vmm`, `Aarch64Engine`, `SyscallDispatcher`, `ReservationRoot`,
//! stage-1 translation fault -> `resolve_host_first_touch_with_owner_wait` ->
//! retry path, and `SoftStage2` backing.

mod common;

use std::ptr::null_mut;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{Arc, Mutex};

use carrick_aarch64::mailbox::{
    AARCH64_SYSCALL_MAILBOX_SIZE, Aarch64SyscallMailbox, MailboxState, MailboxTrapKind,
};
use carrick_hal::GuestVmBackend as _;
use carrick_mem::memory::{LINUX_EL1_VECTORS_BASE, LINUX_SYSCALL_MAILBOX_BASE};
use carrick_softcpu_aarch64::dispatch::{ExecuteBlock, SpawnExecutor};
use carrick_softcpu_aarch64::state::{CpuState, ExceptionLevel, RegisterValue};
use carrick_softcpu_aarch64::translate::{Terminator, TranslatedBlock};
use carrick_softcpu_aarch64::{Gpr, Hint, Instruction, OperandRegister};
use carrick_softcpu_aarch64_host::{SoftProcessRun, SoftSingleProcessConfig};

static SOFT_CARRIER_TEST_LOCK: Mutex<()> = Mutex::new(());

fn lock_soft_carrier_test() -> std::sync::MutexGuard<'static, ()> {
    SOFT_CARRIER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

const CODE_VA: u64 = 0x40_0000;
const DATA_VA: u64 = 0x40_2000;

const NR_PIPE2: u64 = 59;
const NR_READ: u64 = 63;
const NR_WRITE: u64 = 64;
const NR_EXIT_GROUP: u64 = 94;
const NR_MUNMAP: u64 = 215;
const NR_MREMAP: u64 = 216;
const NR_MMAP: u64 = 222;
const NR_MPROTECT: u64 = 226;
const NR_MADVISE: u64 = 233;

const PROT_NONE: u64 = 0;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_RW: u64 = PROT_READ | PROT_WRITE;

const MAP_PRIVATE: u64 = 0x02;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MADV_DONTNEED: u64 = 4;
const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;
const MREMAP_DONTUNMAP: u64 = 4;

const A64_NOP: u32 = 0xd503_201f;
const A64_SVC_0: u32 = 0xd400_0001;
const A64_HVC_2: u32 = 0xd400_0042;
const A64_ERET: u32 = 0xd69f_03e0;
const A64_STR_X2_X1: u32 = 0xf900_0022; // str x2, [x1]
const A64_LDR_X3_X1: u32 = 0xf940_0023; // ldr x3, [x1]

fn rx(cpu: &CpuState, idx: u8) -> u64 {
    Gpr::new(idx)
        .map(|gpr| cpu.read_operand(OperandRegister::Gpr(gpr)).0)
        .unwrap_or(0)
}

fn wx(cpu: &mut CpuState, idx: u8, val: u64) {
    if let Some(gpr) = Gpr::new(idx) {
        cpu.write_operand(OperandRegister::Gpr(gpr), RegisterValue(val));
    }
}

#[derive(Clone, Copy)]
enum GuestOp {
    Syscall {
        nr: u64,
        args: [u64; 6],
        expect: Option<u64>,
        save_slot: Option<usize>,
    },
    /// Store `val` at `va` using a real guest `str x2, [x1]` instruction
    /// (exercises stage-1 translation, EL0 first-touch fault, and stage-2 write).
    Store { va: u64, val: u64 },
    /// Load from `va` using a real guest `ldr x3, [x1]` instruction and assert
    /// the loaded 64-bit word equals `expect`.
    Load { va: u64, expect: u64 },
    /// Load from `saved[slot] + offset` and assert it equals `expect`.
    LoadSaved {
        slot: usize,
        offset: u64,
        expect: u64,
    },
    /// Call `mremap(src, old_len, new_len, flags, saved[dst_slot])` and assert
    /// return equals `saved[dst_slot]`.
    MremapFixedToSaved {
        src: u64,
        old_len: u64,
        new_len: u64,
        flags: u64,
        dst_slot: usize,
    },
    /// `write(pipe_w_from_data_va, buf, len)` where `pipe_w` is `u32` at `DATA_VA + 4`.
    WritePipe { buf: u64, len: u64, expect: u64 },
    /// `read(pipe_r_from_data_va, buf, len)` where `pipe_r` is `u32` at `DATA_VA`.
    ReadPipe { buf: u64, len: u64, expect: u64 },
}

fn op_word(op: GuestOp) -> u32 {
    match op {
        GuestOp::Syscall { .. }
        | GuestOp::MremapFixedToSaved { .. }
        | GuestOp::WritePipe { .. }
        | GuestOp::ReadPipe { .. } => A64_SVC_0,
        GuestOp::Store { .. } => A64_STR_X2_X1,
        GuestOp::Load { .. } | GuestOp::LoadSaved { .. } => A64_LDR_X3_X1,
    }
}

struct StepExecutor {
    mailbox: Arc<AtomicPtr<Aarch64SyscallMailbox>>,
    data_page: Arc<AtomicPtr<u8>>,
    ops: Vec<GuestOp>,
    saved: [u64; 4],
    next_seq: u64,
    pending_check: Option<PendingCheck>,
    last_step_index: Option<usize>,
}

#[derive(Clone, Copy)]
enum PendingCheck {
    SyscallRet(u64),
    SyscallRetSaved(usize),
    SaveRetSlot(usize),
    LoadWord(u64),
}

struct StepSpawner {
    mailbox: Arc<AtomicPtr<Aarch64SyscallMailbox>>,
    data_page: Arc<AtomicPtr<u8>>,
    ops: Vec<GuestOp>,
}

impl StepExecutor {
    fn set_call(cpu: &mut CpuState, nr: u64, args: [u64; 6]) {
        wx(cpu, 8, nr);
        for (idx, val) in args.into_iter().enumerate() {
            wx(cpu, idx as u8, val);
        }
    }

    fn publish_mailbox_request(&mut self, cpu: &CpuState) -> Result<(), String> {
        let ptr = self.mailbox.load(Ordering::Acquire);
        if ptr.is_null() {
            return Err("mailbox pointer was not bound".to_owned());
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        // SAFETY: `ptr` points to the stage-2 `Aarch64SyscallMailbox` slot.
        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*ptr).sequence), seq);
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*ptr).trap_kind),
                MailboxTrapKind::Syscall.raw(),
            );
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*ptr).native_nr), rx(cpu, 8));
            core::ptr::write_volatile(
                &raw mut (*ptr).args,
                [
                    rx(cpu, 0),
                    rx(cpu, 1),
                    rx(cpu, 2),
                    rx(cpu, 3),
                    rx(cpu, 4),
                    rx(cpu, 5),
                ],
            );
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*ptr).resume_pc), cpu.el1.elr.0);
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*ptr).spsr), cpu.el1.spsr.0);
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*ptr).fp), rx(cpu, 29));
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*ptr).lr), rx(cpu, 30));
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*ptr).sp), cpu.sp_el0.0);
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*ptr).esr), cpu.el1.esr.0);
            (*ptr)
                .state
                .store(MailboxState::RequestReady.raw(), Ordering::Release);
        }
        Ok(())
    }

    fn consume_mailbox_response(&self, cpu: &mut CpuState) -> Result<(), String> {
        let ptr = self.mailbox.load(Ordering::Acquire);
        if ptr.is_null() {
            return Err("mailbox pointer was not bound on ERET".to_owned());
        }
        // SAFETY: `ptr` points to the stage-2 `Aarch64SyscallMailbox` slot.
        unsafe {
            let state = (*ptr).state.load(Ordering::Acquire);
            if state == MailboxState::Idle.raw() {
                return Ok(());
            }
            if state != MailboxState::ResponseReady.raw() {
                return Err(format!("expected ResponseReady (2) on ERET, got {state}"));
            }
            let retval = core::ptr::read_volatile(core::ptr::addr_of!((*ptr).return_value));
            wx(cpu, 0, retval);
            (*ptr)
                .state
                .store(MailboxState::Idle.raw(), Ordering::Release);
        }
        Ok(())
    }

    fn read_pipe_fd(&self, byte_off: usize) -> Result<u64, String> {
        let ptr = self.data_page.load(Ordering::Acquire);
        if ptr.is_null() {
            return Err("data_page pointer not bound".to_owned());
        }
        // SAFETY: `ptr` points to the 4 KiB stage-2 `DATA_VA` page.
        let fd = unsafe { core::ptr::read_unaligned(ptr.add(byte_off).cast::<u32>()) };
        Ok(u64::from(fd))
    }

    fn step_user_pc(&mut self, cpu: &mut CpuState) -> Result<(), String> {
        let step_index = ((cpu.pc.0 - CODE_VA) / 4) as usize;
        // Note: if an instruction faulted and retried at the same PC, we only
        // run `pending_check` once we advance to the next step; if we are
        // retrying the same instruction, re-load its registers cleanly.
        if let Some(check) = self.pending_check.take() {
            match check {
                PendingCheck::SyscallRet(expected) => {
                    let got = rx(cpu, 0);
                    if got != expected {
                        return Err(format!(
                            "step {step_index}: syscall returned {got:#x} (signed {}), expected {expected:#x}",
                            got as i64
                        ));
                    }
                }
                PendingCheck::SyscallRetSaved(slot) => {
                    let got = rx(cpu, 0);
                    let expected = self.saved[slot];
                    if got != expected {
                        return Err(format!(
                            "step {step_index}: syscall returned {got:#x} (signed {}), expected saved[{slot}]={expected:#x}",
                            got as i64
                        ));
                    }
                }
                PendingCheck::LoadWord(expected) => {
                    let got = rx(cpu, 3);
                    if got != expected {
                        return Err(format!(
                            "step {step_index}: guest load got {got:#x}, expected {expected:#x}"
                        ));
                    }
                }
                PendingCheck::SaveRetSlot(slot) => {
                    let got = rx(cpu, 0);
                    if (got as i64) < 0 {
                        return Err(format!(
                            "step {step_index}: syscall returned error {}",
                            got as i64
                        ));
                    }
                    self.saved[slot] = got;
                }
            }
        }

        let Some(&op) = self.ops.get(step_index) else {
            return Err(format!(
                "unexpected user PC {:#x} (step {step_index})",
                cpu.pc.0
            ));
        };
        match op {
            GuestOp::Syscall {
                nr,
                args,
                expect,
                save_slot,
            } => {
                Self::set_call(cpu, nr, args);
                if let Some(expected) = expect {
                    self.pending_check = Some(PendingCheck::SyscallRet(expected));
                } else if let Some(slot) = save_slot {
                    self.pending_check = Some(PendingCheck::SaveRetSlot(slot));
                }
            }
            GuestOp::Store { va, val } => {
                wx(cpu, 1, va);
                wx(cpu, 2, val);
            }
            GuestOp::Load { va, expect } => {
                wx(cpu, 1, va);
                self.pending_check = Some(PendingCheck::LoadWord(expect));
            }
            GuestOp::LoadSaved {
                slot,
                offset,
                expect,
            } => {
                wx(cpu, 1, self.saved[slot] + offset);
                self.pending_check = Some(PendingCheck::LoadWord(expect));
            }
            GuestOp::MremapFixedToSaved {
                src,
                old_len,
                new_len,
                flags,
                dst_slot,
            } => {
                Self::set_call(
                    cpu,
                    NR_MREMAP,
                    [src, old_len, new_len, flags, self.saved[dst_slot], 0],
                );
                self.pending_check = Some(PendingCheck::SyscallRetSaved(dst_slot));
            }
            GuestOp::WritePipe { buf, len, expect } => {
                let fd = self.read_pipe_fd(4)?;
                Self::set_call(cpu, NR_WRITE, [fd, buf, len, 0, 0, 0]);
                self.pending_check = Some(PendingCheck::SyscallRet(expect));
            }
            GuestOp::ReadPipe { buf, len, expect } => {
                let fd = self.read_pipe_fd(0)?;
                Self::set_call(cpu, NR_READ, [fd, buf, len, 0, 0, 0]);
                self.pending_check = Some(PendingCheck::SyscallRet(expect));
            }
        }
        Ok(())
    }
}

impl ExecuteBlock for StepExecutor {
    type Error = String;
    type Code = ();

    fn prepare(&mut self, _block: &TranslatedBlock) -> Result<(), Self::Error> {
        Ok(())
    }

    fn execute(
        &mut self,
        block: &TranslatedBlock,
        _code: &(),
        cpu: &mut CpuState,
    ) -> Result<usize, Self::Error> {
        if cpu.pstate.el == ExceptionLevel::El0 && (CODE_VA..CODE_VA + 0x1000).contains(&cpu.pc.0) {
            // If a Load/Store faulted on its first attempt, `pending_check` was
            // already armed for that same step; only advance the check when the
            // PC actually moved past the previous instruction.
            // To handle retries cleanly, `step_user_pc` only runs when
            // `cpu.pc.0` is entered; if `Load` faults and retries at the same
            // PC, `x3` was not updated yet, so we must NOT check `LoadWord`
            // until the NEXT PC!
            // Because `step_user_pc` runs at the start of every instruction, a
            // retry of `Load` at `step_index` would see `pending_check = Some(LoadWord)`
            // BEFORE `ldr x3, [x1]` succeeded. Track `last_pc` to distinguish
            // retry from advance!
            self.step_user_pc_checked(cpu)?;
        } else if cpu.pstate.el == ExceptionLevel::El1 {
            if cpu.pc.0 == LINUX_EL1_VECTORS_BASE + 0x400 {
                if carrick_hal::aarch64::is_aarch64_svc_exception(cpu.el1.esr.0) {
                    self.publish_mailbox_request(cpu)?;
                }
            } else if cpu.pc.0 == LINUX_EL1_VECTORS_BASE + 0x404 {
                self.consume_mailbox_response(cpu)?;
            }
        }

        for ins in block.guest().instructions() {
            match ins.instruction() {
                Instruction::Hint(Hint::Nop) | Instruction::Barrier(_) => {}
                _ if ins.class().terminates() => {}
                other => {
                    return Err(format!(
                        "unexpected non-terminating instruction {other:?} at PC={:#x}",
                        ins.pc().0
                    ));
                }
            }
        }

        match block.terminator() {
            Terminator::Handler(idx) | Terminator::Jump(idx) | Terminator::Fallthrough(idx) => {
                Ok(idx)
            }
            Terminator::Conditional { .. } => Err(format!(
                "unexpected conditional terminator at PC={:#x}",
                cpu.pc.0
            )),
        }
    }
}

impl StepExecutor {
    fn step_user_pc_checked(&mut self, cpu: &mut CpuState) -> Result<(), String> {
        let step_index = ((cpu.pc.0 - CODE_VA) / 4) as usize;
        if self.last_step_index == Some(step_index) {
            // Fault retry at the exact same PC: re-establish address/value
            // registers without consuming `pending_check`.
            if let Some(&op) = self.ops.get(step_index) {
                match op {
                    GuestOp::Load { va, .. } => wx(cpu, 1, va),
                    GuestOp::LoadSaved { slot, offset, .. } => {
                        wx(cpu, 1, self.saved[slot] + offset);
                    }
                    GuestOp::Store { va, val } => {
                        wx(cpu, 1, va);
                        wx(cpu, 2, val);
                    }
                    _ => {}
                }
            }
            return Ok(());
        }
        self.last_step_index = Some(step_index);
        self.step_user_pc(cpu)
    }
}

impl SpawnExecutor for StepExecutor {
    type Spawner = StepSpawner;

    fn spawner(&self) -> Self::Spawner {
        StepSpawner {
            mailbox: Arc::clone(&self.mailbox),
            data_page: Arc::clone(&self.data_page),
            ops: self.ops.clone(),
        }
    }

    fn spawn(spawner: &Self::Spawner) -> Result<Self, Self::Error> {
        Ok(Self {
            mailbox: Arc::clone(&spawner.mailbox),
            data_page: Arc::clone(&spawner.data_page),
            ops: spawner.ops.clone(),
            saved: [0; 4],
            next_seq: 1,
            pending_check: None,
            last_step_index: None,
        })
    }
}

fn build_elf(ops: &[GuestOp]) -> Vec<u8> {
    let text_bytes = 0x1000usize;
    let code_words: Vec<u32> = ops.iter().copied().map(op_word).collect();
    assert!(code_words.len() * 4 <= text_bytes);
    let data_offset = 0x1000 + text_bytes;
    let mut elf = vec![0u8; data_offset + 0x1000];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&CODE_VA.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&2u16.to_le_bytes());

    let write_phdr = |buf: &mut [u8], base: usize, flags: u32, off: u64, va: u64, sz: u64| {
        buf[base..base + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[base + 4..base + 8].copy_from_slice(&flags.to_le_bytes());
        buf[base + 8..base + 16].copy_from_slice(&off.to_le_bytes());
        buf[base + 16..base + 24].copy_from_slice(&va.to_le_bytes());
        buf[base + 24..base + 32].copy_from_slice(&va.to_le_bytes());
        buf[base + 32..base + 40].copy_from_slice(&sz.to_le_bytes());
        buf[base + 40..base + 48].copy_from_slice(&sz.to_le_bytes());
        buf[base + 48..base + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    };
    write_phdr(&mut elf, 64, 5, 0x1000, CODE_VA, text_bytes as u64);
    write_phdr(&mut elf, 120, 6, data_offset as u64, DATA_VA, 0x1000);

    for i in 0..(text_bytes / 4) {
        let word = code_words.get(i).copied().unwrap_or(A64_NOP);
        let at = 0x1000 + i * 4;
        elf[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    elf
}

fn run_ops(name: &str, ops: Vec<GuestOp>) -> Result<SoftProcessRun<StepExecutor>, String> {
    let elf = build_elf(&ops);
    let mailbox_slot = Arc::new(AtomicPtr::new(null_mut()));
    let data_page_slot = Arc::new(AtomicPtr::new(null_mut()));
    let executor = StepExecutor {
        mailbox: Arc::clone(&mailbox_slot),
        data_page: Arc::clone(&data_page_slot),
        ops,
        saved: [0; 4],
        next_seq: 1,
        pending_check: None,
        last_step_index: None,
    };
    let config = SoftSingleProcessConfig::new(&elf, name);
    let mb = Arc::clone(&mailbox_slot);
    let dp = Arc::clone(&data_page_slot);
    common::run_pool(&config, executor, move |engine| {
        let mut vec_stub = [0u8; 8];
        vec_stub[0..4].copy_from_slice(&A64_HVC_2.to_le_bytes());
        vec_stub[4..8].copy_from_slice(&A64_ERET.to_le_bytes());
        engine
            .backend()
            .write_gpa(LINUX_EL1_VECTORS_BASE + 0x400, &vec_stub)
            .map_err(|e| format!("install witness EL1 vector stub: {e}"))?;
        let ptr = engine
            .backend()
            .host_ptr(
                LINUX_SYSCALL_MAILBOX_BASE,
                AARCH64_SYSCALL_MAILBOX_SIZE as usize,
            )
            .ok_or_else(|| "missing stage-2 syscall mailbox host_ptr".to_owned())?;
        mb.store(ptr.cast::<Aarch64SyscallMailbox>(), Ordering::Release);
        let data_ptr = engine
            .backend()
            .host_ptr(DATA_VA, 0x1000)
            .ok_or_else(|| "missing stage-2 DATA_VA host_ptr".to_owned())?;
        dp.store(data_ptr, Ordering::Release);
        Ok(())
    })
}

fn syscall(nr: u64, args: [u64; 6], expect: Option<u64>) -> GuestOp {
    GuestOp::Syscall {
        nr,
        args,
        expect,
        save_slot: None,
    }
}

/// #3294 witness: a high-hint (> 1 TiB) private anonymous RW mapping, a
/// `PROT_NONE` reservation committed by `mprotect(PROT_RW)`, a `PROT_NONE`
/// round-trip preserving bytes, and `write(1, high_va, 8)` reading through
/// the soft alias backing.
#[test]
fn soft_high_va_rw_reserve_mprotect_and_stdout_write() {
    let _guard = lock_soft_carrier_test();
    const HINT_RW: u64 = 0x6415_34ce_0000;
    const HINT_RES: u64 = 0x6415_34cf_0000;
    const VAL_A: u64 = 0xdead_beef_cafe_5a01;
    const VAL_B: u64 = 0xfeed_face_babe_a502;

    let ops = vec![
        // 1. High-hint RW private anonymous mmap.
        syscall(
            NR_MMAP,
            [HINT_RW, 0x1000, PROT_RW, MAP_PRIVATE | MAP_ANONYMOUS, !0, 0],
            Some(HINT_RW),
        ),
        GuestOp::Store {
            va: HINT_RW,
            val: VAL_A,
        },
        GuestOp::Load {
            va: HINT_RW,
            expect: VAL_A,
        },
        // Host syscall read from soft high-VA alias.
        syscall(NR_WRITE, [1, HINT_RW, 8, 0, 0, 0], Some(8)),
        // 2. High-hint PROT_NONE reservation committed by mprotect(PROT_RW).
        syscall(
            NR_MMAP,
            [
                HINT_RES,
                0x2000,
                PROT_NONE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                !0,
                0,
            ],
            Some(HINT_RES),
        ),
        syscall(NR_MPROTECT, [HINT_RES, 0x1000, PROT_RW, 0, 0, 0], Some(0)),
        GuestOp::Store {
            va: HINT_RES,
            val: VAL_B,
        },
        // PROT_NONE -> PROT_RW round-trip preserves bytes.
        syscall(NR_MPROTECT, [HINT_RES, 0x1000, PROT_NONE, 0, 0, 0], Some(0)),
        syscall(NR_MPROTECT, [HINT_RES, 0x1000, PROT_RW, 0, 0, 0], Some(0)),
        GuestOp::Load {
            va: HINT_RES,
            expect: VAL_B,
        },
        syscall(NR_WRITE, [1, HINT_RES, 8, 0, 0, 0], Some(8)),
        syscall(NR_EXIT_GROUP, [0; 6], None),
    ];

    let run = run_ops("/soft-high-va-rw", ops)
        .unwrap_or_else(|e| panic!("soft high-VA RW/mprotect witness failed: {e}"));
    assert_eq!(
        run.exit_code, 0,
        "guest exit code (fault={:?})",
        run.terminating_fault
    );
    assert!(run.terminating_fault.is_none());
    let mut expected = Vec::new();
    expected.extend_from_slice(&VAL_A.to_le_bytes());
    expected.extend_from_slice(&VAL_B.to_le_bytes());
    assert_eq!(run.stdout, expected);
}

/// #3294 witness: `MADV_DONTNEED`, `MAP_FIXED` over a written high page, and
/// `munmap` all produce fresh zero on next touch and reclaim soft stage-2
/// alias backing (zero leaked aliases after unmap).
#[test]
fn soft_high_va_dontneed_map_fixed_and_munmap_reclaim_backing() {
    let _guard = lock_soft_carrier_test();
    const HINT: u64 = 0x6415_34d0_0000;
    const HINT_DONTNEED: u64 = 0x6415_34d1_0000;
    const SENTINEL_1: u64 = 0x5a5a_5a5a_a5a5_a5a5;
    const SENTINEL_2: u64 = 0x7777_7777_8888_8888;
    const SENTINEL_3: u64 = 0x9999_9999_aaaa_aaaa;

    let ops = vec![
        syscall(
            NR_MMAP,
            [HINT, 0x1000, PROT_RW, MAP_PRIVATE | MAP_ANONYMOUS, !0, 0],
            Some(HINT),
        ),
        GuestOp::Store {
            va: HINT,
            val: SENTINEL_1,
        },
        // MADV_DONTNEED -> next load must see zero.
        syscall(NR_MADVISE, [HINT, 0x1000, MADV_DONTNEED, 0, 0, 0], Some(0)),
        GuestOp::Load {
            va: HINT,
            expect: 0,
        },
        // Write again, then MAP_FIXED replace -> next load must see zero.
        GuestOp::Store {
            va: HINT,
            val: SENTINEL_2,
        },
        syscall(
            NR_MMAP,
            [
                HINT,
                0x1000,
                PROT_RW,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                !0,
                0,
            ],
            Some(HINT),
        ),
        GuestOp::Load {
            va: HINT,
            expect: 0,
        },
        // Write again, munmap, remap at same hint -> next load must see zero.
        GuestOp::Store {
            va: HINT,
            val: SENTINEL_3,
        },
        syscall(NR_MUNMAP, [HINT, 0x1000, 0, 0, 0, 0], Some(0)),
        syscall(
            NR_MMAP,
            [HINT, 0x1000, PROT_RW, MAP_PRIVATE | MAP_ANONYMOUS, !0, 0],
            Some(HINT),
        ),
        GuestOp::Load {
            va: HINT,
            expect: 0,
        },
        syscall(NR_MUNMAP, [HINT, 0x1000, 0, 0, 0, 0], Some(0)),
        // Separate page discarded with MADV_DONTNEED (not munmapped): its
        // stage-2 alias must still be reclaimed immediately, not leaked.
        syscall(
            NR_MMAP,
            [
                HINT_DONTNEED,
                0x1000,
                PROT_RW,
                MAP_PRIVATE | MAP_ANONYMOUS,
                !0,
                0,
            ],
            Some(HINT_DONTNEED),
        ),
        GuestOp::Store {
            va: HINT_DONTNEED,
            val: SENTINEL_1,
        },
        syscall(
            NR_MADVISE,
            [HINT_DONTNEED, 0x1000, MADV_DONTNEED, 0, 0, 0],
            Some(0),
        ),
        syscall(NR_EXIT_GROUP, [0; 6], None),
    ];

    let run = run_ops("/soft-high-va-lifecycle", ops)
        .unwrap_or_else(|e| panic!("soft high-VA lifecycle witness failed: {e}"));
    assert_eq!(
        run.exit_code, 0,
        "guest exit code (fault={:?})",
        run.terminating_fault
    );
    assert!(run.terminating_fault.is_none());
    assert_eq!(
        run.engine.backend().live_host_alias_count(),
        0,
        "munmap must retire soft stage-2 alias backing with zero leaked windows"
    );
}

/// #3294 witness: `mremap` of a partially touched 2-page high-VA root mapping
/// with `MREMAP_DONTUNMAP` and `MREMAP_FIXED` preserves touched page 0, copies
/// untouched page 1 as zero, leaves the `MREMAP_DONTUNMAP` source zeroed, and
/// reclaims the source's soft stage-2 alias on move.
#[test]
fn soft_high_va_mremap_partial_touched_and_dontunmap() {
    let _guard = lock_soft_carrier_test();
    const HINT: u64 = 0x6415_34e0_0000;
    const VAL_1: u64 = 0x1122_3344_5566_7788;
    const VAL_2: u64 = 0x3344_5566_7788_99aa;

    let ops = vec![
        // Map 2 pages at high hint; write ONLY page 0, leave page 1 untouched.
        syscall(
            NR_MMAP,
            [HINT, 0x2000, PROT_RW, MAP_PRIVATE | MAP_ANONYMOUS, !0, 0],
            Some(HINT),
        ),
        GuestOp::Store {
            va: HINT,
            val: VAL_1,
        },
        // mremap(HINT, 8192, 8192, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, 0)
        GuestOp::Syscall {
            nr: NR_MREMAP,
            args: [
                HINT,
                0x2000,
                0x2000,
                MREMAP_MAYMOVE | MREMAP_DONTUNMAP,
                0,
                0,
            ],
            expect: None,
            save_slot: Some(0),
        },
        GuestOp::LoadSaved {
            slot: 0,
            offset: 0,
            expect: VAL_1,
        },
        GuestOp::LoadSaved {
            slot: 0,
            offset: 0x1000,
            expect: 0,
        },
        // Source page 0 must now read as zero (MREMAP_DONTUNMAP).
        GuestOp::Load {
            va: HINT,
            expect: 0,
        },
        // Write VAL_2 to source page 0, leave page 1 untouched, then MREMAP_FIXED to dst.
        GuestOp::Store {
            va: HINT,
            val: VAL_2,
        },
        GuestOp::MremapFixedToSaved {
            src: HINT,
            old_len: 0x2000,
            new_len: 0x2000,
            flags: MREMAP_MAYMOVE | MREMAP_FIXED,
            dst_slot: 0,
        },
        GuestOp::LoadSaved {
            slot: 0,
            offset: 0,
            expect: VAL_2,
        },
        GuestOp::LoadSaved {
            slot: 0,
            offset: 0x1000,
            expect: 0,
        },
        syscall(NR_EXIT_GROUP, [0; 6], None),
    ];

    let run = run_ops("/soft-high-va-mremap", ops)
        .unwrap_or_else(|e| panic!("soft high-VA mremap witness failed: {e}"));
    assert_eq!(
        run.exit_code, 0,
        "guest exit code (fault={:?})",
        run.terminating_fault
    );
    assert!(run.terminating_fault.is_none());
    assert_eq!(
        run.engine.backend().live_host_alias_count(),
        0,
        "mremap move out of high VA must retire source stage-2 alias backing"
    );
}

/// #3294 witness: host syscalls (`write` / `read` through a pipe) reading from
/// and writing into UNTOUCHED high-VA root pages succeed with fresh zeros /
/// committed backing.
#[test]
fn soft_high_va_pipe_syscalls_on_untouched_pages() {
    let _guard = lock_soft_carrier_test();
    const HINT_SRC: u64 = 0x6415_34f0_0000;
    const HINT_DST: u64 = 0x6415_34f1_0000;
    const HINT_DST2: u64 = 0x6415_34f2_0000;
    const VAL: u64 = 0xabcd_ef01_2345_6789;

    let ops = vec![
        syscall(NR_PIPE2, [DATA_VA, 0, 0, 0, 0, 0], Some(0)),
        syscall(
            NR_MMAP,
            [
                HINT_SRC,
                0x1000,
                PROT_RW,
                MAP_PRIVATE | MAP_ANONYMOUS,
                !0,
                0,
            ],
            Some(HINT_SRC),
        ),
        syscall(
            NR_MMAP,
            [
                HINT_DST,
                0x1000,
                PROT_RW,
                MAP_PRIVATE | MAP_ANONYMOUS,
                !0,
                0,
            ],
            Some(HINT_DST),
        ),
        // write(pipe_w, UNTOUCHED HINT_SRC, 8) -> writes 8 zero bytes.
        GuestOp::WritePipe {
            buf: HINT_SRC,
            len: 8,
            expect: 8,
        },
        // read(pipe_r, UNTOUCHED HINT_DST, 8) -> host copyout into untouched high VA.
        GuestOp::ReadPipe {
            buf: HINT_DST,
            len: 8,
            expect: 8,
        },
        GuestOp::Load {
            va: HINT_DST,
            expect: 0,
        },
        // Write VAL to HINT_SRC, send over pipe, read into fresh untouched HINT_DST2.
        GuestOp::Store {
            va: HINT_SRC,
            val: VAL,
        },
        GuestOp::WritePipe {
            buf: HINT_SRC,
            len: 8,
            expect: 8,
        },
        syscall(
            NR_MMAP,
            [
                HINT_DST2,
                0x1000,
                PROT_RW,
                MAP_PRIVATE | MAP_ANONYMOUS,
                !0,
                0,
            ],
            Some(HINT_DST2),
        ),
        GuestOp::ReadPipe {
            buf: HINT_DST2,
            len: 8,
            expect: 8,
        },
        GuestOp::Load {
            va: HINT_DST2,
            expect: VAL,
        },
        syscall(NR_EXIT_GROUP, [0; 6], None),
    ];

    let run = run_ops("/soft-high-va-pipe", ops)
        .unwrap_or_else(|e| panic!("soft high-VA pipe witness failed: {e}"));
    assert_eq!(
        run.exit_code, 0,
        "guest exit code (fault={:?})",
        run.terminating_fault
    );
    assert!(run.terminating_fault.is_none());
}

/// #4118 / #3294 witness: Go's allocator (`sysReserveOS` 64 MiB `PROT_NONE` at
/// `0x140_0000_0000`, `sysMapOS` 4 MiB `MAP_FIXED` RW sub-range, then
/// `sysUnusedOS` `MADV_DONTNEED`) on the soft AArch64 carrier must keep the
/// committed sub-range lazy and root-owned rather than demoting it to an eager
/// 4 MiB `MapHostAlias` opaque row (which broke ring-owned `getrandom`
/// copyout preparation with `Refusal::ForeignMapping` -> `-EFAULT` after
/// `MADV_DONTNEED` and leaked the 4 MiB alias window).
#[test]
fn soft_high_va_go_arena_map_fixed_stays_lazy_and_reclaims_aliases() {
    let _guard = lock_soft_carrier_test();
    const ARENA_BASE: u64 = 0x140_0000_0000;
    const ARENA_LEN: u64 = 64 * 1024 * 1024;
    const CHUNK_LEN: u64 = 4 * 1024 * 1024;
    const TOUCH_PAGE: u64 = ARENA_BASE + 0xf6_000;
    const SENTINEL: u64 = 0x1122_3344_5566_7788;

    let ops = vec![
        // 1. Go sysReserveOS: 64 MiB PROT_NONE outside-layout reservation.
        syscall(
            NR_MMAP,
            [
                ARENA_BASE,
                ARENA_LEN,
                PROT_NONE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                !0,
                0,
            ],
            Some(ARENA_BASE),
        ),
        // 2. Go sysMapOS: 4 MiB MAP_FIXED RW inside the reservation.
        syscall(
            NR_MMAP,
            [
                ARENA_BASE,
                CHUNK_LEN,
                PROT_RW,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                !0,
                0,
            ],
            Some(ARENA_BASE),
        ),
        // 3. Touch one page inside the 4 MiB chunk, then discard only that page.
        GuestOp::Store {
            va: TOUCH_PAGE,
            val: SENTINEL,
        },
        syscall(
            NR_MADVISE,
            [TOUCH_PAGE, 0x1000, MADV_DONTNEED, 0, 0, 0],
            Some(0),
        ),
        // 4. Re-read sees zero (fresh backing), then discard again so zero
        //    aliases remain live at exit without munmap.
        GuestOp::Load {
            va: TOUCH_PAGE,
            expect: 0,
        },
        syscall(
            NR_MADVISE,
            [TOUCH_PAGE, 0x1000, MADV_DONTNEED, 0, 0, 0],
            Some(0),
        ),
        syscall(NR_EXIT_GROUP, [0; 6], None),
    ];

    let run = run_ops("/soft-high-va-go-arena", ops)
        .unwrap_or_else(|e| panic!("soft high-VA Go arena witness failed: {e}"));
    assert_eq!(
        run.exit_code, 0,
        "guest exit code (fault={:?})",
        run.terminating_fault
    );
    assert!(run.terminating_fault.is_none());
    assert_eq!(
        run.engine.backend().live_host_alias_count(),
        0,
        "Go sysMapOS MAP_FIXED must stay lazy per-page root backing (not an eager 4 MiB MapHostAlias)"
    );
}

/// #4118 P0 #4 / #3294 witness: an outside-layout anonymous reservation BELOW
/// `LINUX_HIGH_VA_THRESHOLD` (`0x70_0000_0000`, outside the default 32 GiB
/// mmap arena and heap) committed with `MAP_FIXED` RW, first-touched by a real
/// guest store, discarded with `MADV_DONTNEED`, and re-read as fresh zero must
/// exercise the same structural `first_touch_external_va` engine path as high
/// VAs and reclaim all soft stage-2 alias windows cleanly.
#[test]
fn soft_low_outside_va_map_fixed_stays_lazy_and_reclaims_aliases() {
    let _guard = lock_soft_carrier_test();
    const LOW_ARENA_BASE: u64 = 0x70_0000_0000;
    const ARENA_LEN: u64 = 64 * 1024 * 1024;
    const CHUNK_LEN: u64 = 4 * 1024 * 1024;
    const TOUCH_PAGE: u64 = LOW_ARENA_BASE + 0xf6_000;
    const SENTINEL: u64 = 0x9988_7766_5544_3322;
    assert!(
        !carrick_mem::memory::is_high_va(LOW_ARENA_BASE),
        "LOW_ARENA_BASE must sit below LINUX_HIGH_VA_THRESHOLD"
    );

    let ops = vec![
        // 1. 64 MiB PROT_NONE outside-layout reservation below 1 TiB.
        syscall(
            NR_MMAP,
            [
                LOW_ARENA_BASE,
                ARENA_LEN,
                PROT_NONE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                !0,
                0,
            ],
            Some(LOW_ARENA_BASE),
        ),
        // 2. 4 MiB MAP_FIXED RW inside the low outside-layout reservation.
        syscall(
            NR_MMAP,
            [
                LOW_ARENA_BASE,
                CHUNK_LEN,
                PROT_RW,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                !0,
                0,
            ],
            Some(LOW_ARENA_BASE),
        ),
        // 3. First-touch store via real EL0 `str`, read back via `ldr`, then
        //    discard with `MADV_DONTNEED`.
        GuestOp::Store {
            va: TOUCH_PAGE,
            val: SENTINEL,
        },
        GuestOp::Load {
            va: TOUCH_PAGE,
            expect: SENTINEL,
        },
        syscall(
            NR_MADVISE,
            [TOUCH_PAGE, 0x1000, MADV_DONTNEED, 0, 0, 0],
            Some(0),
        ),
        // 4. Re-read sees zero (fresh backing), then discard again so zero
        //    aliases remain live at exit.
        GuestOp::Load {
            va: TOUCH_PAGE,
            expect: 0,
        },
        syscall(
            NR_MADVISE,
            [TOUCH_PAGE, 0x1000, MADV_DONTNEED, 0, 0, 0],
            Some(0),
        ),
        syscall(NR_EXIT_GROUP, [0; 6], None),
    ];

    let run = run_ops("/soft-low-outside-va-arena", ops)
        .unwrap_or_else(|e| panic!("soft low outside-layout VA witness failed: {e}"));
    assert_eq!(
        run.exit_code, 0,
        "guest exit code (fault={:?})",
        run.terminating_fault
    );
    assert!(run.terminating_fault.is_none());
    assert_eq!(
        run.engine.backend().live_host_alias_count(),
        0,
        "low outside-layout MAP_FIXED must stay lazy per-page backing and reclaim aliases"
    );
}
