//! Variable-length x86_64 basic-block planner for `carrick-softcpu-x86`.

use carrick_softmmu::X86HostPage4K;
use iced_x86::{Decoder, DecoderError, DecoderOptions, Instruction};

use crate::context::SoftCpuContext;
use crate::decode::{CflowKind, DecodedInsn, InsnClass, SensitiveOp, classify};
use crate::mmu::{
    SOFT_TLB_OFFSET_MASK, SOFT_TLB_PAGE_MASK, SOFT_TLB_PAGE_SIZE, SoftAccessKind, SoftMmuMemory,
    SoftPageFault, is_canonical_va, translate_with_frame_and_shift,
};

/// Architectural x86_64 instruction maximum length in bytes.
pub const MAX_INSN_BYTES: usize = 15;

/// Reason a basic block terminates.
#[derive(Clone, Debug)]
pub enum BlockExit {
    Syscall {
        va: u64,
        resume: u64,
    },
    ControlFlow {
        va: u64,
        kind: CflowKind,
        raw: Instruction,
    },
    Sensitive {
        va: u64,
        resume: u64,
        op: SensitiveOp,
        raw: Instruction,
    },
    Continue {
        target: u64,
    },
    InvalidOpcode {
        va: u64,
    },
}

impl BlockExit {
    #[must_use]
    pub const fn va(&self) -> u64 {
        match *self {
            Self::Syscall { va, .. }
            | Self::ControlFlow { va, .. }
            | Self::Sensitive { va, .. }
            | Self::InvalidOpcode { va } => va,
            Self::Continue { target } => target,
        }
    }
}

/// Fault encountered while fetching the entry instruction of a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockFetchFault {
    GeneralProtection { rip: u64, error_code: u32 },
    PageFault { rip: u64, fault: SoftPageFault },
}

#[derive(Clone, Debug)]
pub(crate) struct CodePage {
    pub va: crate::mmu::GuestVa,
    pub frame: crate::mmu::AuthenticatedGpa,
    pub generation: u64,
    pub host_page: crate::mmu::HostVa,
    pub leaf_shift: u8,
}

/// Planned basic block ready for [`crate::emit::emit_block`].
#[derive(Clone, Debug)]
pub struct PlannedBlock {
    pub(crate) code_pages: Vec<CodePage>,
    pub start: u64,
    pub end: u64,
    pub insns: Vec<DecodedInsn>,
    pub insn_bytes: Vec<[u8; MAX_INSN_BYTES]>,
    pub exit: BlockExit,
}

/// Fetch one instruction at `va` through `mem`, reading into the next 4 KiB page
/// ONLY if the instruction encoding actually straddles the page boundary.
fn fetch_code_chunk<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    page_va: u64,
    fetch_va: u64,
    fault_rip: u64,
    dst: &mut [u8],
    pages: &mut Vec<CodePage>,
) -> Result<(), BlockFetchFault> {
    let page_off = (fetch_va & SOFT_TLB_OFFSET_MASK) as usize;
    // A page this plan already fetched from needs no second walk (#3644).
    // Its first fetch translated it for execute, marked its frame as code and
    // flushed this CPU's write plane; this CPU has run nothing since, and the
    // mapping cannot change while the plan holds `&mut M`. Only a peer's
    // write can have moved the bytes, and that moves the frame's generation,
    // which is compared after the copy exactly as the first fetch does. A
    // moved generation falls through to the full fetch.
    if let Some(known) = pages.iter().find(|p| p.va.raw() == page_va) {
        let (frame, generation, known_host) = (known.frame, known.generation, known.host_page);
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        let copied = mem.with_placement(|placement| {
            let host_page = placement.host(frame).ok()?;
            if host_page.page_base() != known_host.raw() {
                return None;
            }
            let ptr = (host_page.page_base() + page_off) as *const u8;
            // SAFETY: as in the full fetch below: the placement read guard is
            // held across the copy and `placement.host(frame)` says the
            // extent is still live.
            unsafe { std::ptr::copy_nonoverlapping(ptr, dst.as_mut_ptr(), dst.len()) };
            Some(())
        });
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        if copied.is_some() && mem.code_generation(frame) == generation {
            return Ok(());
        }
    }
    let (generation, frame, host_page, leaf_shift) = loop {
        let (_, initial_frame, leaf_shift) =
            translate_with_frame_and_shift(ctx, mem, fetch_va, SoftAccessKind::Execute).map_err(
                |fault| BlockFetchFault::PageFault {
                    rip: fault_rip,
                    fault,
                },
            )?;
        let gen_before = {
            let requester = ctx.requester();
            mem.mark_code_page_for(initial_frame, Some(requester), &mut [])
        };
        ctx.tlb.flush_write_plane();
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        let host_page_resolved = mem.with_placement(|placement| {
            let host_page = placement.host(initial_frame).ok()?;
            let ptr = (host_page.page_base() + page_off) as *const u8;
            // SAFETY: `with_placement` holds the placement read guard across the copy,
            // and `placement.host(initial_frame)` guarantees the extent is still live.
            unsafe { std::ptr::copy_nonoverlapping(ptr, dst.as_mut_ptr(), dst.len()) };
            Some(crate::mmu::HostVa::new(host_page.page_base()))
        });
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        if let Some(host_page) = host_page_resolved
            && mem.code_generation(initial_frame) == gen_before
        {
            break (gen_before, initial_frame, host_page, leaf_shift);
        }
    };
    if let Some(existing) = pages.iter_mut().find(|p| p.va.raw() == page_va) {
        // Earlier instructions of this block came from the page's previous
        // version. End the block here: relabelling them as the new version
        // would keep their old bytes for good.
        if carrick_softmmu::spike_fix(carrick_softmmu::FIX_MIXED_BLOCK)
            && (existing.generation != generation || existing.frame != frame)
        {
            return Err(BlockFetchFault::PageFault {
                rip: fault_rip,
                fault: SoftPageFault::new(fetch_va, 0),
            });
        }
        existing.generation = generation;
        existing.frame = frame;
        existing.host_page = host_page;
        existing.leaf_shift = leaf_shift;
    } else {
        pages.push(CodePage {
            va: crate::mmu::GuestVa::new(page_va),
            frame,
            generation,
            host_page,
            leaf_shift,
        });
    }
    Ok(())
}

fn fetch_one_insn<M: SoftMmuMemory>(
    va: u64,
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    pages: &mut Vec<CodePage>,
) -> Result<(DecodedInsn, [u8; MAX_INSN_BYTES]), BlockFetchFault> {
    if !is_canonical_va(va) {
        return Err(BlockFetchFault::GeneralProtection {
            rip: va,
            error_code: 0,
        });
    }

    let page_off = (va & SOFT_TLB_OFFSET_MASK) as usize;
    let first_chunk = (SOFT_TLB_PAGE_SIZE as usize - page_off).min(MAX_INSN_BYTES);
    let mut buf = [0u8; MAX_INSN_BYTES];
    fetch_code_chunk(
        ctx,
        mem,
        va & SOFT_TLB_PAGE_MASK,
        va,
        va,
        &mut buf[..first_chunk],
        pages,
    )?;

    let mut total_fetched = first_chunk;
    if first_chunk < MAX_INSN_BYTES {
        let mut probe_dec = Decoder::with_ip(64, &buf[..first_chunk], va, DecoderOptions::NONE);
        let _ = probe_dec.decode();
        if probe_dec.last_error() == DecoderError::NoMoreBytes {
            let next_page_va = (va & SOFT_TLB_PAGE_MASK).wrapping_add(SOFT_TLB_PAGE_SIZE);
            if !is_canonical_va(next_page_va) {
                return Err(BlockFetchFault::GeneralProtection {
                    rip: va,
                    error_code: 0,
                });
            }
            fetch_code_chunk(
                ctx,
                mem,
                next_page_va,
                next_page_va,
                va,
                &mut buf[first_chunk..],
                pages,
            )?;
            total_fetched = MAX_INSN_BYTES;
        }
    }

    let decoded = classify(&buf[..total_fetched], va).unwrap_or(DecodedInsn {
        va,
        len: 1,
        class: InsnClass::InvalidOpcode,
        raw: Instruction::default(),
        rip_relative_target: None,
        fs_relative: false,
        gs_relative: false,
    });
    Ok((decoded, buf))
}

/// Plan one basic block starting at `entry_va` over `ctx` and `mem`.
///
/// Instruction bytes are fetched through [`crate::mmu::translate_with_frame`],
/// so a CPU not seated in `mem`'s inventory fetches nothing, and the
/// translations it uses are valid only while this call's `&mut M` borrow
/// lasts (every retirement needs `mem.extents_mut()`).
pub fn plan_block_from_memory<M: SoftMmuMemory>(
    entry_va: u64,
    max_insns: usize,
    max_span: usize,
    ctx: &mut SoftCpuContext,
    mem: &mut M,
) -> Result<PlannedBlock, BlockFetchFault> {
    // Intel SDM Vol. 3A §6.8.3 / §17.3 / §18.2 / §2.5: step single instructions when TF, RF,
    // STI interrupt shadow, hardware instruction breakpoints (DR7[7:0]), or CR0.EM/TS lazy-FPU traps are armed.
    let max_insns = if (ctx.rflags & ((1 << 8) | (1 << 16))) != 0
        || ctx.interrupt_shadow
        || (ctx.dr[7] & 0xff) != 0
        || (ctx.cr0 & 0xc) != 0
    {
        1
    } else {
        max_insns.max(1)
    };
    let max_span = max_span.max(MAX_INSN_BYTES);
    let (mut insns, mut insn_bytes, mut cursor) = (Vec::new(), Vec::new(), entry_va);

    let mut code_pages = Vec::new();
    let exit = loop {
        if insns.len() >= max_insns {
            break BlockExit::Continue { target: cursor };
        }
        let (decoded, raw_bytes) = match fetch_one_insn(cursor, ctx, mem, &mut code_pages) {
            Ok(pair) => pair,
            Err(fault) if insns.is_empty() => return Err(fault),
            Err(_) => break BlockExit::Continue { target: cursor },
        };
        let next_va = cursor.wrapping_add(decoded.len as u64);
        if !insns.is_empty() && (next_va.wrapping_sub(entry_va) as usize) > max_span {
            break BlockExit::Continue { target: cursor };
        }
        let (va, raw) = (decoded.va, decoded.raw);
        // Admission follows the installed guest view before operand translation
        // or host-leaf preparation. Replanning after set_cpuid_view also revokes
        // previously executable encodings without exposing host capabilities.
        if (crate::decode::is_x87(&raw) && !ctx.fpu)
            || (crate::decode::is_mmx(&raw) && ctx.baseline_features & (1 << 23) == 0)
            || (raw.mnemonic() == iced_x86::Mnemonic::Clflush
                && ctx.baseline_features & (1 << 19) == 0)
            || (raw.mnemonic() == iced_x86::Mnemonic::Cmpxchg16b
                && ctx.legacy_features & (1 << 13) == 0)
            || (raw.mnemonic() == iced_x86::Mnemonic::Fisttp && ctx.legacy_features & 1 == 0)
        {
            break BlockExit::InvalidOpcode { va };
        }
        match decoded.class {
            InsnClass::Body => {
                insns.push(decoded);
                insn_bytes.push(raw_bytes);
                cursor = next_va;
                // POPF may arm TF/AC. Publish its state before planning a successor.
                if matches!(
                    raw.mnemonic(),
                    iced_x86::Mnemonic::Popf | iced_x86::Mnemonic::Popfq
                ) {
                    break BlockExit::Continue { target: cursor };
                }
            }
            InsnClass::Syscall => {
                break BlockExit::Syscall {
                    va,
                    resume: next_va,
                };
            }
            InsnClass::ControlFlow(kind) => break BlockExit::ControlFlow { va, kind, raw },
            InsnClass::Sensitive(op) => {
                break BlockExit::Sensitive {
                    va,
                    resume: next_va,
                    op,
                    raw,
                };
            }
            InsnClass::InvalidOpcode => break BlockExit::InvalidOpcode { va },
        }
    };

    Ok(PlannedBlock {
        code_pages,
        start: entry_va,
        end: cursor,
        insns,
        insn_bytes,
        exit,
    })
}
