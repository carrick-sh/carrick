//! Variable-length x86_64 basic-block planner for `carrick-soft-x86`.

use carrick_soft::arena::Placed;
use carrick_soft::count::Tally as _;
use carrick_soft::{Checked, code::Open};
use carrick_wire::wrong;
use iced_x86::{Decoder, DecoderError, DecoderOptions, Instruction};
use std::sync::atomic::{Ordering::Acquire, fence};

use crate::context::SoftCpuContext;
use crate::decode::{CflowKind, DecodedInsn, InsnClass, SensitiveOp, classify};
use crate::mmu::{
    InventoryTerminal, SOFT_TLB_OFFSET_MASK, SOFT_TLB_PAGE_MASK, SOFT_TLB_PAGE_SIZE,
    SoftAccessKind, SoftMmuMemory, SoftPageFault, is_canonical_va, translate_with_frame_and_shift,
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
        raw: Instruction,
    },
}

impl BlockExit {
    #[must_use]
    pub const fn va(&self) -> u64 {
        match *self {
            Self::Syscall { va, .. }
            | Self::ControlFlow { va, .. }
            | Self::Sensitive { va, .. }
            | Self::InvalidOpcode { va, .. } => va,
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

#[derive(Clone, Copy, Debug)]
pub(crate) struct CodePage {
    pub va: crate::mmu::GuestVa,
    pub frame: crate::mmu::AuthenticatedGpa,
    /// The frame's version when its bytes were read.
    pub version: u64,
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

/// What stays of a plan once it is translated. The instructions aren't in it: a block that nobody plans anew needs only
/// those that a helper runs, and [`PreparedBlock`](crate::context::PreparedBlock) has them.
pub(crate) struct KeptPlan {
    pub(crate) code_pages: Placed<[CodePage]>,
    pub(crate) start: u64,
    pub(crate) exit: BlockExit,
}

impl PlannedBlock {
    /// `code_pages` is a copy of this plan's.
    pub(crate) fn translated(self, code_pages: Placed<[CodePage]>) -> KeptPlan {
        KeptPlan {
            code_pages,
            start: self.start,
            exit: self.exit,
        }
    }
}

/// Why there are no bytes.
enum NoBytes {
    Fault(BlockFetchFault),
    /// This CPU has just made the page into code. It was out while it waited, so everything that the block has may be
    /// somewhere else by now. Nothing of it has run, so the block begins again. That happens once for each page.
    Again,
    /// Somebody stores there, or has done so since this block read from the page. What the block has already may be
    /// older than what comes now. So it ends here, or begins again if it has nothing yet. It must not begin again if
    /// it has something: who knows how long they go on.
    Moved,
}

/// Reads code from one page, for a block that has read from `pages` already. The CPU is in.
///
/// Each page's version is remembered. All that a block has from a page is of one version, or nobody could tell later
/// that a part of it is old.
fn fetch_code_chunk<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    fetch_va: u64,
    fault_rip: u64,
    dst: &mut [u8],
    pages: &mut Vec<CodePage>,
) -> Result<(), NoBytes> {
    let page_va = crate::mmu::GuestVa::new(fetch_va & SOFT_TLB_PAGE_MASK);
    let page_off = (fetch_va & SOFT_TLB_OFFSET_MASK) as usize;
    let read = |ctx: &SoftCpuContext, page: &CodePage, dst: &mut [u8]| {
        let at = page.host_page.raw().strict_add(page_off) as *mut u8;
        // SAFETY: the CPU has found the page to run it, and has been in since. `dst` ends with the page.
        unsafe { Checked::new(&ctx.tlb, at, dst.len()) }.load(dst);
        // This comes after the bytes. A store counts the version up before its bytes can be seen. On x86 the loads stay
        // in order by themselves, so no test here would miss the fence. An arm64 host needs it: there the bytes could
        // come later than the version, and new bytes would pass for old ones.
        fence(Acquire);
        ctx.seat.code().is_still(page.frame, page.version)
    };
    // It hasn't been out since it found this page, so the page is still there (#3644).
    if wrong!(BlockMixesVersions) {
        carrick_soft::linger();
    }
    if let Some(page) = pages.iter_mut().find(|page| page.va == page_va) {
        if read(ctx, page, dst) {
            return Ok(());
        }
        ctx.moved_under_a_block.up(1);
        return if wrong!(BlockMixesVersions) {
            page.version = ctx.seat.code().version(page.frame);
            Ok(())
        } else {
            Err(NoBytes::Moved)
        };
    }
    loop {
        let (at, frame, leaf_shift) =
            translate_with_frame_and_shift(ctx, mem, fetch_va, SoftAccessKind::Execute).map_err(
                |fault| {
                    NoBytes::Fault(BlockFetchFault::PageFault {
                        rip: fault_rip,
                        fault,
                    })
                },
            )?;
        match ctx.seat.code().open(frame) {
            Open::Code(version) => {
                let page = CodePage {
                    va: page_va,
                    frame,
                    version,
                    host_page: crate::mmu::HostVa::new((at as usize).strict_sub(page_off)),
                    leaf_shift,
                };
                if read(ctx, &page, dst) {
                    pages.push(page);
                    return Ok(());
                }
                // Somebody has stored there just now, but it has kept nothing, so it can read again.
            }
            open @ (Open::Becoming(since) | Open::HalfWay(since)) => {
                ctx.found_half_way.up((open == Open::HalfWay(since)).into());
                // SAFETY: the seat and the translations are this CPU's.
                unsafe { ctx.seat.make_code(&mut ctx.tlb, frame, since) }.map_err(
                    |InventoryTerminal| {
                        NoBytes::Fault(BlockFetchFault::PageFault {
                            rip: fault_rip,
                            fault: SoftPageFault::new(fetch_va, 0),
                        })
                    },
                )?;
                ctx.been_out();
                return Err(NoBytes::Again);
            }
            Open::Changing => {
                // SAFETY: the seat and the translations are this CPU's.
                unsafe { ctx.seat.wait_for_store(&mut ctx.tlb, frame) };
                ctx.been_out();
                return Err(NoBytes::Moved);
            }
        }
    }
}

/// Nothing can run here: it's no address, or nothing so long is an instruction.
fn outside(rip: u64) -> NoBytes {
    NoBytes::Fault(BlockFetchFault::GeneralProtection { rip, error_code: 0 })
}

/// How many prefixes stand in front. `REX` does something only right before the opcode, so there it isn't counted.
fn prefixes(bytes: &[u8]) -> usize {
    let is_rex = |b: &u8| matches!(b, 0x40..=0x4f);
    let all = bytes.iter().take_while(|b| {
        is_rex(b)
            || matches!(
                b,
                0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf0 | 0xf2 | 0xf3
            )
    });
    let count = all.clone().count();
    count.strict_sub(all.last().is_some_and(is_rex).into())
}
/// Is this one of the opcodes that 64-bit mode did away with? The CPU knows these from one byte (seen on a Zen 4: at the end
/// of a page, with nothing behind it, they are `#UD`). The decoder wants a byte more.
fn is_gone(bytes: &[u8]) -> bool {
    let mut opcode = bytes.iter().skip(prefixes(bytes)).peekable();
    let _ = opcode.next_if(|b| matches!(b, 0x40..=0x4f));
    let gone = [
        0x06, 0x07, 0x0e, 0x16, 0x17, 0x1e, 0x1f, 0x27, 0x2f, 0x37, 0x3f, 0x60, 0x61, 0xce, 0xd6,
    ];
    opcode.next().is_some_and(|b| gone.contains(b))
}

/// The decoder calls these bytes invalid. Is it because there would be a sixteenth? It never looks for one. But it says
/// that it has too few bytes if it gets less than 15. So this leaves out every prefix that changes nothing about the length.
/// An instruction that is too long always has one.
///
/// Some bytes are no instruction at all, and the CPU knows a length even so (seen on a Zen 4):
///
/// - `F2` and `F3` make another instruction of some. If there is none like that, its length is that of the one without.
/// - Some opcodes are only there with a `66`. Without it they are as long as with it.
/// - All opcodes behind `0F 38` have the same form, and so do all behind `0F 3A`, whether there is such an instruction or not.
///   So here `PSHUFB` and `PALIGNR` stand for them.
fn is_too_long(bytes: &[u8; MAX_INSN_BYTES]) -> bool {
    let (front, rest) = bytes.split_at(prefixes(bytes));
    // Of several, the last one counts.
    let last = |of: &[u8]| front.iter().rev().find(|b| of.contains(b)).copied();
    let (size, address, repeat) = (last(&[0x66]), last(&[0x67]), last(&[0xf2, 0xf3]));
    let mut rest = rest.to_vec();
    if let [0x40..=0x4f, 0x0f, map, opcode, ..] | [0x0f, map, opcode, ..] = &mut rest[..] {
        match map {
            0x38 => *opcode = 0x00,
            0x3a => *opcode = 0x0f,
            _ => {}
        }
    }
    for (size, repeat) in [(size, repeat), (size, None), (Some(0x66), None)] {
        let front = [size, address, repeat].into_iter().flatten();
        let short: Vec<u8> = front.chain(rest.iter().copied()).collect();
        let mut decoder = Decoder::new(64, &short, DecoderOptions::NONE);
        let _ = decoder.decode();
        match decoder.last_error() {
            // This is what the CPU takes it for, and it has an end.
            DecoderError::None => return false,
            DecoderError::NoMoreBytes if short.len() < MAX_INSN_BYTES => return true,
            _ => {}
        }
    }
    false
}

fn fetch_one_insn<M: SoftMmuMemory>(
    va: u64,
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    pages: &mut Vec<CodePage>,
) -> Result<(DecodedInsn, [u8; MAX_INSN_BYTES]), NoBytes> {
    if !is_canonical_va(va) {
        return Err(outside(va));
    }

    let page_off = (va & SOFT_TLB_OFFSET_MASK) as usize;
    let on_page = (SOFT_TLB_PAGE_SIZE as usize).strict_sub(page_off);
    let first_chunk = on_page.min(MAX_INSN_BYTES);
    let mut buf = [0u8; MAX_INSN_BYTES];
    fetch_code_chunk(ctx, mem, va, va, &mut buf[..first_chunk], pages)?;

    let mut total_fetched = first_chunk;
    let gone = is_gone(&buf[..first_chunk]);
    if first_chunk < MAX_INSN_BYTES && !gone {
        let mut probe_dec = Decoder::with_ip(64, &buf[..first_chunk], va, DecoderOptions::NONE);
        let _ = probe_dec.decode();
        if probe_dec.last_error() == DecoderError::NoMoreBytes {
            let next_page_va = (va & SOFT_TLB_PAGE_MASK).wrapping_add(SOFT_TLB_PAGE_SIZE);
            if !is_canonical_va(next_page_va) {
                return Err(outside(va));
            }
            fetch_code_chunk(ctx, mem, next_page_va, va, &mut buf[first_chunk..], pages)?;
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
    if decoded.raw.is_invalid() && total_fetched == MAX_INSN_BYTES && !gone && is_too_long(&buf) {
        return Err(outside(va));
    }
    Ok((decoded, buf))
}

/// Plan one basic block starting at `entry_va` over `ctx` and `mem`.
///
/// A CPU not seated in `mem`'s inventory fetches nothing. A CPU that is out comes in for this. It may have to wait
/// for others, and is out while it does.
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
    let mut access = mem
        .with_extents(|extents| ctx.admit_host_access(extents))
        .map_err(|_| BlockFetchFault::PageFault {
            rip: entry_va,
            fault: SoftPageFault::new(entry_va, 0),
        })?;
    let ctx = access.context_mut();
    let (mut insns, mut insn_bytes, mut cursor) = (Vec::new(), Vec::new(), entry_va);

    let mut code_pages = Vec::new();
    let exit = loop {
        if insns.len() >= max_insns {
            break BlockExit::Continue { target: cursor };
        }
        let had = code_pages.len();
        let (decoded, raw_bytes) = match fetch_one_insn(cursor, ctx, mem, &mut code_pages) {
            Ok(pair) => pair,
            Err(NoBytes::Fault(fault)) if insns.is_empty() => return Err(fault),
            Err(NoBytes::Again) => {
                insns.clear();
                insn_bytes.clear();
                code_pages.clear();
                cursor = entry_va;
                continue;
            }
            Err(NoBytes::Moved) if insns.is_empty() => {
                code_pages.clear();
                continue;
            }
            Err(NoBytes::Fault(_) | NoBytes::Moved) => {
                // The page that it couldn't read is none of the block's.
                code_pages.truncate(had);
                break BlockExit::Continue { target: cursor };
            }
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
            break BlockExit::InvalidOpcode { va, raw };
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
            InsnClass::InvalidOpcode => break BlockExit::InvalidOpcode { va, raw },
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
