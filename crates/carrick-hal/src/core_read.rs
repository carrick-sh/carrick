//! Core capture's guest-memory read policy, shared by every ISA.
//!
//! Core capture pauses the crashing MM for its whole read loop, and that
//! pause raises the MM's published space gate. The gate excludes every new
//! guest editor, including the owner portal's transfer step, so a core read
//! that went through the portal would wait on a gate only capture itself can
//! lower (#1733). Capture therefore reads through the exclusion it already
//! holds, and this module is the only way to do so: [`read_core_bytes`]
//! demands the typed [`ExcludedEditor`] for the exact MM and never calls an
//! owner-routed read on an owner-admitted MM.
//!
//! What is policy and what is mechanics:
//! - Here (ISA-neutral): which MM a proof must name, the page walk, which
//!   pages may be holes (a page with no readable storage reads as its
//!   pristine private file contents or as an untouched zero page, and as
//!   nothing else), and how a refusal is classified. A wait on the gate capture itself raised is a broken
//!   invariant ([`CoreReadError::OwnGate`]); any other holder's dependency
//!   means "not now" ([`CoreReadError::Wait`]): capture keeps the operation,
//!   releases its pause and execution lease, enrols on that wait's existing
//!   release notification, probes once and reruns.
//! - Per ISA ([`CoreMemorySource`]): translating a guest VA through its own
//!   stage-1 format to an output address, copying backing bytes at that
//!   output, and the live-descriptor half of the untouched-zero question.

use std::sync::Arc;

use carrick_el1_abi::{PortalOwnerWait, PortalWaitCause};
use carrick_guest_arch::LeafRead;
use carrick_guest_mem::{
    DeferredAnonymousState, Gpa, GuestMemory, GuestVa, MemoryError, MemoryReadWait, OwnedMemoryWait,
};
use carrick_sched_core::ExcludedEditor;

/// Translation granule of a core read: each fragment translates and copies
/// on its own, so a range spanning shared identity and private overlay pages
/// never assumes one contiguous output.
const CORE_READ_PAGE: u64 = 0x1000;

/// Per-ISA memory mechanics core capture reads through. The defaults are
/// those of an engine whose memory the host owns outright: no guest owner
/// edits its translations, so its ordinary read needs no exclusion.
pub trait CoreMemorySource: GuestMemory {
    /// The exact MM whose live translations capture reads directly, under
    /// its exclusion, page by page; `None` when the engine's memory is
    /// host-owned and its ordinary read already is that direct read.
    fn core_memory_mm(&self) -> Option<u64> {
        None
    }

    /// Host-owned memory read of a range the core VMA snapshot admitted.
    fn read_host_owned_core_bytes(
        &self,
        address: u64,
        length: usize,
    ) -> Result<Vec<u8>, MemoryError> {
        self.read_bytes(address, length)
    }

    /// ISA mechanics: the output address the live stage-1 translation gives
    /// `va` (an invalidated leaf's retained output included), or `None` when
    /// no output is mapped. The terminal leaf is read through the ISA's
    /// `StableLeaf::read` first, so a leaf a move holds staged answers
    /// [`LeafRead::InFlight`] before any output, hole or zero decision.
    fn core_stage1_output(&self, _va: GuestVa) -> Result<LeafRead<Option<Gpa>>, MemoryError> {
        Err(MemoryError::Unsupported)
    }

    /// VMM mechanics: copy `length` backing bytes of `va` at its translated
    /// `output`. `excluded` is the held proof the backend may read without
    /// re-entering the owner's transfer portal.
    fn read_core_backing(
        &self,
        _excluded: &ExcludedEditor<'_>,
        _va: GuestVa,
        _output: Gpa,
        _length: usize,
    ) -> Result<Vec<u8>, MemoryError> {
        Err(MemoryError::Unsupported)
    }

    /// The exact MM's pristine private-file authority, if it has one.
    fn core_deferred_anonymous(&self) -> Option<Arc<DeferredAnonymousState>> {
        None
    }

    /// Whether `page` reads as fresh zero: its live leaf names no output and
    /// the exact-MM authority answers it is an untouched readable page.
    fn core_untouched_zero(&self, _page: GuestVa) -> bool {
        false
    }
}

/// Another holder's dependency that refused a core read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoreReadWait {
    /// An owner wait of the captured MM on a cause other than its gate,
    /// which capture's exclusion does not hold.
    Owner(PortalOwnerWait),
    /// A physical dependency (retained readers of a frame).
    Physical(OwnedMemoryWait),
}

/// Why a core read did not return the range.
#[derive(Debug)]
pub enum CoreReadError {
    /// Not now: another holder must release first. Capture discards its
    /// partial snapshot, releases its pause, enrols on this wait, probes
    /// once and reruns.
    Wait(CoreReadWait),
    /// The read waited on the gate of the very MM whose exclusion capture
    /// holds. Nothing but capture can lower that gate, so waiting would
    /// deadlock; reaching this is a broken invariant, never retried.
    OwnGate(PortalOwnerWait),
    /// The read met a leaf a move holds staged (#3232). A relink holds the
    /// MM's exact editor from its stage to its expose, and capture holds
    /// that MM's exclusion, so no move can be in flight here: a broken
    /// invariant, never a hole, a zero page, a wait or a retry.
    StagedUnderExclusion { va: GuestVa },
    /// The read failed.
    Memory(MemoryError),
}

impl std::fmt::Display for CoreReadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Wait(wait) => write!(formatter, "core read waits on another holder: {wait:?}"),
            Self::OwnGate(wait) => write!(
                formatter,
                "core read waited on the gate of the MM its own capture excludes: {wait:?}"
            ),
            Self::StagedUnderExclusion { va } => write!(
                formatter,
                "core read met a staged relink leaf at {:#x} under its own capture's exclusion",
                va.raw()
            ),
            Self::Memory(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for CoreReadError {}

/// Read `[address, address + length)` of a range the coherent core VMA
/// snapshot admitted, while `excluded` keeps the MM's guest editor out.
pub fn read_core_bytes<M: CoreMemorySource + ?Sized>(
    memory: &M,
    excluded: &ExcludedEditor<'_>,
    address: u64,
    length: usize,
) -> Result<Vec<u8>, CoreReadError> {
    let Some(mm) = memory.core_memory_mm() else {
        return memory
            .read_host_owned_core_bytes(address, length)
            .map_err(|error| classify(excluded, error).unwrap_or_else(CoreReadError::Memory));
    };
    if excluded.key() != mm {
        return Err(CoreReadError::Memory(MemoryError::HostMap(format!(
            "core read of MM {mm} holds the exclusion of MM {}",
            excluded.key()
        ))));
    }
    let end = address
        .checked_add(length as u64)
        .ok_or(CoreReadError::Memory(MemoryError::OutOfBounds {
            address,
            length,
        }))?;
    let mut out = vec![0; length];
    let mut va = address;
    while va < end {
        let len = (end - va).min(CORE_READ_PAGE - (va % CORE_READ_PAGE));
        let at = (va - address) as usize;
        let dst = &mut out[at..at + len as usize];
        read_core_fragment(memory, excluded, GuestVa::new(va), dst)?;
        va += len;
    }
    Ok(out)
}

fn read_core_fragment<M: CoreMemorySource + ?Sized>(
    memory: &M,
    excluded: &ExcludedEditor<'_>,
    va: GuestVa,
    dst: &mut [u8],
) -> Result<(), CoreReadError> {
    let unbacked = MemoryError::OutOfBounds {
        address: va.raw(),
        length: dst.len(),
    };
    let output = match memory
        .core_stage1_output(va)
        .map_err(CoreReadError::Memory)?
    {
        LeafRead::Settled(output) => output,
        LeafRead::InFlight => return Err(CoreReadError::StagedUnderExclusion { va }),
    };
    let missing = match output {
        Some(output) => match memory.read_core_backing(excluded, va, output, dst.len()) {
            Ok(bytes) if bytes.len() == dst.len() => {
                dst.copy_from_slice(&bytes);
                return Ok(());
            }
            Ok(_) => unbacked,
            // A wait is never a hole: it is ours (a broken invariant) or
            // another holder's (not now).
            Err(error) => match classify(excluded, error) {
                Ok(wait) => return Err(wait),
                Err(error) => error,
            },
        },
        None => unbacked,
    };
    // The page has no readable storage. The admitted VMA then reads as its
    // pristine private file contents or, for an authoritatively untouched
    // page, as fresh zero; anything else fails the capture.
    if let Some(state) = memory.core_deferred_anonymous()
        && state.copy_pristine_file(va, dst).map_err(|error| {
            CoreReadError::Memory(MemoryError::HostMap(format!(
                "read deferred private file backing: {error}"
            )))
        })?
    {
        return Ok(());
    }
    if memory.core_untouched_zero(GuestVa::new(va.raw() & !(CORE_READ_PAGE - 1))) {
        dst.fill(0);
        return Ok(());
    }
    Err(CoreReadError::Memory(missing))
}

/// Classify a wait; any other error comes back unchanged.
fn classify(
    excluded: &ExcludedEditor<'_>,
    error: MemoryError,
) -> Result<CoreReadError, MemoryError> {
    let wait = match error {
        MemoryError::ReadSuspended(suspension) => match suspension.wait {
            MemoryReadWait::Owner(wait) => CoreReadWait::Owner(wait),
            MemoryReadWait::Physical(wait) => CoreReadWait::Physical(wait),
            MemoryReadWait::Supply(request) => {
                return Err(MemoryError::HostMap(format!(
                    "core read asked to supply memory: {request:?}"
                )));
            }
        },
        MemoryError::OwnerWait(wait) => CoreReadWait::Owner(wait),
        MemoryError::Physical(wait) => CoreReadWait::Physical(wait),
        other => return Err(other),
    };
    Ok(match wait {
        // No core read of this MM routes through another MM's owner, and a
        // terminal's retained wait is bound to its own MM: not a wait.
        CoreReadWait::Owner(wait) if wait.handle().mm().raw() != excluded.key() => {
            return Err(MemoryError::HostMap(format!(
                "core read of MM {} waited on MM {}'s owner: {wait:?}",
                excluded.key(),
                wait.handle().mm().raw()
            )));
        }
        CoreReadWait::Owner(wait) if wait.cause() == PortalWaitCause::Gate => {
            CoreReadError::OwnGate(wait)
        }
        wait => CoreReadError::Wait(wait),
    })
}

#[cfg(test)]
mod tests;
