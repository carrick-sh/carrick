//! Revalidation publishes the one bounded copy fence after exact observation.
use super::transfer::{SelectedChunk, TransferContinuation, TransferError, ValidatedChunk};
use carrick_sched_core::SpaceEditor;

/// # Safety
/// `editor`, revision and output must be authenticated by the exact live MM owner.
pub unsafe fn validate_selection<'a, Context: Copy + Send + Sync + zerocopy::FromZeros>(
    continuation: &TransferContinuation,
    selected: SelectedChunk,
    editor: SpaceEditor<'a, Context>,
    generation: u64,
    output: Option<(u64, bool)>,
) -> Result<Option<ValidatedChunk<'a, Context>>, TransferError> {
    if !selected.matches(continuation) {
        return Err(TransferError::Stale);
    }
    let current =
        output.map(|(ipa, executable)| (ipa, continuation.intent.is_write() && executable));
    if generation != selected.generation || current != Some((selected.ipa, selected.executable)) {
        return Ok(None);
    }
    Ok(Some(ValidatedChunk {
        selected,
        _editor: editor,
    }))
}

mod error;
pub use error::MmError;
pub mod owner;
pub use owner::*;

mod user_write;
pub use user_write::{
    CopyoutDelivery, CopyoutRequest, HELD_OUTPUT_MAX, HeldOutput, HeldWrite, OwedSettlement,
    OwnedOperationYield, Supply, UserAccess, UserWriteError, UserWriteRequest, UserWriteTarget,
    UserWriteVenue, VenueRefusal,
};

pub use crate::mm::frames::{GrantTarget, grant_target};
