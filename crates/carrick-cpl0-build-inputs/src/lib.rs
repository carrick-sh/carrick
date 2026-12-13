//! Build dependency that publishes the shared CPL0 image rebuild inputs.

use std::path::PathBuf;

/// Files and directories whose contents can affect the embedded CPL0 image.
pub fn watch_list() -> Result<Vec<PathBuf>, serde_json::Error> {
    serde_json::from_str(env!("CARRICK_CPL0_WATCH_INPUTS"))
}
