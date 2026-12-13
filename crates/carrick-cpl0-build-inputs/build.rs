#[path = "src/x86/image_inputs.rs"]
mod image_inputs;

use std::path::{Path, PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let workspace = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("carrick-cpl0-build-inputs is not two levels below the workspace root")?;
    let paths = image_inputs::derive(workspace)?.watch_list(workspace);
    for path in &paths {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    // Cargo gives the compiled build dependency the same list that this build
    // program watches. Both VMM build scripts can then watch the image inputs
    // themselves, including edits that leave the list of paths unchanged.
    let encoded = serde_json::to_string(&paths)?;
    println!("cargo:rustc-env=CARRICK_CPL0_WATCH_INPUTS={encoded}");
    Ok(())
}
