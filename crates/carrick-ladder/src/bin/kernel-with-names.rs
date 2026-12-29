//! Builds the kernel that ships once more, for this machine's CPU, with everything in its file that a tool on the host wants to know: how to follow
//! each function's stack, and names and lines. A machine loads the same bytes from both files, and `tests/whole_stacks.rs` checks that.
//!
//! ```sh
//! cargo run --locked -p carrick-ladder --bin kernel-with-names -- FILE                              # the kernel that ships
//! cargo run --locked -p carrick-ladder --bin kernel-with-names -- FILE carrick-ladder kernel-test   # another one: its package and its name
//! ```
use carrick_bare::build_kernel_with_names;
use carrick_inspect::KernelImage;
use std::{env, error::Error, fs};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let (to, package, program) = match args[..] {
        [to] => (to, "carrick-kernel-linux", "carrick-kernel-linux"),
        [to, package, program] => (to, package, program),
        _ => return Err("this takes a file to write, and perhaps a package and its kernel".into()),
    };
    let file = build_kernel_with_names("release", package, program);
    let id = KernelImage::parse(&file)?.id();
    fs::write(to, file)?;
    println!("{id}");
    Ok(())
}
