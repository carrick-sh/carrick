//! What can go wrong in `linux_build`, and who notices.
carrick_wire::mistakes! {
    /// Whoever builds carrick into a program of their own gets a kernel with their flags. `build.rs` of `carrick-linux` makes
    /// it, and has this mistake and the next seven.
    TheirFlagsGetIn => ["carrick-ladder somebody_elses_crate" says "another kernel than ours"] only_builds 4;
    /// And one with the profile from their Cargo config file, where a number may wrap without a word.
    TheirProfileGetsIn => ["carrick-ladder somebody_elses_crate" says "another kernel than ours"] only_builds 4;
    /// Their config file has a folder for all builds, and the kernel's goes there too. A `cargo build --release` of theirs would
    /// then wait for ever for the Cargo that it has started itself.
    TheKernelIsBuiltInTheirFolder => ["carrick-ladder somebody_elses_crate" says "the kernel was built in their folder"] only_builds 4;
    /// The kernel's sources change, and whoever has built it once keeps the old one.
    NobodyWatchesTheKernelsFiles => ["carrick-ladder a_changed_kernel_is_built_again" says "an old kernel"] only_builds 4;
    /// Cargo looks for every crate that our tests use before it builds the kernel, which needs none of them.
    TheKernelNeedsTheInternet => ["carrick-ladder the_kernel_needs_no_internet" says "it needs more than what is here"] only_builds 4;
    /// A `.DS_Store` beside our crates is taken for one of them, and then nothing can be built.
    EveryNameIsACrate => ["carrick-ladder what_isnt_a_crate_is_left_alone" says "a stray file stops the build"] only_builds 4;
    /// Somebody's folder has an accent that follows its letter, and Rust's way to write that isn't TOML's.
    RustWritesTheFolder => ["carrick-ladder somebody_elses_crate" says "TOML parse error"] only_builds 4;
    /// Somebody's Rust can't build our kernel, and all they get is what Cargo says about that.
    NobodySaysWhatIsMissing => ["carrick-ladder a_rust_that_lacks_the_target_says_so"
        says "nobody says what to do"] only_builds 4;
    /// The linker's script is looked for beside the package that asks. Only our own `crates` have it there. `build/kernel-file.rs` has
    /// this mistake and the next two.
    AKernelFileLiesBesideItsLeaf => ["carrick-ladder a_kernel_file_from_elsewhere"
        says "no kernel file from elsewhere"] only_builds 4;
    /// Somebody's kernel file lacks its CPU's crate, and all they get is what the compiler or the linker says about that.
    NobodySaysThatACpuIsMissing => ["carrick-ladder a_kernel_file_without_its_cpu"
        says "nobody says what is missing"] only_builds 4;
    /// Cargo hears that the kernel depends on which mistake is planted. So it builds one for each of them, and all of them together take
    /// hours.
    EachMistakeBuildsItsKernel => ["carrick-ladder all_mistakes_share_a_kernel" says "it builds the kernel again"] only_builds 4;
}
