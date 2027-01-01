//! What can go wrong in `tests_only_builds`, and who notices.
carrick_wire::mistakes! {
    /// Our small personality needs a crate of Linux's. Then nobody can leave Linux out, and nobody hears of it.
    TheToyBringsLinux => ["carrick-ladder a_kernel_file_without_linux"
        says "crates of Linux's in a kernel without it"] only_builds 4;
}
