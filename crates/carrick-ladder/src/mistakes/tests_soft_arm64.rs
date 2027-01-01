//! What can go wrong in `tests_soft_arm64`, and who notices.
carrick_wire::mistakes! {
    /// The step that runs the tests that only build on arm64 Linux is gone, and they run nowhere there.
    NobodyBuildsOnArm => ["carrick-ladder whoever_only_builds_does_so_on_arm_too" says "no job on arm64 Linux runs them"];
    /// Somebody starts a machine in the file for tests that only build.
    ABuildStartsAMachine => ["carrick-ladder no_machine_means_none" says "it starts a machine, so it isn't one for `NO_MACHINE`"];
}
