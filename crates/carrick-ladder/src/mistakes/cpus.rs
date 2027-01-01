//! What can go wrong in `cpus`, and who notices.
carrick_wire::mistakes! {
    /// Docker is tied to two CPUs, and carrick runs on whichever is free.
    CarrickRunsAnywhere => ["carrick-ladder cpus::tests::a_tied_thread_ties_those_that_it_starts"
        says "nobody is tied"] only_on "x86_64";
    /// Whatever the two CPUs did was for the program that is timed, so nobody ever took anything from it.
    NobodyElseWasBusy => ["carrick-ladder cpus::tests::whatever_isnt_ours_was_taken"
        says "others were busy too"];
    /// The host of a virtual machine has the CPUs, nobody in there sees who, and nobody says so.
    StolenTimeIsNobodys => ["carrick-ladder times::tests::a_steady_load_makes_nobody_good"
        says "it was stolen"];
    /// The host refuses to run a CPU, its thread goes to the other one for a moment, and the tool stops for a wrong reason.
    ANarrowOneIsntTied => ["carrick-ladder cpus::tests::a_thread_that_leaves_a_cpu_is_still_tied"
        says "it is on one of the two"];
    /// Docker gets two CPUs that are the two halves of one core, and is slower there.
    TwoOnOneCoreWillDo => ["carrick-ladder cpus::tests::two_cores_with_one_cache"
        says "assertion `left == right` failed",
        "carrick-ladder cpus::tests::as_many_cores_as_somebody_wants" says "assertion `left == right` failed"];
    /// Docker gets two CPUs without a common cache although there are others, and is slower there.
    AnyTwoCoresWillDo => ["carrick-ladder cpus::tests::two_cores_with_one_cache"
        says "assertion `left == right` failed"];
}
