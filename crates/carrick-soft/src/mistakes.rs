//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    // The flush protocol has two sides at each end, and each needs its full fence.
    /// A CPU takes its seat, and doesn't see a request that didn't see the CPU.
    ClaimWithoutFence => ["carrick-soft invalidation::loom_models::holds::a_cpu_comes_beside_a_request_to_all"
        says "neither counted nor flushed"] only_on "x86_64";
    InstallWithoutFence => ["carrick-soft invalidation::loom_models::holds::a_context_comes_beside_a_request"
        says "neither counted nor served"] only_on "x86_64";
    EnterWithoutFence => ["carrick-soft invalidation::loom_models::holds::a_cpu_enters_beside_a_request"
        says "entered stale without a kick"] only_on "x86_64";
    /// Whoever asks looks at the CPUs before anybody can see the request.
    IssueWithoutFence => [
        "carrick-soft invalidation::loom_models::holds::a_context_comes_beside_a_request" says "neither counted nor served",
        "carrick-soft invalidation::loom_models::holds::a_cpu_comes_beside_a_request_to_all" says "neither counted nor flushed"] only_on "x86_64";
    OweWithoutFence => ["carrick-soft invalidation::loom_models::holds::a_cpu_enters_beside_a_request"
        says "entered stale without a kick"] only_on "x86_64";

    // Stopping everybody, and waiting for them.
    ComeInWithoutFence => ["carrick-soft model::holds::a_cpu_comes_in_as_another_stops_it" says "Causality violation"] only_on "x86_64";
    StopWithoutFence => ["carrick-soft model::holds::a_cpu_comes_in_as_another_stops_it" says "Causality violation"] only_on "x86_64";
    SleepWithoutFence => ["carrick-soft model::holds::a_cpu_comes_in_as_another_stops_it" says "a thread sleeps for ever"] only_on "x86_64";
    WakeWithoutFence => ["carrick-soft model::holds::a_cpu_comes_in_as_another_stops_it" says "a thread sleeps for ever"] only_on "x86_64";
    /// A locked access across two pages or two lines keeps out only other ones like it (bug 5 of #4397).
    LockStopsNobody => [
        "carrick-soft model::holds::a_cpu_comes_in_as_another_stops_it" says "Causality violation",
        "carrick-soft-x86 line_vs_lock" says "an update across two lines was lost",
        "carrick-soft-x86 line_vs_store" says "an update across two lines was lost",
        "carrick-soft-x86 split_vs_lock" says "an update across two pages was lost",
        "carrick-soft-x86 split_vs_store" says "an update across two pages was lost"] only_on "x86_64";

    /// A CPU that comes in serves what it owes, and doesn't wake who waits for that.
    ServesAndTellsNobody => ["carrick-soft-x86 first_run" says "got no further"] only_on "x86_64";

    // Another space.
    /// `MOV CR3` leaves the pages that translated code loads from.
    SpaceFlushLeavesLoads => [
        "carrick-soft-x86 a_space_flush_is_for_a_programs_data" says "it used a page that was gone",
        "carrick-soft-x86 a_flush_of_everything_is_for_a_programs_data" says "it used a page that was gone"] only_on "x86_64";
    /// And those that it stores into.
    SpaceFlushLeavesStores => [
        "carrick-soft-x86 a_space_flush_is_for_a_programs_data" says "it used a page that was gone",
        "carrick-soft-x86 a_flush_of_everything_is_for_a_programs_data" says "it used a page that was gone"] only_on "x86_64";

    // Pages that are lent to translated code, on arm64. Each has two places.
    /// Two pages throw each other out.
    LoansHaveOnePlace => ["carrick-soft-arm64 pages_with_the_same_places_stay" says "translated code asked for them"] only_on "aarch64-linux";
    /// A flush of one page looks at its first place.
    PageFlushLeavesSecondLoan => ["carrick-soft-arm64 a_flush_reaches_every_place" says "a flush of a page left some"] only_on "aarch64-linux";
    /// The others look at every first place.
    FlushLeavesSecondLoans => [
        "carrick-soft-arm64 a_flush_reaches_every_place" says "a flush of a space left some",
        "carrick-soft-arm64 a_flush_reaches_every_place" says "a flush of everything left some"] only_on "aarch64-linux";

    /// The engine looks for a page that it has just lent where the page would be if it had one place. For half of all pages
    /// that is their second one.
    LoansAreSoughtInOnePlace => ["carrick-soft-arm64 a_swapped_pair_stays_in_translated_code" says "times for 0x40220000"] only_on "aarch64-linux";
    /// A piece of a large page counts as a small page once it has moved to its second place.
    MovedLoansAreSmall => ["carrick-soft tlb::layout_pin_tests::a_lent_page_has_one_of_two_places" says "a piece of a large page is still lent"] only_on "x86_64";

    // Storing.
    /// A helper stores the same bytes twice, as C's `memcpy` does with a short piece (bug 6).
    StoresTwice => [
        "carrick-soft-x86 turns_stos" says "a second store wiped out the answer",
        "carrick-soft-x86 turns_pop" says "a second store wiped out the answer",
        "carrick-soft-x86 turns_avx" says "a second store wiped out the answer",
        "carrick-soft-x86 turns_x87" says "a second store wiped out the answer",
        "carrick-soft-x86 turns_frame" says "a second store wiped out the answer",
        "carrick-soft-x86 turns_split" says "a second store wiped out the answer"] only_on "x86_64";
    /// Sixteen aligned bytes go in two pieces, though a CPU with AVX promises one.
    StoreInHalves => [
        "carrick-soft memory::tests::no_load_sees_part_of_a_store" says "it saw part of a store of 16 bytes at 0",
        "carrick-soft-x86 tear_16" says "it saw half of a 16-byte store"] only_on "x86_64";

    // Code that changes.
    /// A CPU that finds a page half way to code doesn't wait (bug 2).
    OnlyTheFirstWaits => [
        "carrick-soft code_tests::whoever_finds_a_page_half_way_waits_too" says "only the first one waits",
        "carrick-soft-x86 second_run" says "it ran a page that somebody could still write"] only_on "x86_64";
    /// A store to a page of code can be seen while its old translation still runs (bug 3).
    StoreSeenFirst => ["carrick-soft-x86 smc_self" says "it saw the new bytes, and ran the old ones"] only_on "x86_64";
    /// The host has written over code. It lets the CPUs go on, and only then says that the old translations are gone.
    CpusGoBeforeTheVersion => [
        "carrick-soft model::holds::the_host_writes_as_a_cpu_runs" says "Causality violation",
        "carrick-soft model::holds::the_host_writes_as_a_page_becomes_code" says "Causality violation",
        "carrick-soft model::holds::two_hosts_write_at_once" says "Causality violation",
        "carrick-soft model::holds::the_host_writes_as_a_cpu_stops_the_others" says "Causality violation"] only_on "x86_64";
    /// It says so and stops them, and only then writes its bytes. So a CPU translates the old ones once more. The
    /// host's bytes are written in the model itself, so this one is planted there.
    CpusStopBeforeTheBytes => [
        "carrick-soft model::holds::the_host_writes_as_a_cpu_runs" says "Causality violation",
        "carrick-soft model::holds::the_host_writes_as_a_page_becomes_code" says "Causality violation",
        "carrick-soft model::holds::two_hosts_write_at_once" says "Causality violation",
        "carrick-soft model::holds::the_host_writes_as_a_cpu_stops_the_others" says "Causality violation"] only_on "x86_64";
    /// The engine doesn't know that the page holds code.
    BlindCode => [
        "carrick-soft-x86 smc_flag" says "it ran the old code",
        "carrick-soft-x86 smc_self" says "it saw the new bytes, and ran the old ones",
        "carrick-soft-x86 smc_rep" says "it ran the old code of one of three pages"] only_on "x86_64";
    /// The budget holds for code alone, and not for what a block has besides (#4592).
    DataCountsNothing => ["carrick-soft-x86 translated_code_stays_within_its_budget" says "the host has given"] only_on "x86_64";
    /// The host uses a frame again without waiting for the CPUs that may still store there.
    NoWait => ["carrick-soft-x86 retire" says "it stored into a frame that the host had taken"] only_on "x86_64";
}
