//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    // The flush protocol has two sides at each end, and each needs its full fence.
    /// A CPU takes its seat, and doesn't see a request that didn't see the CPU.
    ClaimWithoutFence => ["carrick-soft invalidation::loom_models::holds::a_cpu_comes_beside_a_request_to_all"
        says "neither counted nor flushed"];
    InstallWithoutFence => ["carrick-soft invalidation::loom_models::holds::a_context_comes_beside_a_request"
        says "neither counted nor served"];
    EnterWithoutFence => ["carrick-soft invalidation::loom_models::holds::a_cpu_enters_beside_a_request"
        says "entered stale without a kick"];
    /// Whoever asks looks at the CPUs before anybody can see the request.
    IssueWithoutFence => [
        "carrick-soft invalidation::loom_models::holds::a_context_comes_beside_a_request" says "neither counted nor served",
        "carrick-soft invalidation::loom_models::holds::a_cpu_comes_beside_a_request_to_all" says "neither counted nor flushed"];
    OweWithoutFence => ["carrick-soft invalidation::loom_models::holds::a_cpu_enters_beside_a_request"
        says "entered stale without a kick"];
}
