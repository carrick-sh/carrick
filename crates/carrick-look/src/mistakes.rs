//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// CPUs that were only asked at once are shown as if they had stood still together. So somebody seems to have a lock while another waits for it, and
    /// the two never met.
    EveryLookIsOneMoment => ["carrick-look looks::tests::only_cpus_that_stood_together_are_one_moment"
        says "what is shown as one moment"];
    /// Whoever waits for a lock is left out, and the one above seems to want it.
    TheCallersCallerIsNamed => ["carrick-ladder whoever_waits_for_the_lock_has_a_name" says "who waits for it"];
}
