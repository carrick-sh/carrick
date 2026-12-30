//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A toy program has ended, and its object still has its input. So its job is over before the host has answered the last `Recv`.
    AToyKeepsItsStreams => ["carrick-ladder a_close_overtakes_a_recv" says "it says too early that it's over",
        "carrick-ladder a_close_comes_before_the_recv_that_it_counts" says "it says too early that it's over"];
}
