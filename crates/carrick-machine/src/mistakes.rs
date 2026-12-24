//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// The loader keeps a trace ring for the first CPU only, so the second writes into whatever comes
    /// after it.
    RingsForOneCpu => ["carrick-machine the_loader_keeps_its_places_apart" says "place 4 for"];
    /// A kick interrupts the CPU, and only then says why. The CPU looks in between and goes on.
    KickBeforeItsReason => ["carrick-machine kick_before_listen_is_kept_and_stop_clears_target"
        says "the CPU is out, and nobody had asked for that"];
    /// A CPU can't be made, and the others go on waiting for it.
    AbortTellsNobody => ["carrick-machine roster::tests::one_failed_bind_stops_all"
        says "nobody told it"];
    /// The loader forgets what the kernel needs behind its places. So a machine starts with too little memory, and its
    /// kernel breaks down.
    KernelNeedsForgotten => ["carrick-machine ram_too_small_for_the_tables_is_refused"
        says "a kernel without room for its own needs"];
    /// A machine may have more memory than the kernel has addresses for.
    MemoryOutOfReach => ["carrick-machine ram_and_images_stay_within_reach" says "up to 0x1000000000000"];
    /// Its images may lie where the kernel can't reach them.
    ImagesOutOfReach => ["carrick-machine ram_and_images_stay_within_reach" says "room up to 0x1000000000000"];
    /// Somebody reads what a CPU has noted, and it writes over that meanwhile. So a note is half old and half new.
    OldNotesCount => ["carrick-machine notes_are_whole_while_a_cpu_goes_on" says "it's half of another note"];
}
