//! What can go wrong in `facts_gather`, and who notices.
carrick_wire::mistakes! {
    /// It sees that something is wrong with a file, and builds.
    AWrongFileIsBuilt => ["carrick-ladder a_wrong_file_stops_the_build" says "stops the build"];
    /// An exception without a reason is as good as any other.
    NobodyAsksWhy => ["carrick-ladder the_compiler_looks_at_every_file" says "nobody asks: const _: () = assert!(check::says_why"];
}
