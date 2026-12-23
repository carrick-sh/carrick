//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A look at all live objects finds one whose last `Ref` has gone, and it ends twice.
    WalkFindsTheDead => ["carrick-ladder a_pool_knows_who_is_live" says "isn't what I have"];
    /// A frame that was used before is given out with what somebody wrote there.
    FrameNotZeroed => ["carrick-ladder freed_frames_are_never_read" says "a frame wasn't zeroed"];
    /// Neighbouring frames begin anywhere, and not at a multiple of their size.
    RunNotAligned => ["carrick-ladder neighbouring_frames_or_no_memory" says "aren't aligned"];
    /// One side of a map may be two higher than the other.
    MapNotLevel => ["carrick-ladder collections_keep_what_they_hold" says "a map isn't level"];
    /// A space keeps a count on its first page table, so the frame never comes back.
    RootStaysOut => ["carrick-ladder an_empty_space_gives_back_its_root"
        says "the tables of old spaces came back"];
    /// A space loses every page table but its first.
    TablesStayOut => ["carrick-ladder a_space_gives_back_every_frame" says "a frame stayed behind"];
    /// New entries are written, but no barrier follows before the lock opens.
    EntriesNotPublished => ["carrick-ladder a_space_gives_back_every_frame"
        says "new entries weren't published"];
    /// A right is taken away in the page tables, and the CPUs aren't told.
    ProtectDoesntFlush => ["carrick-ladder a_right_goes_everywhere" says "a right was still there"];
    /// A CPU that remembers the page without the new right goes on refusing.
    /// AMD's look at the page table again first (AMD64 manual, Vol. 2, "Invalidation of Table Entry
    /// Upgrades"), so there only the number of flushes shows it. An Apple M4 does refuse, and there
    /// `a_right_goes_everywhere` fails too.
    AddedRightDoesntFlush => ["carrick-ladder a_change_costs_one_flush"
        says "flushes, once the rights are Some(Rights { write: true"];
    /// Only the first of the pages that changed is flushed. An x86-64 CPU drops everything if there are many,
    /// so it takes a few.
    /// At which change it shows is up to the CPU, which may drop a page by itself.
    FlushesOnePage => ["carrick-ladder a_change_costs_one_flush" says ", with "];
    /// The CPU's own copy goes to the program that runs here, whichever was meant.
    CopiesIntoAnySpace => ["carrick-ladder control_copy_into_another_space" says "it went somewhere"];
    /// A copy that was stopped goes on, and writes to its beginning once more.
    CopyStartsAgain => ["carrick-ladder a_copy_carries_on_where_it_stopped" says "it went on somewhere else"];
    /// A CPU still has the page's old code when the new code may run.
    CodeNotPublished => ["carrick-ladder code_runs_once_it_may" says "a CPU ran old code"]
        only_on "aarch64";
    /// The same for a page that may be run from the start, or whose rights had all gone.
    ShownCodeNotPublished => ["carrick-ladder code_runs_whichever_way_it_comes" says "a CPU ran old code"]
        only_on "aarch64";
}
