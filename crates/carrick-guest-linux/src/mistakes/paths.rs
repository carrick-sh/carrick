//! What can go wrong in `paths.rs`, and who notices.
carrick_wire::mistakes! {
    /// A child gets the umask of a new program, and not that of its parent.
    AChildHasTheUsualMask => ["carrick-ladder a_child_has_a_copy_of_what_its_parent_said"
        says "how the parent ended"];
    /// `CLONE_FS` does nothing: the child has its own folder and umask.
    CloneFsIsForgotten => ["carrick-ladder cases_that_run_already_a_m" says "clone-folder: not as on Linux"];
    /// A process that is refused before it begins is counted in its parent's folder for ever. So the parent's own end isn't the last one there.
    ARefusedChildKeepsItsFolder => [
        "carrick-guest-linux paths::tests::stands::a_refused_child_stands_nowhere" says "REST: something ends in parts, and no thread is behind it",
        "carrick-guest-linux paths::tests::stands::a_fork_that_begins_again_counts_one_child" says "REST: something ends in parts, and no thread is behind it",
    ];
    /// Two processes are in one folder, and only the first one is counted. Whoever ends first takes the folder from the other.
    ASharedFolderCountsOnce => [
        "carrick-guest-linux paths::tests::stands::a_child_that_ends_takes_nobody_with_it" says "a process is somewhere until it ends",
    ];
    /// Nobody counts a child. So it never leaves its folder, and nobody else does it for it.
    AChildIsNotCounted => [
        "carrick-guest-linux paths::tests::stands::a_child_stays_where_its_parent_was" says "REST: something ends in parts, and no thread is behind it",
    ];
    /// A child with a folder of its own begins with as many as are in its parent's. It's the only one there, and nobody notices that it is the last one.
    ACopyIsCountedTwice => [
        "carrick-guest-linux paths::tests::stands::a_child_stays_where_its_parent_was" says "REST: something ends in parts, and no thread is behind it",
    ];
    /// Two processes are in one folder, and the first one that ends lets go of it.
    TheFirstToEndTakesTheFolder => [
        "carrick-guest-linux paths::tests::stands::a_child_that_ends_takes_nobody_with_it" says "a process is somewhere until it ends",
    ];
    /// `CLONE_FS` does nothing for a child in its parent's memory.
    ItsMemoryIsAllThatItLends => ["carrick-ladder cases_that_run_already_a_m" says "clone-folder: not as on Linux"];
    /// Each child has its parent's folder and umask, and moves it.
    EveryChildStandsWithItsParent => ["carrick-ladder cases_that_run_already_a_m" says "clone-folder: not as on Linux"];
    /// `/..` leads out of a program's root, if that isn't the image's.
    DotsLeaveTheRoot => ["carrick-guest-linux paths::tests::every_path_leads_where_it_should" says "from /"];
    /// A link that begins with a slash leads to the image's root, and not to the program's.
    AnAbsoluteLinkLeaves => ["carrick-guest-linux paths::tests::every_path_leads_where_it_should" says "from /"];
    /// `link/..` is the folder that the link is in, and not the one above where it leads.
    DotsGoBackInTheText => ["carrick-guest-linux paths::tests::every_path_leads_where_it_should" says "from /"];
    /// `file/` is the file.
    ASlashIsForgotten => ["carrick-guest-linux paths::tests::a_slash_wants_a_folder" says "file/, Follow"];
    /// `link/` is a file, if the link leads to one.
    ALinksSlashIsForgotten => ["carrick-guest-linux paths::tests::every_path_leads_where_it_should" says "from /"];
    /// Whoever makes `nothing/` hears that it isn't there, or that its name is too long.
    TheNameComesBeforeTheSlash => ["carrick-guest-linux paths::tests::every_path_leads_where_it_should"
        says "from /"];
    /// One more than Linux follows.
    FortyOneLinks => ["carrick-guest-linux paths::tests::forty_links" says "41 links inside each other"];
    /// A thread can go through 80,000 names before anybody else gets a turn, or a kill is heard.
    AWalkNeverBreathes => [
        "carrick-guest-linux paths::tests::a_long_walk_breathes" says "names in 0 steps",
        "carrick-guest-linux paths::tests::a_long_walk_is_killed" says "it goes on and on"];
    /// There is no memory for a path, and the program hears that there's no such file. A loader or a shell then looks elsewhere, and
    /// nobody ever hears why.
    NoMemoryIsNoFile => ["carrick-ladder a_program_from_an_image_stumbles" says "first_file on"];
    /// An empty path leads to where the program is.
    AnEmptyPathIsTheFolder => ["carrick-guest-linux open::tests::the_first_mistake_wins" says "an empty path"];
    /// A path that begins with a slash still wants a descriptor that is a folder.
    TheDescriptorIsAlwaysAsked => ["carrick-guest-linux open::tests::the_first_mistake_wins" says "/numbers, begin"];
    /// A path begins only at a folder that was opened with `O_PATH`.
    OnlyAPlaceIsAFolder => ["carrick-guest-linux open::tests::the_first_mistake_wins" says "begin in a folder"];
    /// Root runs what nobody may run.
    RootNeedsNoX => [
        "carrick-guest-linux paths::tests::root_may" says "root wants 1",
        "carrick-guest-linux attributes::tests::linux_said_who_may_what" says "/file"];
    /// `getcwd` climbs all the way up before it says that this is too long.
    GetcwdLooksAtTheEnd => ["carrick-guest-linux paths::tests::getcwd_stops_climbing" says "folders"];
    /// Somebody removes a file while a program is on its way there, and the program hears ESRCH: no such process.
    ANameThatGoesIsAProcess => ["carrick-guest-linux paths::tests::a_name_goes_while_somebody_walks" says "it has gone, and the walk says"];
    /// Path walking skips `alive_by` in intermediate folders, letting `..` or missing names escape a gone folder.
    WalkSkipsAliveCheck => ["carrick-guest-linux paths::tests::a_gone_made_up_folder_refuses_every_walk" says "gone folder must refuse"];
    /// `getcwd` (`way_to`) asks `Asks::Stands` instead of `Asks::Named`, naming a gone `task/<tid>` folder.
    GetcwdAsksStands => [
        "carrick-guest-linux paths::tests::a_gone_made_up_folder_refuses_every_walk" says "way_to must ask Asks::Named",
        "carrick-ladder programs_from_the_manuals" says "proc_walk: not as on Linux"];
    /// A program makes `/dev/null` anew in a tree where no device opens, and it opens.
    ADeviceOpensAnywhere => ["carrick-guest-linux names::tests::mknod_makes_each_kind" says "a device opens"];
    /// The same for whoever opens a file by a link to it.
    AWalkThroughALinkIsntSeen => ["carrick-guest-linux read::tests::what_moves_the_time_of_reading"
        says "a walk through a link"];
}
