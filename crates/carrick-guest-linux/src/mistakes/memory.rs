//! What can go wrong in `memory.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program maps something at 0, so its null pointers point to something.
    ANullPointerIsAPlace => ["carrick-ladder every_listed_program_ran" says "maps: "];
    /// `mprotect` reaches behind the last page that a program can have, and says that all is well.
    TheEndIsNoHole => ["carrick-guest-linux calls::a_right_reaches_to_the_last_page" says "at a program's last page"];
    /// A program says where it would like a mapping, and gets the highest place all the same.
    AHintIsNoMatter => ["carrick-ladder every_listed_program_ran" says "mappings: "];
    /// Whoever wants a place only if it's free gets it anyway, and what was there is gone.
    IfFreeGoesOver => ["carrick-ladder every_listed_program_ran" says "orders: OutputMismatch"];
    /// A heap grows up to the next mapping, so a program that runs over its end changes something else.
    TheHeapTouchesOthers => ["carrick-ladder rows::a_heap_that_meets_a_mapping" says "it touches the other one",
        "carrick-ladder rows::the_heap_grows_and_shrinks" says "of a heap after step"];
    /// A heap gives back pages that the program has taken out before, and its end goes down. On Linux it stays.
    TheHeapGivesBackNothing => ["carrick-ladder rows::the_heap_grows_and_shrinks"
        says "of a heap after step"];
    /// A heap ends inside a page now, and what it still has there is gone.
    TheHeapsLastPageGoesToo => ["carrick-ladder rows::the_heap_grows_and_shrinks"
        says "of a heap after step"];
    /// A program gets more memory at once than the machine has.
    PromisesWhatNeverFits => ["carrick-ladder rows::a_heap_that_meets_a_mapping" says "pages more of",
        "carrick-ladder a_promise_is_for_one_mapping" says "how a program that asks for much memory ended"];
    /// A mapping that nobody has written to counts for ever, and a program that has closed it can't fork.
    APromiseStays => ["carrick-ladder a_promise_is_for_one_mapping"
        says "how a program that asks for much memory ended",
        "carrick-ladder promises_are_kept_as_a_list_says" says "one of these has another answer"];
    /// A new mapping needs all its memory at once, also where the one before it had some.
    WhatGoesIsPromisedToo => ["carrick-ladder promises_are_kept_as_a_list_says"
        says "one of these has another answer"];
    /// A child gets a copy of a mapping that is longer than all memory.
    AForkPromisesNothing => ["carrick-ladder a_promise_is_for_one_mapping"
        says "how a program that asks for much memory ended"];
    /// A program locks more pages than it may.
    LocksWithoutALimit => ["carrick-ladder every_listed_program_ran" says "orders: OutputMismatch"];
    /// A large page may begin inside of one in its file.
    ALargePageBeginsAnywhere => ["carrick-ladder every_listed_program_ran" says "failed: orders"];
    /// There is no large page, and what was at that place is still there. On Linux it's gone.
    LargePagesTakeNothingAway => ["carrick-ladder every_listed_program_ran" says "orders: OutputMismatch"];
    /// `mremap` makes a mapping longer than all memory, and nobody asks whether there is enough.
    AGrownPartIsFree => ["carrick-ladder a_promise_is_for_one_mapping"
        says "how a program that asks for much memory ended"];
    /// After `MREMAP_DONTUNMAP` there are two places that somebody may write to, and nobody asks whether there is enough for both.
    BothPlacesShareAPromise => ["carrick-ladder a_promise_is_for_one_mapping"
        says "how a program that asks for much memory ended"];
    /// There is no room behind a mapping, and it goes elsewhere, although the program hasn't said that it may.
    AMappingMovesUnasked => ["carrick-ladder promises_are_kept_as_a_list_says"
        says "one of these has another answer"];
    /// A mapping gets shorter, and all of it is still there.
    WhatIsCutOffStays => ["carrick-ladder promises_are_kept_as_a_list_says"
        says "one of these has another answer"];
    /// A mapping gets shorter and goes to where its last pages have been. On Linux that is a mistake.
    ANewPlaceMeetsWhatIsCutOff => ["carrick-ladder promises_are_kept_as_a_list_says"
        says "one of these has another answer"];
    /// `madvise` goes over a hole, and the program doesn't hear of it.
    AHoleTakesAdvice => ["carrick-ladder programs_from_the_manuals" says "advice: not as on Linux"];
    /// `madvise` stops at a hole, and nothing behind it hears the advice.
    AHoleStopsTheAdvice => ["carrick-ladder programs_from_the_manuals" says "advice-stays: not as on Linux"];
    /// `madvise` goes past the end of a program's addresses, and says nothing. On arm64 the program `advice` asks at Linux's end, which
    /// is beyond ours.
    NobodyHearsOfTheEnd => ["carrick-ladder programs_from_the_manuals" says "advice: not as on Linux"] only_on "x86_64";
    /// A mapping refuses the advice, and a hole before that is what the program hears of.
    ARefusalIsAHole => ["carrick-ladder programs_from_the_manuals" says "advice: not as on Linux"];
    /// `MADV_FREE` takes shared memory too. On Linux only private pages without a file may go.
    AnythingMayBeFreed => ["carrick-ladder programs_from_the_manuals" says "advice: not as on Linux"];
    /// The pages that nobody gets, right below the stack, take advice like any others.
    WhatIsKeptFreeTakesAdvice => ["carrick-ladder programs_from_the_manuals" says "advice: not as on Linux"];
    /// `mincore` looks at the page around an address inside a page. On Linux that is EINVAL.
    APageMayBeginAnywhere => ["carrick-ladder programs_from_the_manuals" says "mincore: not as on Linux"];
    /// `mincore` of no page at all is right at an address of the kernel too. On Linux that is ENOMEM.
    NoPageIsAnywhere => ["carrick-ladder programs_from_the_manuals" says "mincore: not as on Linux"];
    /// `mincore` comes to a hole, and doesn't write what it has seen before that.
    AHoleHidesWhatIsBefore => ["carrick-ladder programs_from_the_manuals" says "mincore: not as on Linux"];
    /// `mincore` looks at so many pages at a time, and writes what it has seen each time to the same place.
    EachLookWritesOverTheLast => ["carrick-ladder programs_from_the_manuals" says "mincore: not as on Linux"];
    /// `mincore` says of each page behind the first look that it isn't in memory.
    OnlyTheFirstLookSees => ["carrick-ladder programs_from_the_manuals" says "mincore: not as on Linux"];
    /// The answer of `mincore` begins in the user half and ends in the kernel's. On Linux that is EFAULT before it looks at any page.
    OnlyItsBeginningIsInTheHalf => ["carrick-ladder programs_from_the_manuals" says "mincore: not as on Linux"];
    /// `mincore` looks at a large mapping, and nobody else has a turn on its CPU meanwhile.
    ALookAtPagesNeverBreathes => ["carrick-ladder a_long_change_gives_way" says "a long change gives way: Looks"];
    /// A child gets what `MADV_DONTFORK` keeps from it.
    AChildGetsWhatStays => ["carrick-ladder programs_from_the_manuals" says "advice-stays: not as on Linux"];
    /// A child gets what is in the pages that `MADV_WIPEONFORK` empties for it.
    AChildGetsWhatIsWiped => ["carrick-ladder programs_from_the_manuals" says "advice-children: not as on Linux"];
    /// `MADV_KEEPONFORK` doesn't take `MADV_WIPEONFORK` back.
    AWipeIsForEver => ["carrick-ladder programs_from_the_manuals" says "advice-children: not as on Linux"];
    /// `MADV_WIPEONFORK` takes shared memory too. On Linux only private pages without a file begin anew in a child.
    AnythingMayBeWiped => ["carrick-ladder programs_from_the_manuals" says "advice-children: not as on Linux"];
    /// `MAP_POPULATE` brings no page.
    PopulateDoesNothing => ["carrick-ladder cases_that_run_already_n_r" says "populate: not as on Linux"];
    /// It brings a file's page to a private mapping as if the program had only read there. So the program still sees what others write.
    APopulatedPageIsOnlyRead => ["carrick-ladder cases_that_run_already_n_r" says "populate: not as on Linux"];
    /// `MADV_POPULATE_READ` comes to the end of a file, and says that nothing is mapped there.
    ThePastOfAFileIsAHole => ["carrick-ladder cases_that_run_already_n_r" says "populate-advice: not as on Linux"];
    /// A mapping that no child gets is longer than all memory, and its program can't fork.
    WhatStaysIsPromisedToo => ["carrick-ladder a_promise_is_for_one_mapping"
        says "how a program that asks for much memory ended"];
    /// `MREMAP_DONTUNMAP` doesn't look where the program would like to have the pages.
    ANewPlaceIsNoMatter => ["carrick-ladder every_listed_program_ran" says "remaps: OutputMismatch"];
    /// `mremap` gives a program with a limit on its memory all that it wants.
    AMoveHasNoLimit => ["carrick-ladder programs_that_only_need_children"
        says "moves: not as on Linux"];
    /// A program has more than it may by now, and can't even move what it has.
    AMoveOfAsManyIsMore => ["carrick-ladder programs_that_only_need_children"
        says "remaps-limits: not as on Linux"];
    /// What `mremap` takes the place of leaves room for data, although nobody could write there. That is so for `mmap` only.
    AMoveMakesRoomAsMmapDoes => ["carrick-ladder mremap_is_as_on_linux_6_12" says "carrick's answers to"];
    /// Shared memory gets a second place, however many pages its program may have.
    ASecondPlaceHasNoLimit => ["carrick-ladder programs_that_only_need_children" says "remaps-shared: not as on Linux"];
    /// Pages have left the first stack, and it counts as long as if they were its lowest ones.
    PagesThatHaveLeftAreTheStack => ["carrick-ladder programs_that_only_need_children"
        says "remaps-limits: not as on Linux"];
    /// A program finds the pages that nobody gets, right below its stack.
    WhatIsKeptFreeMoves => ["carrick-ladder every_listed_program_ran" says "remaps: OutputMismatch"];
    /// There isn't enough memory for shared memory, and `mmap` says nothing.
    SharedMemoryPromisesNothing => ["carrick-guest-linux memory::tests::a_mistake_with_shared_memory_is_linuxs"
        says "too much, whatever its rights are",
        "carrick-ladder programs_from_the_manuals" says "mmap: not as on Linux"];
    /// Shared memory at a fixed place is too much, and what was there stays. On Linux it's gone.
    SharedMemoryTakesNothingAway => ["carrick-guest-linux memory::tests::a_mistake_with_shared_memory_is_linuxs"
        says "what was there is gone",
        "carrick-ladder programs_from_the_manuals" says "mmap: not as on Linux"];
    /// The kernel has no memory to know of shared memory, and what was at its place stays.
    NoObjectTakesNothingAway => ["carrick-ladder shared_memory_without_its_object_is_refused" says "what is there after place 0"];
    /// Whoever asks for more large pages than the machine has memory hears of that, although the offset is what is wrong.
    LargePagesArePromised => ["carrick-guest-linux memory::tests::a_mistake_with_shared_memory_is_linuxs"
        says "too much of large pages, from inside one"];
    /// A program that has a place in the tree and no file maps it all the same.
    APlaceIsMapped => ["carrick-guest-linux memory::tests::a_mistake_with_a_file_is_linuxs" says "(0, 4096, 1, 2, 5, 0, Errno(9))"];
    /// A program that has a file open for reading gets a shared mapping to write to.
    AReaderMapsToWrite => ["carrick-guest-linux memory::tests::a_mistake_with_a_file_is_linuxs"
        says "(0, 4096, 2, 1, 3, 0, Errno(13))"];
    /// What is only open for writing can be mapped, and then read.
    AWriterMapsAFile => ["carrick-guest-linux memory::tests::a_mistake_with_a_file_is_linuxs"
        says "(0, 4096, 1, 2, 7, 0, Errno(13))"];
    /// A mapping doesn't keep the open file that it comes from. So two pages of a file that is open twice become one mapping.
    AMappingKeepsNoFile => ["carrick-guest-linux memory::tests::a_mapping_keeps_its_open_file" says "step 8: "];
    /// Large pages without a file may begin near the end of all numbers, as small ones may.
    LargePagesGoOnForEver => ["carrick-guest-linux memory::tests::a_mistake_with_a_file_is_linuxs" says "Errno(75)"];
    /// A program asks for large pages that have to be low, and hears that nobody has written that. There are none at all.
    LargePagesMayBeLow => ["carrick-guest-linux memory::tests::a_mistake_with_a_file_is_linuxs"
        says "(0, 4096, 1, 262242, "] only_on "x86_64";
    /// Nobody has written shared memory, files and large pages that grow downwards. On Linux that's a mistake of the program.
    AnyMemoryGrows => ["carrick-guest-linux memory::tests::a_mistake_with_a_file_is_linuxs" says "(0, 4096, 1, 258, 3, 0, Errno(22))",
        "carrick-ladder programs_from_the_manuals" says "mapflags: not as on Linux"];
    /// Memory that is locked may be dropped, or would be once somebody writes that.
    WhatIsLockedMayGo => ["carrick-ladder programs_from_the_manuals" says "mapflags: not as on Linux"];
    /// A process that has all the addresses that it may have hears of that, although the file is what is wrong.
    TheLimitsComeBeforeTheFile => ["carrick-guest-linux memory::tests::a_limit_comes_after_a_files_mistakes" says "anywhere, and at a place"];
    /// The same with large pages that would end behind the last place of a file.
    TheLimitsComeBeforeTheOffset => ["carrick-guest-linux memory::tests::a_limit_comes_after_a_files_mistakes" says "Errno(75)"];
    /// Somebody who may never write to a shared file hears that there is no memory. So does whoever gets no new code.
    ADeniedRightIsAHole => ["carrick-guest-linux memory::tests::a_call_uses_a_files_pages" says "step 25: "];
    /// Nobody may write to a file's private pages any more, and what was promised for them is forgotten.
    AFilesPromiseGoes => ["carrick-guest-linux memory::tests::a_files_promise_stays" says "0x2"];
    /// A limit refuses a large page, but only when what was at that place is gone.
    LargePagesComeBeforeTheLimits => ["carrick-ladder every_listed_program_ran" says "failed: orders"];
    /// `PROT_GROWSDOWN` changes the pages that a program names, and none below them.
    OnlyTheseGrowDown => ["carrick-ladder every_listed_program_ran" says "orders: OutputMismatch"];
    /// `mprotect` finds what we keep free below a stack, as if the program had mapped that.
    WhatIsKeptFreeHasRights => ["carrick-ladder programs_from_the_manuals" says "below_the_stack: not as on Linux"];
    /// `PROT_GROWSDOWN` where nothing is. The mapping above has none of these pages, and it's asked whether it grows down.
    AHoleBelongsToTheNextOne => ["carrick-ladder programs_from_the_manuals" says "below_the_stack: not as on Linux"];
    /// A program has set a limit on its memory, and gets more all the same.
    MemoryHasNoLimit => ["carrick-ladder programs_from_the_manuals" says "mapflags-file: not as on Linux"];
    /// The soft limit on data is 0, and nothing can be written. Linux goes by the hard one then.
    NoDataIsNone => ["carrick-ladder programs_from_the_manuals" says "prlimit64-memory: not as on Linux"];
    /// The first stack counts as data, as every other private page does that can be written.
    AStackIsData => ["carrick-ladder programs_from_the_manuals" says "prlimit64-memory: not as on Linux"];
    /// Memory that others see counts as data too.
    SharedMemoryIsData => ["carrick-guest-linux memory::what_is_data::only_private_memory_is_data" says "whether this is data",
        "carrick-ladder programs_from_the_manuals" says "mmap-limits: not as on Linux"];
    /// `mmap` makes shared memory, and doesn't keep that it is. So the next call counts it as data.
    NobodyKeepsThatItIsShared => ["carrick-ladder programs_from_the_manuals" says "mmap-limits: not as on Linux"];
    /// A limit refuses a mapping, and what was at that place is gone. On Linux it stays.
    ALimitMakesRoomFirst => ["carrick-ladder programs_from_the_manuals" says "mapflags-file: not as on Linux"];
    /// All of the first stack's addresses count from the start. On Linux they do once the program has come so far down.
    AStackCountsWhole => ["carrick-ladder programs_from_the_manuals" says "prlimit64-memory: not as on Linux"];
    /// A program begins with a long string, and its stack counts as if that were a short one.
    LongStringsAreOnePage => ["carrick-ladder programs_from_the_manuals" says "prlimit64-memory: not as on Linux"];
    /// A new program's stack is counted without the pointers to its strings. So with many arguments it has more than its limit from the start.
    PointersTakeNoPages => ["carrick-ladder a_new_program_fits_into_its_limits" says "how the new program ended"];
    /// The addresses that we keep free below a stack count too. On Linux nothing is mapped there.
    WhatIsKeptFreeCounts => ["carrick-ladder a_new_program_fits_into_its_limits" says "how the new program ended"];
    /// A mapping takes the place of another one, and both count.
    WhatGivesWayStillCounts => ["carrick-ladder programs_from_the_manuals" says "mmap-descriptors: not as on Linux"];
    /// The heap goes back, and nobody looks whether it's still longer than it may be. On Linux it stays then.
    AHeapOnlyGrowsIntoItsLimit => ["carrick-ladder programs_from_the_manuals" says "prlimit64-memory: not as on Linux"];
    /// A heap may be as long as it is, and can't get shorter, because all of the program's data together is over the limit.
    ASmallerHeapIsNewData => ["carrick-ladder a_limit_stops_no_stack_and_no_smaller_heap" says "how the parent ended"];
    /// A program becomes another one, which has more memory than its limits allow.
    ANewProgramMayHaveAnything => ["carrick-ladder a_new_program_fits_into_its_limits" says "how the new program ended"];
    /// `execve` brings all of a new program, and only then sees that its process may not have so much. Until it has given that back, others
    /// may find no memory.
    ItIsBroughtAllTheSame => ["carrick-ladder a_program_that_is_too_large_takes_nothing" says "frames, however often AddressSpace refuses it"];
    /// A program's limits count what is in its own file, and not who loads it.
    NobodyCountsTheInterpreter => ["carrick-guest-linux chain::tests::an_interpreter_counts_for_the_limits" says "while a page is missing"];
    /// Pages that a program could only read can be written from now on, and nobody counts them.
    OnlyNewDataCounts => ["carrick-ladder programs_from_the_manuals" says "mmap-descriptors: not as on Linux"];
    /// A process has said that it gets no new code, and gets some all the same.
    NewCodeIsAlwaysWelcome => [
        "carrick-ladder a_new_program_brings_no_new_code" says "how the new program ended",
        "carrick-ladder programs_from_the_manuals" says "new_code: not as on Linux"];
    /// Its data becomes code. Only memory that is both at once is refused.
    DataBecomesCode => [
        "carrick-guest-linux memory::tests::a_file_brings_no_new_code" says "step 10: ",
        "carrick-ladder programs_from_the_manuals" says "new_code: not as on Linux"];
    /// It wants to write to code that a pipe shall bring, and hears that it gets no new code. A pipe brings nothing at all.
    NewCodeComesBeforeTheFile => ["carrick-guest-linux memory::tests::a_file_brings_no_new_code" says "step 7: "];
    /// It becomes another program, and that one has a part that it can write to and run.
    ANewProgramBringsNewCode => ["carrick-ladder a_new_program_brings_no_new_code" says "how the new program ended"];
    /// A process gets no new code in the memory that it has, and that goes with its `execve`. The new program could be written and run, and
    /// is refused.
    TheOldMemoryCounts => ["carrick-ladder a_new_program_brings_no_new_code" says "how the new program ended"];
    /// `mmap` reads `PR_SET_MDWE` before taking `Space::change`, letting a sibling enable MDWE while `mmap` is queued.
    NewCodeReadBeforeChange => ["carrick-ladder shared::mdwe_is_checked_inside_space_change"
        says "mmap RWX after PR_SET_MDWE: queued call used stale policy"];
    /// `mprotect` reads `PR_SET_MDWE` before taking `Space::change`, letting a sibling enable MDWE while `mprotect` is queued.
    MprotectNewCodeReadBeforeChange => ["carrick-ladder shared::mdwe_is_checked_inside_space_change"
        says "mprotect RW->RX after PR_SET_MDWE: queued call used stale policy"];
    /// Each call may lock as much as the process may have locked in all.
    EachLockCountsByItself => ["carrick-ladder cases_that_run_already_a_m" says "locks_memory: not as on Linux"];
    /// Whoever locks a page again needs room for one more.
    WhatIsLockedAgainIsMore => ["carrick-ladder cases_that_run_already_a_m" says "locks_memory: not as on Linux"];
    /// mlock(2) leaves the pages to the first touch, and so does a locked mapping that gets longer.
    LockedPagesAreAwaited => ["carrick-ladder cases_that_run_already_a_m" says "locks_memory: not as on Linux"];
    /// munlock(2) does nothing.
    ALockStays => ["carrick-ladder cases_that_run_already_a_m" says "locks_memory: not as on Linux"];
    /// `MADV_DONTNEED` and `MADV_FREE` take pages that are locked.
    LockedPagesMayGo => ["carrick-ladder cases_that_run_already_a_m" says "locks_memory: not as on Linux"];
    /// A child has what its parent has locked.
    AChildKeepsLocks => ["carrick-ladder cases_that_run_already_a_m" says "locks_memory: not as on Linux"];
    /// A locked mapping gets longer, whatever the limit is.
    ALongerLockIsFree => ["carrick-ladder cases_that_run_already_a_m" says "locks_memory: not as on Linux"];
    /// The old place of a locked mapping that has moved stays locked.
    BothPlacesAreLocked => ["carrick-ladder cases_that_run_already_a_m" says "locks_memory: not as on Linux"];
    /// `mmap(MAP_LOCKED)` reads `RLIMIT_MEMLOCK` before taking `Space::change`.
    LockedLimitReadBeforeChange => ["carrick-ladder shared::memory_limits_are_checked_inside_space_change"
        says "mmap MAP_LOCKED after RLIMIT_MEMLOCK=0: queued call used stale policy"];
    /// `mmap`, `mprotect`, `brk`, or `mremap` reads `RLIMIT_AS`/`RLIMIT_DATA` before taking `Space::change`.
    LimitsReadBeforeChange => ["carrick-ladder shared::memory_limits_are_checked_inside_space_change"
        says "mmap after RLIMIT_AS lowered: queued call used stale policy"];
    /// `mremap` updates arm64's `way_back` after releasing `Space::change`, letting concurrent remaps reorder.
    WayBackMovesOutsideChange => ["carrick-guest-linux memory::tests::way_back_moves_inside_space_change"
        says "way_back moved outside Space::change"];
    /// `mprotect` leaves memory alone that nobody has used yet. So a thread that comes there just now gets a page by the old rights.
    ANewPageKeepsItsRights => ["carrick-ladder rights::a_touch_begins_before_the_rights_go"
        says "Reads with only 0 left"];
    /// A signal comes while `mmap` is at work, and the program hears of that and not where its new memory is.
    AMappingHearsOfASignal => ["carrick-ladder handlers::a_signal_in_the_middle_of_an_mmap"
        says "a handler begins right after a long mmap"];
    /// A program can't run a file from a mount that forbids it, but maps it as code.
    AnyMountsFilesAreCode => ["carrick-guest-linux mounting::tests::a_mount_says_whether_programs_run" says "mmap to run, and programs may run there: false"];
    /// The same with one more step: it maps the file to read, and then asks for the right to run it.
    CodeComesLater => ["carrick-guest-linux mounting::tests::a_mount_says_whether_programs_run" says "mprotect to run, and programs may run there: false"];
}
