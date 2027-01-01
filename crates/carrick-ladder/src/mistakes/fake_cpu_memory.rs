//! What can go wrong in `fake_cpu_memory`, and who notices.
carrick_wire::mistakes! {
    /// A flush for this CPU only.
    FlushForgetsTheOthers => [
        "carrick-ladder a_stale_translation_is_used_until_the_flush"
            says "CPU 1 still has the old page",
        "carrick-ladder rows::a_mapping_takes_anothers_place" says "a page of before",
        "carrick-ladder rows::a_reader_never_sees_the_old_page" says "it reads the old page",
        "carrick-ladder futexes::a_futex_in_a_page_that_a_fork_copies" says "Loaded"];
    /// What a CPU finds after a flush is what is there when somebody has waited for it. So a flush that begins
    /// before the entries change looks right.
    AFlushLooksWhenItIsOver => ["carrick-ladder a_flush_is_for_what_changed_before_it"
        says "a flush reached what changed after it began"];
    /// Of two flushes that overlap, whichever ends last says what a CPU finds.
    AnOldFlushBringsItBack => ["carrick-ladder a_flush_is_for_what_changed_before_it"
        says "an old flush brought back an old page"];
    /// A flush that ends after a new page was published, and began before, says that nothing is there.
    AFlushTakesAwayANewPage => ["carrick-ladder a_flush_that_began_earlier_leaves_a_new_page"
        says "a page has gone that is there for everybody"];
    /// A CPU looks at an entry only when a program uses the page.
    NobodyLooksAhead => ["carrick-ladder a_cpu_may_look_before_a_page_is_used"
        says "didn't look before it used the page"];
    /// A copy lets go of the page before it has moved the bytes. Then a flush doesn't wait for it.
    ThePageIsLetGoTooEarly => ["carrick-ladder nobody_is_left_in_an_old_page"
        says "a copy went on in a page that was gone"];
    /// A CPU that has refused something finds the same old entry the next time.
    ARefusedEntryStays => [
        "carrick-ladder a_refusal_makes_one_cpu_look_again" says "goes on refusing",
        "carrick-ladder rows::the_last_one_keeps_the_page" says "a fault that never ends"];
    /// Whatever has changed at a page, a CPU finds it once it has refused something. Then a flush that comes too late never shows.
    AnyRefusalLooksAgain => [
        "carrick-ladder a_refusal_makes_one_cpu_look_again" says "it finds what nobody has told it",
        "carrick-ladder a_write_needs_the_right_to_write" says "wrote to a page that may only be read"];
    /// The same for whatever happens to a page after its right came back.
    ARaisedPageIsForgiven => ["carrick-ladder a_refusal_makes_one_cpu_look_again" says "nobody has flushed since it changed"];
    /// One CPU has refused something, and all of them find the new entry after that. Then no test would see that a CPU still has the
    /// old one.
    ARefusalIsForAll => ["carrick-ladder a_refusal_makes_one_cpu_look_again" says "looks again for another CPU"];
    /// A CPU that looks into the tables each time. A flush that is missing never shows.
    NothingIsRemembered => ["carrick-ladder a_stale_translation_is_used_until_the_flush"
        says "forgot the old page by itself"];
    /// A CPU that finds a new page at once, although nobody has published it.
    AnEmptyEntryIsReadAgain => ["carrick-ladder a_new_page_is_there_once_it_is_published"
        says "found what nobody has published"];
    /// A CPU that has found nothing sees at once what another one has published.
    NobodyNeedsABarrier => ["carrick-ladder a_new_page_is_there_once_it_is_published"
        says "CPU 1 has had no barrier"];
    /// A CPU that is refused looks at the page table no more, though the refusal was an exception. So a kernel that has seen that the page
    /// is there, and only asks again, does so for ever.
    ARefusalIsNoBarrier => ["carrick-ladder a_new_page_is_there_once_it_is_published" says "CPU 1 finds nothing",
        "carrick-ladder threads::a_word_that_comes_after_the_cpu_has_refused_it" says "the word was there"];
    /// A CPU never sees a new page before somebody has published it.
    NothingIsThereTooEarly => ["carrick-ladder a_new_page_may_be_there_too_early"
        says "never saw a page too early"];
    /// Whoever takes the kernel's entries in a first table for a program's doesn't notice.
    TheKernelsPartIsEmpty => ["carrick-ladder the_kernels_part_is_no_programs"
        says "passes, and should stop"];
    /// A CPU that runs what is in the frame now.
    NewCodeRunsAtOnce => ["carrick-ladder code_runs_as_it_was_published"
        says "ran code that nobody has published"];
    EveryPageMayBeWritten => ["carrick-ladder a_write_needs_the_right_to_write"
        says "wrote to a page that may only be read"];
    EveryPageMayRun => ["carrick-ladder a_page_that_may_not_run_faults"
        says "ran what may not run"];
    ACopyJumpsOverAHole => ["carrick-ladder a_copy_stops_at_a_hole"
        says "went on behind the hole"];
    /// A CPU that copies all bytes of a page at once. A test that takes four of them for one number passes then,
    /// and fails on an Apple M4.
    ACopyIsOnePiece => ["carrick-ladder a_copy_may_have_parts_of_two_pages"
        says "each copy had one page"];
}
