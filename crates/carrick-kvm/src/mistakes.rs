//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// The embedder has a handler for the signal that kicks a CPU, and hears nothing of it. Then a CPU's thread takes
    /// what was sent to the embedder.
    HandlerNotSeen => ["carrick-kvm a_kick_signal_that_is_in_use_is_refused"
        says "somebody handles it"] only_on "x86_64";
    /// Somebody ignores the signal, so it is free. We refuse it all the same.
    IgnoredIsInUse => ["carrick-kvm a_kick_signal_that_is_in_use_is_refused"
        says "nobody handles it"] only_on "x86_64";
    /// KVM takes an image for memory like any other. Then only this process's own mapping refuses a write, and nobody hears
    /// that it was one.
    AnImageIsMemory => ["carrick-kvm an_image_can_be_read_and_run_but_not_written"
        says "nobody says that it was a write"] only_on "x86_64";
    /// An image was cut short, and the embedder hears only that some address is bad.
    NobodySaysWhatIsGone => ["carrick-kvm an_image_that_was_cut_short_breaks_only_its_machine"
        says "nobody says why"] only_on "x86_64";
    /// KVM can bring many pages at once, and the kernel doesn't hear of it. So each costs a trip.
    NobodyIsToldThatItBrings => ["carrick-kvm the_kernel_hears_whether_kvm_brings_images"
        says "what the kernel hears of this host"] only_on "x86_64";
    /// Half of what the kernel wanted comes one page after the other, and nobody ever asks for that again.
    OnlyHalfOfItComes => ["carrick-kvm cpu::tests::a_wanted_stretch_comes_whole_and_alone"
        says "the pages of the stretch"] only_on "x86_64";
    /// KVM can't bring any pages, and the kernel makes a trip for each stretch all the same.
    ANoIsALater => ["carrick-kvm a_kvm_that_never_brings_images_says_so"
        says "the kernel asks again and again"] only_on "x86_64";
    /// KVM is busy, or a signal waits for the CPU's thread, and that ends the machine.
    ALaterEndsTheMachine => ["carrick-kvm the_guest_goes_on_after_it_wanted_an_image"
        says "can't bring an image's pages"] only_on "x86_64";
    /// The host can't read a page that perhaps nobody needs, and the machine ends.
    ABadPageEndsTheMachine => ["carrick-kvm a_bad_page_that_nobody_uses_ends_nothing"
        says "a page that nobody uses ends the machine"] only_on "x86_64";
    /// The machine goes on, and the embedder doesn't hear that a file or a disk is broken.
    NobodyCountsABadPage => ["carrick-kvm a_bad_page_that_nobody_uses_ends_nothing"
        says "what the embedder hears of it"] only_on "x86_64";
    /// Whoever wants to stop the machine does so while KVM brings pages, and its signal is taken for one that is over.
    AWishTakesTheKick => ["carrick-kvm a_stop_waits_until_kvm_has_brought_the_pages"
        says "the guest goes on after it was stopped"] only_on "x86_64";
    /// The kernel names a wrong place, or KVM fails in a way that nobody knows, and nobody hears of it.
    AnyErrorIsALater => ["carrick-kvm a_request_that_goes_wrong_ends_the_machine"
        says "nobody hears of it"] only_on "x86_64";
    /// `sched_yield` alone, as it was. The thread waits for its turn on the CPU that refuses (#4436).
    OnlyYields => ["carrick-kvm leave::tests::a_thread_leaves_the_cpu_that_refuses"
        says "still on the CPU that refuses"] only_on "x86_64";
    /// The thread never comes back to that CPU, and the embedder's mask is lost.
    KeepsTheSmallMask => ["carrick-kvm leave::tests::a_thread_leaves_the_cpu_that_refuses"
        says "mask isn't what it was"] only_on "x86_64";
    /// Any CPU of the host will do.
    LeavesTheEmbeddersMask => ["carrick-kvm leave::tests::a_thread_stays_where_the_embedder_wants_it"
        says "outside the mask"] only_on "x86_64";
    /// The embedder has moved the thread meanwhile, and we undo it.
    PutsBackAnyway => ["carrick-kvm leave::tests::a_mask_that_somebody_sets_meanwhile_stays"
        says "somebody else's mask is gone"] only_on "x86_64";
    /// The host doesn't tell the thread its mask, and `leave` returns before the old one is back.
    AsksAndGivesUp => ["carrick-kvm leave::tests::the_old_mask_comes_back_if_nobody_may_ask_for_it"
        says "the thread keeps the small mask"] only_on "x86_64";
    /// Whoever reads a wreck finds no interrupt for the CPU that nobody woke.
    WaitingInterruptsAreHidden => ["carrick-kvm a_dead_cpu_shows_its_interrupts"
        says "it never shows"] only_on "x86_64";
    /// KVM doesn't know what it's asked for. So there is no CPU, and whoever wanted one hears why.
    KvmRefusesTheBeginning => ["carrick-kvm a_counter_begins_with_its_machine"
        says "KVM can't say when a CPU's counter begins"] only_on "x86_64";
    /// KVM refuses to say when a CPU's counter begins, and the CPU is made all the same, with the host's.
    ARefusedBeginningIsFine => ["carrick-kvm a_host_that_refuses_the_beginning_gets_no_cpu"
        says "a CPU whose counter begins anywhere"] only_on "x86_64";
    /// The counters of all other CPUs begin with the host's. A program goes on at another CPU, and time jumps.
    OnlyTheFirstCpuBegins => ["carrick-kvm two_cpus_differ_as_the_hosts_do"
        says "the machine's CPUs differ"] only_on "x86_64";
    /// The counters of all other CPUs are a hundred ticks ahead. That's a few dozen nanoseconds.
    TheOtherCpusAreAhead => ["carrick-kvm cpu::tests::every_cpu_begins_at_the_same_tick"
        says "what each CPU says"] only_on "x86_64";
    /// A kick and a look become one signal, and the CPU stops for the kick. So nobody answers the look, and it's called late.
    ALookWaitsForTheKick => ["carrick-kvm look::a_look_and_a_kick_may_come_together"
        says "the look has an answer"] only_on "x86_64";
    /// The address decides whether the kernel runs. A program that jumps into the kernel's half gives a place and a stack of its own choice.
    TheAddressSaysWhoRuns => ["carrick-kvm look::a_look_says_where_a_cpu_is"
        says "a program is no kernel"] only_on "x86_64";
    /// Whoever looks starts the second again that a CPU may be refused. So a machine that never gets in never ends.
    ALookEndsTheRefusals => ["carrick-kvm cpu::tests::looks_dont_keep_a_refused_cpu_alive"
        says "refused 2000 times"] only_on "x86_64";
    /// A CPU gives up although looks came between, and says only how often it was refused. That reads as if it had been in a row.
    WhatCameBetweenIsUnsaid => ["carrick-kvm cpu::tests::looks_dont_keep_a_refused_cpu_alive"
        says "it wasn't in a row"] only_on "x86_64";
}
