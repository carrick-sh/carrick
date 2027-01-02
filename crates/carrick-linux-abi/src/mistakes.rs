//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// No program may run from a mount, and `statfs` says nothing of it.
    StatfsForgetsNoexec => ["carrick-linux-abi a_file_system_says_what_it_is" says "a tree in memory: NeverRun"];
    /// `statfs` says of `/dev` that nobody can open a device there.
    NoDeviceOpensInDev => ["carrick-linux-abi a_file_system_says_what_it_is" says "Devices with 0 bytes"];
    /// A handler puts the program counter into the kernel's half. The program hears that its frame is bad, and not where it has gone.
    NobodyGoesToTheKernelsHalf => ["carrick-linux-abi forged_x86_and_arm64_frames_are_rejected"
        says "the program goes to 0xffff800000000000"];
    /// A program adds 2^64 - 1 to an eventfd's number, and doesn't hear that nobody can.
    AllOnesCanBeAdded => ["carrick-linux-abi what_is_in_an_eventfd" says "all ones"];
    /// `pidfd_open` takes a flag that nobody has given a meaning.
    PidfdOpenTakesAnyFlag => ["carrick-linux-abi what_pidfd_open_takes" says "0x1"];
    /// Two flags that each say who gets the signal, or one that nobody knows.
    PidfdSendSignalTakesAnyFlag => ["carrick-linux-abi what_pidfd_send_signal_takes" says "0x3"];
    /// The number of a child and its descriptor go to the same place, and the second one is written over the first.
    OnePlaceForBothWillDo => ["carrick-linux-abi what_a_record_asks_for" says "[(0, 101000)]"];
    /// `signalfd4` takes a flag that nobody has given a meaning.
    SignalfdTakesAnyFlag => ["carrick-linux-abi what_signalfd4_takes" says "0x1"];
    /// A signal comes from `sigqueue`, and whoever reads it from a signalfd doesn't hear its value.
    ASignalfdForgetsTheValue => ["carrick-linux-abi what_a_signalfd_says" says "SIGUSR1, -60"];
    /// `eventfd2` takes a flag that nobody has given a meaning.
    EventfdTakesAnyFlag => ["carrick-linux-abi what_eventfd2_takes" says "0x2"];
    /// `timerfd_create` takes a flag that nobody has given a meaning.
    TimerfdTakesAnyFlag => ["carrick-linux-abi what_a_timerfd_takes" says "0x1"];
    /// Somebody starts a container whose root nobody may change, and programs may.
    EveryRootIsWritable => ["carrick-linux-abi a_payload_says_whether_the_root_stays" says "what programs may do with the root"];
    /// A container's program begins at the root, whatever the image says.
    TheFolderGetsLost => ["carrick-linux-abi a_payload_says_where_the_program_is" says "where it is, and where it begins"];
    /// A payload may have more in it than it says.
    LeftOverPasses => ["carrick-linux-abi a_payload_with_something_left_over_is_refused"
        says "read takes what write never makes"];
    /// A part of a program is compared only with the one before it. That will do as long as the file has
    /// them in order.
    OnlyNeighboursMeet => ["carrick-linux-abi a_damaged_program_is_refused_and_never_panics"
        says "the rules say Err(Overlaps"];
    /// A program that can go anywhere is put where its file says, and that is where null pointers point.
    NobodyMovesIt => ["carrick-linux-abi a_damaged_program_is_refused_and_never_panics" says "the rules say Ok"];
    /// A program that starts where there is no code is refused. But its interpreter starts in its place.
    ItStartsInItsCode => ["carrick-linux-abi a_damaged_program_is_refused_and_never_panics" says "the rules say Ok"];
    /// A program that can go anywhere runs without the alignment that it asked for.
    NobodyAsksForTheAlignment => ["carrick-linux-abi a_damaged_program_is_refused_and_never_panics"
        says "the rules say Err(OutOfReach"];
    /// `AT_PHDR` says where a program's headers would be if it hadn't been moved.
    HeadersStayBehind => ["carrick-linux-abi a_moved_program_hears_where_it_is" says "its headers"];
    /// A program that only its group may run, or only everybody else, can be run by nobody.
    OnlyItsOwnerRunsIt => ["carrick-linux whoever_may_run_it_counts" says "mode 1 runs: false"];
    /// `clone`'s last two arguments come as on x86-64, on arm64 too. So the kernel takes a thread's own memory for
    /// the place where its number goes, and the other way round.
    ArmsArgumentsAsOnX86 => [
        "carrick-linux-abi each_cpu_has_its_own_order" says "clone on arm64",
        "carrick-guest-linux every_call_of_the_slice_has_a_place" says "Clone's arguments"
    ];
    /// `clone` for a fork, with something in the upper half of the register, is taken for another kind of `clone`.
    UpperHalfOfTheFlags => ["carrick-linux-abi what_a_fork_asks_of_clone" says "0x100000011"];
    /// Somebody asks for a thread that doesn't have its process's memory. That is no gap: Linux refuses it too.
    NoTwoFlagsAreRefused => ["carrick-linux-abi flags_that_dont_go_together" says "0x800"];
    /// `clone3` makes something of whatever nobody has given a meaning.
    CloneThreeTakesAnything => ["carrick-linux-abi what_a_record_asks_for" says "[(0, 10f00)]"];
    /// A number that no descriptor can have stands for a group of processes as well as any other.
    AnyNumberIsACgroup => ["carrick-linux-abi what_a_record_asks_for" says "(a, 80000000)"];
    /// `clone3` has a stack's lowest address, and the child begins right there. Its first call writes below it.
    TheStackBeginsAtItsLowestAddress => ["carrick-linux-abi what_a_record_asks_for" says "(5, 70000000)"];
    /// `waitid` with `WNOHANG` alone asks for nothing at all, and doesn't hear EINVAL.
    AWaitForNothing => ["carrick-linux-abi how_a_wait_goes" says "0x0 for waitid"];
    /// `kill(-1)` and `wait4(-1)` are for group 1 alone.
    EverybodyIsGroupOne => ["carrick-linux-abi whom_a_number_means" says "-1 is Some(Everybody)"];
    /// Bit 0 of a set is for signal 0, which doesn't exist, and signal 64 has no bit of its own.
    ASetBeginsWithSignalZero => ["carrick-linux-abi a_set_has_a_bit_for_each_signal" says "signal 1 is"];
    /// A program may ask for a time with a second or more in its nanoseconds, and gets a longer one.
    ASecondOfNanoseconds => ["carrick-linux-abi a_time_has_less_than_a_second_of_nanoseconds"
        says "0 s, 1000000000 ns"];
    /// The same for a timer, which has microseconds.
    ASecondOfMicroseconds => ["carrick-linux-abi a_timer_has_less_than_a_second_of_microseconds"
        says "[0, 0, 5, 1000000]"];
    /// A timer's number has something in the upper half of the register, where Linux doesn't look. The program hears EINVAL.
    ATimersNumberIsAWholeRegister => ["carrick-linux-abi only_the_low_half_names_a_timer" says "0x100000000"];
    /// Less than half a second is left of an alarm, and `alarm` says that there was none.
    NothingIsLeftOfHalfASecond => ["carrick-linux-abi alarm_answers_in_whole_seconds" says "1 ms"];
    /// Each negative number is the clock of some process. So a program hears that nobody has written it, and there is no such clock.
    AnyNegativeNumberIsAClock => ["carrick-linux-abi a_number_is_a_clock_or_isnt" says "clock 0xfffffffb"];
    /// A program sleeps until the clock shows a time. It sleeps for that long instead.
    AnAbsoluteTimeCountsFromNow => [
        "carrick-linux-abi only_one_flag_says_until_when" says "flags 0x1",
        "carrick-ladder sleeping::a_sleep_ends_with_its_tick_and_not_before" says "until: a tick too late"];
    /// `gettimeofday` gives a time with nanoseconds where a program expects microseconds.
    MicrosecondsAreNanoseconds => ["carrick-linux-abi an_older_call_says_less_of_the_same_time" says "999 ns"];
    /// `select` refuses a second and more in its microseconds, as `ppoll` does with nanoseconds.
    TooManyMicrosecondsAreNone => ["carrick-ladder selects::the_time_of_a_select_ends_with_its_tick" says "[1, 2000000]"];
    /// Something above the low half of a count says that there are too many records.
    UpperHalfOfACount => ["carrick-guest-linux each_call_counts_its_records_in_its_own_way"
        says "4294967296 pieces at 0xffffffffffffffff"];
    /// `writev` and `poll` take more records than Linux does.
    NoLimitToACount => ["carrick-guest-linux each_call_counts_its_records_in_its_own_way"
        says "1001 descriptors at 0x1000"];
    /// Whoever opens a file with access 3 may read it and write to it.
    ThreeIsReadAndWrite => ["carrick-linux-abi a_file_is_open_for_reading_or_writing" says "3 is Neither"];
    /// `F_SETFL` can't take `O_NONBLOCK` away any more.
    AFlagStaysSet => ["carrick-linux-abi a_flag_is_set_or_not" says "without"];
    /// `O_CLOEXEC` gets lost, and nobody hears of it.
    HalfOfTheOpenFlags => ["carrick-linux-abi a_flag_is_set_or_not" says "got lost"];
    /// `O_NOFOLLOW` changes nothing.
    NoFollowFollows => ["carrick-guest-linux open::tests::open_says_what_linux_said" says "to_file, set 0b00010000"];
    /// With `O_CREAT` and `O_EXCL`, a link that leads nowhere is followed, and a new file is where it points to.
    ALinkToNothingIsNew => ["carrick-guest-linux open::tests::open_says_what_linux_said" says "to_nothing, set 0b00000011"];
    /// `pipe2` makes a pipe although it doesn't know what it was asked for.
    PipeTakesAnyFlag => ["carrick-linux-abi a_call_knows_its_own_flags" says "pipe2"];
    /// `dup3` the same.
    Dup3TakesAnyFlag => ["carrick-linux-abi a_call_knows_its_own_flags" says "dup3"];
    /// `splice` moves bytes although it doesn't know what it was asked for.
    SpliceTakesAnyFlag => ["carrick-linux-abi a_splice_takes_four_flags" says "flags 0x10"];
    /// `copy_file_range` the same, and it has no flag at all.
    ACopyTakesAnyFlag => ["carrick-linux-abi a_copy_takes_no_flag" says "flags 0x1"];
    /// `sendfile` is asked for more bytes than any file has, and sends what there is.
    AnyLengthIsSent => ["carrick-linux-abi a_place_and_a_length" says "sendfile and splice, 0 and 0xffffffffffffffff"];
    /// `copy_file_range` is asked for so many bytes that the place behind them is a small number again, and nobody notices.
    ACopyIsNeverTooLong => ["carrick-linux-abi a_place_and_a_length" says "copy_file_range, 1 and 0xffffffffffffffff"];
    /// A long name has 16 letters, and no zero behind them.
    ANameWithoutItsZero => ["carrick-linux-abi a_name_has_15_letters_at_most" says "sixteen letters!"];
    /// `arch_prctl` takes the thread pointer for the other one.
    FsIsGs => ["carrick-ladder a_program_sets_its_thread_pointers" says "the first wrong one is"] only_on "x86_64";
    /// A process has said that no program gives it new rights, and takes that back.
    ThereIsAWayBack => [
        "carrick-linux-abi a_process_can_only_say_no_to_new_rights" says "0x0",
        "carrick-ladder programs_from_the_manuals" says "no_new_privs: not as on Linux"];
    /// `prctl` takes anything where it wants a 0. A later Linux may mean something by it.
    NobodyWantsAZero => [
        "carrick-linux-abi a_process_can_only_say_no_to_new_rights" says "0x1 behind it",
        "carrick-ladder programs_from_the_manuals" says "new_code: not as on Linux"];
    /// A child's timers may be as late as those of the first process, whatever its parent has said.
    AChildsTimersBeginAnew => [
        "carrick-linux-abi a_child_and_the_next_program_have_most_of_it" says "a child's timers",
        "carrick-ladder programs_from_the_manuals" says "itself: not as on Linux"];
    /// After an `execve` a process has said nothing about itself.
    ANewProgramSaysNothing => [
        "carrick-linux-abi a_child_and_the_next_program_have_most_of_it" says "what the next program has",
        "carrick-ladder programs_from_the_manuals" says "itself: not as on Linux"];
    /// A process keeps its capabilities as another user, although only its last program wanted that.
    ANewProgramKeepsItsRights => [
        "carrick-linux-abi a_child_and_the_next_program_have_most_of_it" says "what the next program has",
        "carrick-ladder programs_from_the_manuals" says "itself: not as on Linux"];
    /// A 0 lets no timer be late, and there is no way back.
    NoTimeIsATime => [
        "carrick-linux-abi a_child_and_the_next_program_have_most_of_it" says "itself goes back",
        "carrick-ladder programs_from_the_manuals" says "itself: not as on Linux"];
    /// Only the low half of a signal at a parent's end counts, as with `kill`.
    HalfASignalWillDo => ["carrick-linux-abi an_operation_takes_only_its_numbers" says "a signal at its parent's end 0x100000001"];
    /// Any number but 0 is a yes, whoever asks.
    AnyNumberKeepsThem => [
        "carrick-linux-abi an_operation_takes_only_its_numbers" says "whether it keeps its rights 0x2",
        "carrick-ladder programs_from_the_manuals" says "prctl-capabilities: not as on Linux"];
    /// A program asks for capabilities until there are no more, and there are always more.
    ThereAreMoreCapabilities => [
        "carrick-linux-abi an_operation_takes_only_its_numbers" says "a capability 0x29",
        "carrick-ladder programs_from_the_manuals" says "prctl-capabilities: not as on Linux"];
    /// Root in a container hears that it may do anything. So it tries, and nobody has written that.
    RootMayDoAnything => [
        "carrick-linux-abi root_has_dockers_capabilities" says "0x1ffffffffff",
        "carrick-ladder carrick_gives_a_program_dockers_capabilities" says "carrick's, and Docker's",
        "carrick-ladder programs_from_the_manuals" says "itself: not as on Linux"];
    /// A process gets no new code, takes that back, and then it does.
    NewCodeComesBack => [
        "carrick-linux-abi whoever_gets_no_new_code_gets_none_any_more" says "Never, and then May",
        "carrick-ladder programs_from_the_manuals" says "new_code: not as on Linux"];
    /// A process says that only it gets no new code, and its children don't get any either.
    ItsChildrenMayNotEither => [
        "carrick-linux-abi whoever_gets_no_new_code_gets_none_any_more" says "a child, ",
        "carrick-ladder programs_from_the_manuals" says "prctl-memory: not as on Linux"];
    /// A process says that nothing new becomes code in the memory that it has now. After its `execve` that is still so for the next program.
    TheNextProgramMayNotEither => [
        "carrick-linux-abi whoever_gets_no_new_code_gets_none_any_more" says "the next program, ",
        "carrick-ladder programs_from_the_manuals" says "new_code: not as on Linux"];
    /// A program says that its children may get new code, and nothing about itself. Linux finds nothing in that, and says so.
    OnlyChildrenMay => [
        "carrick-linux-abi an_operation_takes_only_its_numbers" says "whether it gets new code 0x2",
        "carrick-ladder programs_from_the_manuals" says "prctl-memory: not as on Linux"];
    /// Whoever asks `prctl` for operation 1000 finds a gap in carrick, and Linux has none there either.
    EveryNumberIsLinuxs => [
        "carrick-linux-abi an_unknown_operation_is_far_behind_all_others" says "operation 0x3e8",
        "carrick-guest-linux calls::another_operation_of_prctl_is_counted" says "gaps in carrick"];
    /// `setuid(-1)` is for user 4294967295.
    MinusOneIsSomebody => [
        "carrick-linux-abi minus_1_is_nobody" says "user 0xffffffff",
        "carrick-ladder programs_from_the_manuals" says "users: not as on Linux"];
    /// A program has room for half a word, and gets a whole one.
    HalfAWordWillDo => [
        "carrick-linux-abi there_is_room_for_the_cpus_or_not" says "0x1",
        "carrick-ladder programs_from_the_manuals" says "sched_getaffinity: not as on Linux"];
    /// So much room that its bits don't fit in 32 bits is taken for enough.
    NoBitIsTooMany => [
        "carrick-linux-abi there_is_room_for_the_cpus_or_not" says "0x20000000",
        "carrick-ladder programs_from_the_manuals" says "sched_getaffinity: not as on Linux"];
    /// A program that nobody has said anything about finds a Linux without `rseq`.
    RseqIsOffAtFirst => [
        "carrick-linux-abi everything_is_on_unless_somebody_says_so" says "Rseq at first",
        "carrick-ladder cases_that_run_already_n_r" says "rseq: not as on Linux"];
    /// A thread has a sequence and isn't in it, and is sent out of it all the same.
    SentBackOutsideIt => ["carrick-linux-abi a_thread_is_in_the_middle_or_not" says "at 0xfff, with 0x20 bytes from 0x1000 on"];
    /// `getrandom` gives random bytes of a kind that it doesn't know.
    GetrandomTakesAnyFlag => ["carrick-linux-abi a_call_knows_its_own_flags" says "getrandom"];
    /// `poll` says that whatever was asked for is ready.
    OnlyAddsThemAll => ["carrick-linux-abi a_record_has_a_flag_or_not" says "only"];
    /// A stack for signals that is disabled and in use at the same time.
    DisabledAndOnIt => ["carrick-linux-abi a_stack_is_wanted_or_not" says "flags 0x3"];
    /// `waitid` for child 0 is taken for the caller's own group, as with `wait4`.
    ZeroIsAChild => ["carrick-linux-abi whom_waitid_means" says "1 and 0x0"];
    /// `setpgid(-1, 0)` says that there is no such process. Linux looks at the group first, and that is -1 too.
    NobodysOwnGroup => ["carrick-linux-abi whom_setpgid_means" says "-1 to 0"];
    /// A parent that asks how its child ended hears that signal 7 killed it, and not that its code was 7.
    ACodeLooksLikeASignal => ["carrick-linux-abi a_parent_hears_how_its_child_ended" says "after code"];
    /// A parent hears that its child has stopped, and `WIFSIGNALED` says that the signal has ended it.
    AStopLooksLikeAnEnd => ["carrick-linux-abi a_parent_hears_how_its_child_ended" says "after a stop"];
    /// An address keeps only its low half. Every test program that is small enough goes on working.
    HalfOfAnAddress => ["carrick-guest-linux an_address_is_in_the_user_half" says "0x7fff00001000"];
    /// A program maps memory to run code in, and can't run it.
    MappedCodeCantRun => ["carrick-linux-abi rights_as_mmap_and_mprotect_take_them" says "mmap takes 0x4"];
    /// `mprotect` changes something although it doesn't know what it was asked for.
    MprotectTakesAnyRight => ["carrick-linux-abi rights_as_mmap_and_mprotect_take_them" says "mprotect takes 0x10"];
    /// The last bytes of a mapping that aren't a whole page aren't there.
    AByteMoreIsNoPage => ["carrick-linux-abi a_length_is_in_whole_pages" says "1 bytes"];
    /// A length that wraps around once it's in large pages is only too long.
    ALargeLengthNeverWraps => ["carrick-linux-abi a_length_in_large_pages" says "0xffffffffffe00001 bytes",
        "carrick-ladder every_listed_program_ran" says "orders: OutputMismatch"];
    /// A file is mapped from another place than the program has said.
    AnyOffsetWillDo => ["carrick-linux-abi an_offset_is_a_whole_page" says "offset 0x1"];
    /// A mapping of a file may begin so far behind its start that no file reaches there.
    AFileHasRoomForAnything => ["carrick-linux-abi a_file_ends_before_its_last_place" says "Pages(2) from MapOffset(Pages(2251799813685246))"];
    /// A program asks for flags to be looked at with `MAP_SHARED_VALIDATE`, and nobody does.
    ValidateTakesAnything => ["carrick-linux-abi validate_knows_some_flags" says "kind 3 with bit 9",
        "carrick-guest-linux memory::tests::a_mistake_with_a_file_is_linuxs" says "Errno(95)",
        "carrick-ladder programs_from_the_manuals" says "mapflags: not as on Linux"];
    /// `MAP_SHARED_VALIDATE` lets pass on arm64 what is a flag on x86-64 alone.
    Arm64HasX86sMapFlags => ["carrick-linux-abi validate_knows_some_flags" says "kind 3 with bit 6 and 0x0 on arm64"];
    /// `munmap` and `mprotect` refuse an address with a mark in its top byte, on arm64 too.
    AMarkIsAnAddress => ["carrick-linux-abi only_arm64_has_marks" says "0xff00000000001000 on arm64"];
    /// `MAP_FIXED_NOREPLACE` is taken for `MAP_FIXED`, and replaces what was there.
    NoreplaceReplaces => ["carrick-linux-abi what_the_flags_of_mmap_say" says "where 0x100022 goes"];
    /// `MAP_SHARED_VALIDATE` accepts a flag that it is there to refuse.
    ValidateKnowsAnonymous => ["carrick-linux-abi what_the_flags_of_mmap_say" says "0x3 of zeros"];
    /// Large pages without a file have the kinds that small ones have.
    LargePagesAreNoFile => ["carrick-linux-abi what_the_flags_of_mmap_say" says "0x3 of large pages",
        "carrick-ladder programs_from_the_manuals" says "mapflags: not as on Linux"];
    /// A file can be mapped as `MAP_DROPPABLE`, and so can large pages.
    AFileCanBeDropped => ["carrick-linux-abi what_the_flags_of_mmap_say" says "what 0x8 is",
        "carrick-ladder programs_from_the_manuals" says "mapflags: not as on Linux"];
    /// A program that waives the promise of memory gets the limit all the same.
    NoreserveIsForgotten => ["carrick-linux-abi what_the_flags_of_mmap_say" says "whether 0x4022 wants a promise"];
    /// `mremap` takes `MREMAP_FIXED` for the program's leave to move a mapping. That is `MREMAP_MAYMOVE`.
    APlaceIsLeaveToMove => ["carrick-linux-abi what_the_flags_of_mremap_say" says "0x2"];
    /// `madvise` looks at all of its advice. Linux looks at the low half.
    AdviceHasTwoHalves => ["carrick-linux-abi what_the_advice_of_madvise_says" says "advice 0x100000000"];
    /// Advice that Linux doesn't know is as good as any that does nothing.
    AnyAdviceWillDo => ["carrick-linux-abi what_the_advice_of_madvise_says" says "advice 0x5"];
    /// `close_range` from 9 to 8 answers 0, as if it had closed something.
    NothingIsARange => ["carrick-linux-abi a_range_of_descriptors" says "9 to 8"];
    /// Sockets go, and the internet stays without them.
    ANeedIsForgotten => ["carrick-linux-abi a_need_that_is_off_is_named" says "without sockets"];
    /// A host that knows more features than the kernel switches one of them off, and the program has it all the same.
    AnUnknownFeatureIsOff => ["carrick-linux-abi a_payload_with_senseless_features_is_refused" says "0x8000"];
    /// A program can hold SIGKILL back, or have it handled. The programs of the manual pages notice it too, but `kill` is the
    /// first of them and never ends then. That says nothing about the reason, and takes a minute.
    AnySignalCanBeHeldBack => [
        "carrick-ladder a_mask_is_remembered" says "carrick's answers to",
        "carrick-ladder an_action_is_remembered" says "carrick's answers to"];
    /// `SIG_BLOCK` forgets which signals were held back before.
    ABlockForgetsTheOthers => [
        "carrick-ladder a_mask_is_remembered" says "carrick's answers to",
        "carrick-ladder programs_from_the_manuals" says "rt_sigprocmask: not as on Linux"];
    /// A program that asks which flags of an action there are hears that it has them all.
    EveryActionFlagIsKept => [
        "carrick-ladder an_action_is_remembered" says "carrick's answers to",
        "carrick-ladder programs_from_the_manuals" says "rt_sigaction: not as on Linux"];
    /// A stack for signals may be too short for one.
    AnyStackIsLongEnough => [
        "carrick-ladder another_stack_is_remembered" says "carrick's answers to",
        "carrick-ladder programs_from_the_manuals" says "sigaltstack: not as on Linux"];
    /// A thread is on its other stack although not a byte is free there.
    AFullStackIsInUse => ["carrick-linux-abi a_full_stack_isnt_in_use" says "sp 0 from its base"];
    /// `linkat` gives the name to what a link leads to, and nobody has asked for that.
    ASecondNameFollowsALink => ["carrick-linux-abi linkat_follows_only_if_asked" says "linkat with 0x0"];
    /// `newfstatat` with `AT_SYMLINK_NOFOLLOW` says what a link leads to.
    ALinkIsItsTarget => ["carrick-linux-abi each_call_knows_its_own_flags_of_a_path" says "newfstatat with 0x100"];
    /// A program asks `fstatat` of a descriptor with a flag that nobody knows, and doesn't hear that. Linux 7.0 is like this, and 6.12
    /// isn't.
    AnEmptyPathTakesAnyFlag => ["carrick-guest-linux attributes::tests::which_mistake_comes_first" says "empty, and an unknown flag"];
    /// A program can give advice that nobody knows, and hears that all is well.
    AnyAdviceIsGood => ["carrick-linux-abi there_are_six_kinds_of_advice" says "advice 0x6"];
    /// A mode with more bits than there are seems to be a good one, and a program gets all of them.
    AModeHasMoreBits => ["carrick-linux-abi a_mode_has_no_more_bits" says "0o300644"];
    /// A file from before 1970 seems to be from after it, by a second or two.
    TimesBefore1970AreMirrored => ["carrick-linux-abi a_time_before_1970_counts_forwards_too" says "-1 ns"];
    /// `statx` says that it knows when a file was made, and gives 1970.
    AMaskPromisesMore => ["carrick-guest-linux attributes::tests::linux_said_it_of_each_file" says "has filled: "];
    /// The limit that holds can be above the one that it can't go over.
    SoftAboveHard => ["carrick-ladder a_limit_is_remembered" says "carrick's answers to"];
    /// A program takes itself a higher limit than it was given.
    AnybodyRaisesALimit => ["carrick-ladder a_limit_is_remembered" says "carrick's answers to"];
    /// A program hears that its own headers aren't in memory. So it finds none of its thread's own variables.
    NoProgramHeaders => [
        "carrick-linux-abi a_program_can_read_its_first_stack" says "where its headers are",
        "carrick-ladder the_first_stack_is_linuxs" says "what carrick says for AuxKey(3)"];
    /// An arm64 program that looks for a register that Linux keeps to itself finds 0 there.
    EveryIdRegisterAnswers => ["carrick-linux-abi a_program_hears_of_one_cpu" says "the registers with an answer"];
    /// The registers of an arm64 CPU say that it has CRC32, and the auxiliary vector says nothing of it.
    TheVectorForgetsOne => ["carrick-linux-abi a_program_hears_of_one_cpu" says "the vector and the registers"];
    /// A script's first line is cut off after 255 bytes, and what is left of a name runs, if there is such a file.
    ALineIsReadToItsEnd => ["carrick-linux-abi a_name_that_was_cut_off_runs_nothing" says "254 letters"];
    /// A file names two interpreters, and the second one runs it.
    TheLastInterpreterCounts => ["carrick-linux-abi the_first_interpreter_counts" says "where the name is"];
    /// A process sets 2 for whether it may leave a core file, which only Linux itself may, and doesn't hear EINVAL.
    /// `a_process_may_leave_a_core_or_not` notices it too, but only Linux has that test.
    TwoIsAYes => ["carrick-ladder programs_from_the_manuals" says "dumpable: not as on Linux"];
    /// A machine that has just started says that it's up for 0 seconds.
    ASecondCountsOnceItIsOver => [
        "carrick-linux-abi a_machine_says_what_it_is" says "how long it's up",
        "carrick-ladder a_program_hears_what_its_machine_has" says "how long it's up"];
    /// An x86-64 signal frame is placed directly below `rsp`, overwriting the 128-byte leaf red zone.
    TheRedZoneIsWrittenOver => [
        "carrick-linux-abi x86_frame_leaves_red_zone_untouched" says "red zone"];
    /// A signal's frame lies in two pieces, and whoever wants a place in the second one counts it from the start of the whole frame.
    TheRestBeginsAtTheStart => [
        "carrick-linux-abi arm64_frame_lies_in_two_pieces" says "there is room for it in two pieces",
        "carrick-guest-linux signal::deliver::tests::a_long_frame_lies_in_two_pages" says "a frame in two pieces"];
    /// `rt_sigreturn` accepts forbidden processor flags (`RFLAGS` bits on x86-64, privilege/DAIF bits in `pstate` on arm64).
    AFrameMaySetAnyFlag => [
        "carrick-linux-abi rt_sigreturn_filters_or_rejects_forbidden_flags" says "allowed forbidden",
        "carrick-ladder cases_that_run_already_a_e" says "bad_frames: not as on Linux"];
    /// A frame may end just where the other stack does. x86-64 Linux says that it has no room there.
    AFrameMayFillItsStack => [
        "carrick-linux-abi x86_and_arm64_altstack_bounds_follow_each_cpu" says "it ends just where the stack does"];
    /// AMD's CPUs have one bit more in `MXCSR`. A program has set it, and ends when its handler returns.
    EveryCpuHas16Bits => [
        "carrick-linux-abi forged_x86_and_arm64_frames_are_rejected" says "bit 17 of a CPU that has it"];
    /// The room for a handler is that of a CPU with AVX and no more, whatever the CPU says.
    EveryCpuHasJustAvx => [
        "carrick-linux-abi x86_frame_and_minsigstksz_follow_cpuid_xsave_size" says "no AVX (x87+SSE)"];
    /// A frame says that its `ss` doesn't count, and `rt_sigreturn` refuses it for that one all the same.
    EverySsCounts => [
        "carrick-linux-abi an_x86_frame_may_be_loose" says "flags 0x3, cs 0x33 and ss 0x0",
        "carrick-ladder cases_that_run_already_f_m" says "loose_frames: not as on Linux"] only_on "x86_64";
    /// A frame says that its `ss` counts, and `rt_sigreturn` takes any.
    NoSsCounts => [
        "carrick-linux-abi an_x86_frame_may_be_loose" says "flags 0x7, cs 0x33 and ss 0x0",
        "carrick-ladder cases_that_run_already_f_m" says "loose_frames: not as on Linux"] only_on "x86_64";
    /// The privilege level in a frame's segments counts too, though Linux sets that itself.
    ASegmentsLevelCounts => [
        "carrick-linux-abi an_x86_frame_may_be_loose" says "flags 0x7, cs 0x33 and ss 0x28",
        "carrick-ladder cases_that_run_already_f_m" says "loose_frames: not as on Linux"] only_on "x86_64";
    /// The 512 bytes of `fxsave` have to lie at a multiple of 64, as whole registers do.
    ShortRegistersLieAsWholeOnes => [
        "carrick-linux-abi an_x86_frame_may_be_loose" says "short ones, 16 bytes behind",
        "carrick-ladder cases_that_run_already_f_m" says "loose_frames: not as on Linux"] only_on "x86_64";
    /// Whole registers may lie at a multiple of 16. The CPU wouldn't take them from there.
    WholeRegistersLieAnywhere => [
        "carrick-linux-abi an_x86_frame_may_be_loose" says "whole registers, 16 bytes behind",
        "carrick-ladder cases_that_run_already_f_m" says "loose_frames: not as on Linux"] only_on "x86_64";
    /// A handler has taken a kind of registers out of its frame, in the word that is the kernel's own. It comes back all the same.
    NobodyAsksWhichKinds => [
        "carrick-linux-abi an_x86_frame_says_which_kinds_come_back" says "xfeatures 0x0 and XSTATE_BV 0x0",
        "carrick-ladder cases_that_run_already_f_m" says "kinds_in_frames: not as on Linux"] only_on "x86_64";
    /// A frame has no SSE, and its `MXCSR` comes back all the same.
    TheFramesMxcsrAlwaysCounts => [
        "carrick-linux-abi an_x86_frame_says_which_kinds_come_back" says "xfeatures 0x0 and XSTATE_BV 0x0",
        "carrick-ladder cases_that_run_already_f_m" says "kinds_in_frames: not as on Linux"] only_on "x86_64";
    /// `rt_sigreturn` refuses a frame for a value of `MXCSR` that nobody would load.
    AnUnusedMxcsrIsRefused => [
        "carrick-linux-abi an_x86_frame_says_which_kinds_come_back" says "xfeatures 0x0 and an MXCSR that no CPU takes",
        "carrick-ladder cases_that_run_already_f_m" says "kinds_in_frames: not as on Linux"] only_on "x86_64";
    /// A frame has no kind that needs `MXCSR`, and then its last mark is missing. So all of `fxsave` counts, and nobody has looked at that
    /// value. The program goes on without the bits that its CPU doesn't know, and on Linux it gets SIGSEGV.
    AnImpossibleMxcsrIsTaken => [
        "carrick-linux-abi an_x86_frame_says_which_kinds_come_back" says "without the last mark, and no CPU takes its MXCSR",
        "carrick-ladder cases_that_run_already_f_m" says "kinds_in_frames: not as on Linux"] only_on "x86_64";
    /// A frame's registers have lost their end, so only the first 512 bytes count, and `rt_sigreturn` wants them where whole ones lie.
    RegistersWithoutAnEndAreWhole => [
        "carrick-linux-abi an_x86_frame_may_be_loose" says "some without an end, 16 bytes behind",
        "carrick-ladder cases_that_run_already_f_m" says "loose_frames: not as on Linux"] only_on "x86_64";
    /// A program may ask for groups with a negative room.
    LessThanNoRoomIsRoom => [
        "carrick-linux-abi how_much_room_there_is_for_groups" says "room for -1 groups",
        "carrick-ladder programs_from_the_manuals" says "getgroups: not as on Linux"];
    /// A program asks for a family of sockets with a number that no Linux knows, and hears that this one lacks it. On Linux its type isn't
    /// looked at then.
    AnyNumberIsAFamily => ["carrick-linux-abi a_family_has_a_small_number" says "family 0x2e"];
    /// `SOCK_PACKET` is the last type. Whoever counts one too few says EINVAL for it.
    ThePacketIsNoType => ["carrick-linux-abi there_are_so_many_types" says "type 10 with 0o0"];
    /// socket(2) takes flags that Linux doesn't know, and only then looks for the family.
    ASocketTakesAnyFlag => [
        "carrick-linux-abi only_two_flags_stand_beside_a_type" says "a type of 0x10",
        "carrick-ladder programs_from_the_manuals" says "no_sockets: not as on Linux"];
    /// A program asks for a protocol with a negative number, and hears that there isn't this one. On Linux the number means nothing.
    AnyNumberIsAProtocol => ["carrick-linux-abi a_protocol_is_for_a_stream_or_not" says "protocol 0x107"];
    /// accept4(2) takes flags that Linux doesn't know, and a program that asks whether there are new ones hears yes.
    AnAcceptTakesAnyFlag => ["carrick-linux-abi an_accept_takes_two_flags" says "a flag of 0x1"];
    /// A program asks for port 80, and gets port 20480.
    APortIsAsTheCpuHasIt => ["carrick-linux-abi an_address_lies_as_ip_says" says "port 80"];
    /// A program forgets the family of its address. Linux says so at a bind, but for an address that means all.
    NoFamilyIsIpv4 => ["carrick-linux-abi a_family_may_be_missing_for_all_addresses" says "127.0.0.1 without a family"];
    /// A program passes 15 bytes of an address.
    HalfAnAddressIsEnough => ["carrick-linux-abi an_address_has_so_many_bytes" says "0 bytes are an address"];
    /// A program passes an address of 129 bytes, and Linux knows none that is so long.
    AnAddressHasAnyLength => ["carrick-linux-abi an_address_has_so_many_bytes" says "a length of 0x81"];
    /// A program says that it has room for -1 bytes. All of an address goes there.
    LessThanNoRoomForAnAddress => ["carrick-linux-abi room_is_never_negative" says "room for 0x80000000"];
    /// `listen(1)` lets one client wait, and two on Linux.
    AQueueIsAsLongAsItSays => ["carrick-linux-abi a_queue_has_room_for_one_more" says "a backlog of 0x1"];
    /// A program sets an option with one byte of its value.
    AnOptionHasAnyLength => ["carrick-linux-abi an_option_is_a_number_at_least" says "a value of 0x0 bytes"];
    /// A program switches SO_LINGER off, and the seconds that it has asked for before are gone.
    ALingerThatIsOffHasSeconds => ["carrick-linux-abi a_linger_keeps_its_seconds" says "off"];
    /// A program gives its close three seconds, and the close throws everything away.
    AnyLingerBreaksOff => ["carrick-linux-abi only_no_time_breaks_off" says "3 seconds"];
    /// `SO_RCVTIMEO` with a million microseconds is a second, and no mistake.
    ALimitHasAnyMicroseconds => ["carrick-linux-abi a_limit_is_what_linux_makes_of_it" says "a million microseconds"];
    /// A program lets its reads wait for less than no time, and they wait for ever.
    LessThanNoTimeIsForEver => ["carrick-linux-abi a_limit_is_what_linux_makes_of_it" says "-1 second"];
    /// `SO_RCVTIMEO` with nothing but zeros takes a limit away. No read waits any more.
    NoTimeIsALimit => ["carrick-linux-abi a_limit_is_what_linux_makes_of_it" says "no time"];
    /// A program hears that it could write to an image, and finds out otherwise.
    AnImageCanBeWritten => ["carrick-linux-abi a_file_system_says_what_it_is" says "Image with 0 bytes"];
    /// The size of a file system is in bytes, and Linux counts blocks.
    BlocksAreBytes => ["carrick-linux-abi a_file_system_says_what_it_is" says "Image with 4096 bytes"];
    /// `FUTEX_WAKE` and others that name the wall clock are taken. Linux has none, and says ENOSYS.
    EveryOperationHasAClock => ["carrick-linux-abi an_operation_says_what_it_is" says "is there"];
    /// Whoever wakes nobody wakes nobody. Linux wakes one.
    ZeroWakesNobody => ["carrick-linux-abi whoever_wakes_nobody_wakes_one" says "0 wakes one"];
    /// Whoever wakes only sleepers with some bits wakes the others too.
    BitsDontMatter => ["carrick-linux-abi whoever_has_the_same_bit_meets" says "they have no bit together"];
    /// The two small numbers of `FUTEX_WAKE_OP` have 12 bits, and the highest one is taken for 2048.
    TwelveBitsHaveNoSign => ["carrick-linux-abi a_change_is_made_and_asks" says "-1"];
    /// The most memory that a program had is in KiB, and it hears of bytes.
    MemoryIsCountedInBytes => ["carrick-linux-abi a_usage_has_each_number_in_its_place" says "left == right"];
    /// A program hears how often it has slept where it looks how often it gave way, and the other way round.
    TheSwitchesAreMixedUp => ["carrick-linux-abi a_usage_has_each_number_in_its_place" says "left == right"];
    /// Whoever asks for its children with the low half of -1, as a C library may, asks for nobody.
    ChildrenAreAWholeRegister => ["carrick-linux-abi whose_usage_is_an_int" says "left == right"];
    /// `epoll_create1` takes flags that Linux doesn't know.
    ASetTakesAnyFlag => ["carrick-linux-abi epoll::tests::a_set_takes_what_linux_takes" says "bit 0"];
    /// A program has room for no event, and hears that nothing has come.
    ASetHasRoomForNone => ["carrick-linux-abi epoll::tests::a_set_takes_what_linux_takes" says "a size of 0"];
    /// What `epoll_ctl` does is a C `int`, and somebody looks at the whole register.
    AChangeIsAWholeRegister => ["carrick-linux-abi epoll::tests::a_change_is_an_int" says "1 and 2^32 more"];
    /// `EPOLLEXCLUSIVE` is taken beside `EPOLLPRI`, and for a file that is watched already.
    ExclusiveGoesWithAll => ["carrick-linux-abi epoll::tests::exclusive_goes_with_few" says "EpollEvent(2)"];
    /// `EPOLLONESHOT` counts for nothing.
    OneShotIsLikeTheOthers => ["carrick-linux-abi epoll::tests::a_file_is_asked_for_what_poll_has" says "OnceAsked"];
    /// The two halves of a program's number stand the wrong way round. On x86-64 an event has no gap, so they are two numbers here.
    TheHalvesAreMixedUp => ["carrick-linux-abi epoll::tests::an_event_is_as_long_as_the_cpus" says "left == right"];
    /// A new file has every right that somebody asked for, whatever the program's umask says.
    NobodyAsksTheMask => ["carrick-guest-linux names::tests::what_is_new_has_its_rights" says "the rights, the user and the group"];
    /// `mkdir` takes "set user ID" and "set group ID" from whoever asks, and the second only ever comes from the folder above.
    AFolderKeepsAllBits => ["carrick-guest-linux names::tests::what_is_new_has_its_rights" says "the rights, the user and the group"];
    /// A file that runs as its owner gets another one, and runs as that one from then on.
    AChownLeavesTheModeAlone => ["carrick-guest-linux change::tests::an_owner_goes_with_what_he_may" says "the rights, the user and the group"];
    /// A time with a whole second of nanoseconds is one for a file too, and it's the next second.
    AFilesTimeHasASecondOfNanoseconds => ["carrick-guest-linux change::tests::a_program_sets_the_times" says "no such nanosecond"];
    /// A pair of Unix sockets speaks TCP, if its program says so.
    APairTakesAnyProtocol => ["carrick-linux-abi a_protocol_is_for_one_family" says "TCP is none of a pair's"];
    /// A program has no room for a file that came with a message. The file closes, and the program doesn't hear of it.
    NobodyHearsOfLostFiles => ["carrick-ladder cases_that_run_already_t_z" says "unix_rights: not as on Linux"];
}
