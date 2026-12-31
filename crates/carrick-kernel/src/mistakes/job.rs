//! What can go wrong in `job.rs`, and who notices.
carrick_wire::mistakes! {
    /// A job doesn't wait until the host has its program's output. So the embedder hears that the program has
    /// ended, and may ask for its output too early.
    ReportBeforeTheBytes => ["carrick-ladder the_exit_report_follows_the_output"
        says "the program is over, and its output isn't here"];
    /// A job has reported that its program runs, and doesn't wait until it ends.
    JobForgetsItsNextStep => ["carrick-ladder the_first_line"
        says "a job went before the host knew how its program ended"];
    /// A launch fails, and the host hears of that before it hears of the program's streams.
    FailsBeforeTheOpens => [
        "carrick-ladder a_launch_that_fails_beside_a_slow_host" says "is over, and an `Open` of it isn't answered"];
    /// A job waits for the first of its streams, and not for the others.
    EmptyOneOnly => ["carrick-ladder the_exit_report_follows_the_output"
        says "the program is over, and its output isn't here"];
    /// The same, but for its standard error only.
    StderrIsForgotten => ["carrick-ladder the_exit_report_follows_the_output"
        says "the program is over, and its output isn't here"];
    /// A job is reported while the host still has to take the very last byte.
    OneByteLess => ["carrick-ladder the_exit_report_follows_the_output"
        says "the program is over, and its output isn't here"];
    /// The host hears that a job is over as soon as its first process has gone.
    JobWaitsForTheFirst => ["carrick-ladder the_job_ends_with_its_last_process"
        says "a child still runs, and the job is over"];
    /// A kill comes for a job that is over, and the kernel stops.
    FinishedJobIsAMistake => ["carrick-ladder a_kill_for_a_finished_job_is_no_mistake"
        says "a kill for a job that isn't there"];
    /// A kill ends the first program that the kernel finds, and that is somebody else's.
    AKillTakesTheFirst => ["carrick-ladder kills_at_any_time" says "is Ended(End { how: Killed"];
    /// The embedder asks a program to end, and the kernel asks the first one that it finds.
    TheFirstIsAsked => ["carrick-ladder a_program_is_asked" says "what the program says next"];
    /// A job has news while another one's are on their way, and nobody hears of it.
    SecondReportIsLost => ["carrick-ladder two_programs_that_end_at_once_are_both_reported"
        says "a job went before the host knew how its program ended"];
    /// A job waits until nobody can write to its streams any more, and not only its own program.
    WaitsForTheLastEnd => ["carrick-ladder a_child_that_keeps_stdout_doesnt_hold_the_report"
        says "its child is still there"];
    /// A launch whose `load` fails reports `NotStarted` before its process has left and closed its streams.
    FailedLoadReportsEarly => [
        "carrick-kernel model::launches::many::load_fails_input" says "Report arrived too early",
        "carrick-kernel model::launches::ships::load_fails_input" says "Report arrived too early",
        "carrick-ladder a_failed_launch_closes_its_streams_before_reporting_on_one_cpu"
            says "arrived before Close was answered",
        "carrick-ladder a_failed_launch_closes_its_streams_before_reporting_on_two_cpus"
            says "arrived before Close was answered"];
    /// `Job::follow` forgets to drain deferred stream drops before checking whether the streams are closed.
    FollowDoesntDrain => [
        "carrick-kernel model::launches::many::launch_fails_after_admit_input"
            says "Report arrived too early",
        "carrick-kernel model::launches::ships::launch_fails_after_admit_input"
            says "Report arrived too early",
        "carrick-ladder a_failed_launch_closes_its_streams_before_reporting_on_one_cpu"
            says "arrived before Close was answered",
        "carrick-ladder a_failed_launch_closes_its_streams_before_reporting_on_two_cpus"
            says "arrived before Close was answered"];
    /// A job keeps its `Channel` references until after `Report` is sent, leaving stream numbers and buffers in use.
    JobKeepsStreamsUntilReported => [
        "carrick-kernel model::launches::many::load_fails_input"
            says "channel still alive when NotStarted arrived",
        "carrick-kernel model::launches::ships::load_fails_input"
            says "channel still alive when NotStarted arrived",
        "carrick-kernel model::launches::many::load_fails_output"
            says "channel still alive when NotStarted arrived",
        "carrick-kernel model::launches::ships::load_fails_output"
            says "channel still alive when NotStarted arrived",
        "carrick-kernel model::launches::many::open_refused_input"
            says "channel still alive when NotStarted arrived",
        "carrick-kernel model::launches::ships::open_refused_input"
            says "channel still alive when NotStarted arrived"];
}
