//! What can go wrong in `reasons`, and who notices.
carrick_wire::mistakes! {
    /// A law stays when nobody relies on it any more.
    ALawNeedsNoPlace => ["carrick-ladder a_law_has_a_place_and_somebody_shows_it" says "nobody relies on OLD any more"];
    /// A law names a planted mistake that isn't there, or a test.
    NobodyShowsALaw => ["carrick-ladder a_law_has_a_place_and_somebody_shows_it" says "which isn't there"];
    /// A law's planted mistake stops with another sentence, so it shows another law.
    AMistakeMaySayAnything => ["carrick-ladder a_law_has_a_place_and_somebody_shows_it" says "a test hears"];
    /// A reason is an empty text, or says only what is broken once more.
    AnEmptyReasonWillDo => ["carrick-ladder every_stop_gives_a_reason" says "this reason says nothing"];
    /// `stop`, `check` or `must` takes a bare text in a crate that gives its reasons.
    AStopNeedsNoReason => ["carrick-ladder every_stop_gives_a_reason" says "this stop gives no reason"];
    /// Somebody stops with `todo!` or `assert!`.
    OtherWaysToStopPass => ["carrick-ladder every_stop_gives_a_reason" says "this stops, and gives no reason"];
    /// An index that may stop the kernel has the same place as the sum that begins with it, and is taken for one.
    AnIndexPassesForASum => ["carrick-ladder an_index_doesnt_pass_for_a_sum" says "an index passes for a sum"];
    /// A sum in parentheses has the place of the parenthesis, and the reader looks only for the place of its first number.
    AParenthesisHidesASum => ["carrick-ladder a_parenthesis_belongs_to_what_is_in_it" says "a sum in parentheses is refused"];
    /// A crate without the promise has a function of its own called `because`, and is refused for that.
    AnyBecauseIsAReason => ["carrick-ladder a_crate_without_the_promise_may_use_the_names" says "nobody has promised anything here"];
    /// A function has `track_caller`, so the kernel has the place of its caller and not of its stop.
    TheCallersPlaceWillDo => ["carrick-ladder every_stop_gives_a_reason" says "`track_caller` hides where this stops"];
    /// A crate writes its promise a little differently, and is left out without a word.
    AnOddPromiseIsNone => ["carrick-ladder no_promise_is_lost" says "nobody hears of this promise"];
    /// The kernel can stop at a place that the reader of the sources has missed.
    NobodyLooksIntoTheKernel => ["carrick-ladder the_kernel_stops_only_where_somebody_says_why"
        says "nobody misses the reason at"];
}
