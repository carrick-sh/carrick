//! What can go wrong in `xattr.rs`, and who notices.
carrick_wire::mistakes! {
    /// `fgetxattr` takes a descriptor of `O_PATH`, which stands only for a place.
    APlaceHasAttributes => ["carrick-ladder cases_that_run_already_f_m" says "file_attributes: not as on Linux"];
    /// Anybody who may write into a pipe with a name fills the disk with attributes of it.
    APipeHasAttributesOfUsers => ["carrick-ladder cases_that_run_already_f_m" says "file_attributes: not as on Linux"];
    /// Somebody puts an attribute at a file that they may only read, and doesn't hear that it's for that.
    AReadOnlyFileGetsAttributes => ["carrick-ladder cases_that_run_already_f_m" says "file_attributes: not as on Linux"];
    /// A file gets an attribute, and a backup that goes by the time of its last change misses it.
    AnAttributeMovesNoTime => ["carrick-ladder cases_that_run_already_f_m" says "file_attributes: not as on Linux"];
    /// A signal with a handler comes while a tree waits before it puts an attribute there. The tree is asked again without the value, and the kernel stops.
    AValueGoesWithTheFirstAsking => ["carrick-guest-linux xattr::tests::a_value_stays_until_its_tree_has_taken_it" says "whoever asks has a value"];
    /// A list ends after the first 256 names, and says nothing of the rest.
    AListOfAttributesEndsEarly => ["carrick-guest-linux xattr::tests::a_long_list_has_every_name_once" says "all"];
}
