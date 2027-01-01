//! What can go wrong in `tests_layers`, and who notices.
carrick_wire::mistakes! {
    /// The kernel gets a second feature, which only tests switch on.
    AFeatureThatNobodyKnows => ["carrick-ladder features_are_all_known" says "a feature that nobody has looked at"];
    /// Somebody builds the kernel file with the feature that is for a personality's own models.
    TheKernelFileHasTheModel => ["carrick-ladder no_kernel_file_has_the_model" says "is built with carrick-model, which is for tests"];
}
