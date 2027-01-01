//! What can go wrong in `yardstick`, and who notices.
carrick_wire::mistakes! {
    /// A layer that takes a name away has none of the marks for it.
    AMarkIsForgotten => ["carrick-ladder yardstick::tests::the_layers_make_the_same_image"
        says "nobody has taken these away"];
    /// The same in the root. Of our programs, only `lists ours` asks for that name.
    AMarkInTheRootIsForgotten => ["carrick-ladder yardstick::tests::the_layers_make_the_same_image"
        says "nobody has taken these away"];
    /// Each file and folder in a folder of ours has every right.
    EverybodyMayDoAll => ["carrick-ladder layers::a_folder_has_what_our_image_has"
        says "has the rights 777"] only_on "x86_64";
    /// Two names of one file become two files.
    AHardLinkIsACopy => ["carrick-ladder yardstick::tests::two_names_are_one_file"
        says "two is another file"];
}
