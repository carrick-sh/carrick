pub fn what_the_lists_say() -> Vec<String> {
    TOO_SLOW
        .iter()
        .map(|it| format!("TOO_SLOW\t{it:?}"))
        .collect()
}
