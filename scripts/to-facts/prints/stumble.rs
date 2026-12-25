#[test]
fn what_the_lists_say() {
    let mut out = carrick_ladder::programs::what_the_lists_say();
    out.extend(carrick_ladder::early::what_the_lists_say());
    out.extend(carrick_ladder::refused::what_the_lists_say());
    out.extend(carrick_ladder::soft_arm64::what_the_lists_say());
    for it in NOT_HERE.iter() {
        out.push(format!("NOT_HERE\t{it:?}"))
    }
    for it in EVERYWHERE.iter() {
        out.push(format!("EVERYWHERE\t{it:?}"))
    }
    for it in AT_NIGHT.iter() {
        out.push(format!("AT_NIGHT\t{it:?}"))
    }
    for it in ON_TWO.iter() {
        out.push(format!("ON_TWO\t{it:?}"))
    }
    for it in NEVER_END.iter() {
        out.push(format!("NEVER_END\t{it:?}"))
    }
    for it in NOT_YET.iter() {
        out.push(format!("NOT_YET\t{it:?}"))
    }
    for it in AFTER.iter() {
        out.push(format!("AFTER\t{it:?}"))
    }
    for call in carrick_ladder::programs::WRITTEN.iter() {
        out.push(format!(
            "WITHOUT_MEMORY\t{call:?}\t{:?}",
            without_memory(*call)
        ))
    }
    out.sort();
    out.insert(0, format!("FROM {}", env!("CARGO_MANIFEST_DIR")));
    std::fs::write(
        std::env::var("CARRICK_LISTS").expect("where to"),
        out.join("\n") + "\n",
    )
    .expect("a file");
}
