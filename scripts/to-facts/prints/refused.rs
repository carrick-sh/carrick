pub fn what_the_lists_say() -> Vec<String> {
    let mut out = Vec::new();
    for it in UNHEARD.iter() {
        out.push(format!("UNHEARD\t{}\t{:?}", it.case, it.until))
    }
    for it in NEED_NOTHING.iter() {
        out.push(format!("NEED_NOTHING\t{it}"))
    }
    for it in MILLIONS.iter() {
        out.push(format!("MILLIONS\t{it}"))
    }
    for it in EXCEPTIONS.iter() {
        let head = format!(
            "EXCEPTION\t{}\t{:?}/{:?}\t{}",
            it.name, it.call.x86_64, it.call.aarch64, it.why
        );
        match it.whose {
            Whose::Cases(cases) => {
                for case in cases {
                    out.push(format!("{head}\t{case}"))
                }
            }
            _ => out.push(format!("{head}\tlibraries")),
        }
    }
    out
}
