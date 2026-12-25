pub fn what_the_lists_say() -> Vec<String> {
    let mut out = Vec::new();
    for case in CPUS_DIFFER.iter() {
        out.push(format!("CPUS_DIFFER\t{case}"))
    }
    let slices: Vec<_> = SLICES.iter().collect();
    for spec in all() {
        out.push(format!("EARLY\t{}\t{:?}", spec.name, spec.kind))
    }
    // RUN_ALREADY
    for early in slices {
        let s = early.slice;
        for spec in early.programs {
            out.push(format!("EARLY {s}\t{}\t{:?}", spec.name, spec.kind))
        }
        for (name, why) in early.not_ready {
            out.push(format!("EARLY {s} not ready\t{name}\t{why}"))
        }
        for later in early.later {
            out.push(format!(
                "EARLY {s} later\t{}\t{:?}\t{}",
                later.case, later.until, later.why
            ))
        }
        for arch in TargetArch::ALL {
            for case in early.cases(arch) {
                out.push(format!(
                    "EARLY {s} case\t{}\t{}\t{case:?}",
                    case.name,
                    arch.name()
                ))
            }
            for case in early.has_to_pass(&SLICES[..], arch) {
                out.push(format!(
                    "EARLY {s} has to pass\t{}\t{}\t{case:?}",
                    case.name,
                    arch.name()
                ))
            }
            for case in early.waits_for_calls(arch) {
                out.push(format!(
                    "EARLY {s} waits for calls\t{}\t{}",
                    case.name,
                    arch.name()
                ))
            }
        }
    }
    out
}
