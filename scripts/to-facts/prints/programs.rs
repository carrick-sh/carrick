pub fn what_the_lists_say() -> Vec<String> {
    let mut out = Vec::new();
    for call in WRITTEN.iter() {
        out.push(format!("WRITTEN\t{call:?}"))
    }
    let lists: [(&str, Vec<Spec>); 5] = [
        ("LINUX", LINUX.iter().copied().collect()),
        ("CHILDREN", CHILDREN.iter().copied().collect()),
        ("MANUALS", MANUALS.iter().copied().collect()),
        ("STD", STD.iter().copied().collect()),
        ("ALL", all().copied().collect()),
    ];
    for (list, its) in lists {
        for spec in its {
            for arch in TargetArch::ALL {
                out.push(format!(
                    "PROGRAM {list}\t{}\t{}\t{:?} there: {}",
                    spec.name,
                    arch.name(),
                    spec.kind,
                    spec.is_for(arch)
                ))
            }
        }
    }
    for arch in TargetArch::ALL {
        for form in Form::ALL {
            let lacks: Vec<_> = unfinished(arch, form).collect();
            let otherwise: Vec<Case> = otherwise_in_a_child(arch).copied().collect();
            for case in slice_2(arch) {
                let its = case.as_a(form);
                let child: Vec<_> = otherwise
                    .iter()
                    .filter(|it| {
                        it.program == case.program && it.args == case.args && it.env == case.env
                    })
                    .collect();
                out.push(format!(
                    "CASE\t{}\t{}\t{form:?}\t{its:?} recorded as {:?} lacks: {} does without: {} one cpu: {} differs in a child: {child:?}",
                    case.name, arch.name(), its.recorded_as(), lacks.contains(&case.name), does_without(&its, arch), ON_ONE.contains(&case.name)))
            }
        }
        for case in recorded(arch) {
            out.push(format!(
                "RECORDED\t{}\t{}\t{case:?}",
                case.name,
                arch.name()
            ))
        }
        for case in asked_of_linux(arch) {
            out.push(format!("ASKED\t{}\t{}\t{case:?}", case.name, arch.name()))
        }
        for case in otherwise_in_a_child(arch) {
            out.push(format!(
                "IN A CHILD\t{}\t{}\t{case:?}",
                case.name,
                arch.name()
            ))
        }
    }
    out
}
