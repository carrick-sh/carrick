//! How Docker finds a container's first program: `src/first.rs`.

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn docker_starts_what_the_list_says() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            first::{ASKED, Docker, PATH, image},
            native::{Linux, RecordStatus},
            programs::TargetArch,
        };
        use std::sync::Mutex;

        let arch = TargetArch::host().expect("supported Linux architecture");
        let image = image(arch).expect("its program is committed");
        let linux = Linux::of_layers(arch, &[image]).expect("an image");
        let wrong = Mutex::new(Vec::new());
        super::side_by_side(ASKED, |first| {
            let run = linux.docker_run(first.options, first.command);
            let run = run.expect("Docker answers");
            let said = run.stdout.unwrap_or_default();
            let mut want = vec![format!("argument {}", first.command)];
            let mut reason = "";
            let codes: &[u8] = match first.docker {
                Docker::Ends(code) => &[code],
                Docker::Refuses(words) => {
                    reason = words;
                    &[125]
                }
                Docker::Fails => &[1, 255],
                Docker::Starts(path) => {
                    if path == "/bin/script" {
                        // It's the interpreter that hears something, and it hears the path.
                        want = vec![
                            "argument /interprets".to_owned(),
                            format!("argument {path}"),
                        ];
                    }
                    if first.options.is_empty() {
                        want.push(format!("environment PATH={PATH}"));
                    }
                    want.push(format!("started as {path}"));
                    &[7]
                }
            };
            let ended = matches!(run.status, RecordStatus::Exited(code) if codes.contains(&code));
            let mut lines = said.lines();
            // In this order, and with others between them.
            let heard = want.iter().all(|want| lines.any(|line| line == want));
            let why = run.stderr.as_deref().unwrap_or_default();
            if !ended || !why.contains(reason) || heard != matches!(first.docker, Docker::Starts(_))
            {
                let mut wrong = wrong.lock().expect("nobody panics with it");
                let said = (run.status, said, run.stderr);
                wrong.push(format!("{first:?}: {said:?}"))
            }
        });
        let wrong = wrong.into_inner().expect("nobody panics with it");
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
