//! Only in the trial: how long each test of the files that aren't on the list takes, with one stop for each TLBI or each DSB.
use std::{env, process::Command, time::{Duration, Instant}};

const FIRST: [&str; 5] = ["space", "kernel_programs", "children", "ladder", "code"];
const SLOW: [&str; 8] = ["more_than_64_pages_go_in_turns", "a_space_gives_back_every_frame", "a_kill_finds_a_program_at_its_new_cpu", "a_deadline_passes_while_a_program_runs", "programs_that_only_need_children", "programs_that_talk_through_pipes", "a_token_between_two_cpus", "a_page_mapped_just_now"];
const SECOND: [&str; 1] = ["shared"];
fn cargo(file: &str) -> Command {
    let mut cargo = Command::new("cargo");
    cargo.args(["test", "--locked", "-p", "carrick-ladder", "--test", file]);
    cargo
}
fn main() {
    let begin = Instant::now();
    let files = if env::var("SECOND").is_ok() { &SECOND[..] } else { &FIRST[..] };
    for file in files {
        let build = cargo(file).args(["--no-run", "--message-format=json"]).output().unwrap();
        let text = String::from_utf8_lossy(&build.stdout).into_owned();
        let exe = text.lines().filter_map(|l| l.split("\"executable\":\"").nth(1)).filter_map(|l| l.split('"').next()).find(|l| l.contains(&format!("/deps/{file}-")));
        let Some(exe) = exe else { println!("TRIAL {file} not built {}", String::from_utf8_lossy(&build.stderr)); continue };
        let list = Command::new(exe).args(["--list"]).output().unwrap();
        for test in String::from_utf8_lossy(&list.stdout).lines().filter_map(|l| l.strip_suffix(": test")).filter(|t| *file == "shared" || SLOW.iter().any(|s| t.starts_with(s))) {
            for dsb in ["0"] {
                if begin.elapsed() > Duration::from_secs(480) { println!("TRIAL {file} {test} no turn"); break }
                let since = Instant::now();
                let end = Command::new("timeout").args(["-k", "5", "120", exe, "--exact", test, "--nocapture"]).current_dir(env!("CARGO_MANIFEST_DIR")).env("TRIAL_DSB", dsb).output().unwrap();
                let how = match end.status.code() { Some(0) => "ok", Some(124) => "SLOW", _ => "FAILED" };
                println!("TRIAL {file} {test} dsb={dsb} {how} {:.1}", since.elapsed().as_secs_f64());
                String::from_utf8_lossy(&end.stdout).lines().filter(|l| l.contains("SPLIT")).for_each(|l| println!("TRIAL {l}"));
                if how == "FAILED" {
                    let text = String::from_utf8_lossy(&end.stderr).into_owned() + &String::from_utf8_lossy(&end.stdout);
                    text.lines().filter(|l| l.contains("panicked") || l.contains("done=") || l.contains("waiting")).take(3).for_each(|l| println!("  WHY {l}"));
                }
            }
        }
    }
}
