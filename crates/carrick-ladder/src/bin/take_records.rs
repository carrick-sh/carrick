//! Puts the new records of a log into this tree. `scripts/take-records.sh` gives it the log, and says more. With `--known` and names
//! it only looks whether they are programs of ours: `scripts/ask-linux.sh` wants to know before it starts a run.

use carrick_ladder::{ask::Questions, native::records_dir, take};
use std::{
    env,
    io::{self, Read},
    process::ExitCode,
};

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    if args.next().as_deref() == Some("--known") {
        let names: Vec<_> = args.collect();
        return match Questions::about(&names.join(" ")) {
            Ok(_) => ExitCode::SUCCESS,
            Err(why) => {
                eprintln!("{}", take::shown(&why));
                ExitCode::FAILURE
            }
        };
    }
    let mut log = Vec::new();
    if let Err(why) = io::stdin().read_to_end(&mut log) {
        eprintln!("the log: {why}");
        return ExitCode::FAILURE;
    }
    let log = String::from_utf8_lossy(&log);
    for words in take::words(&log) {
        println!("{}", take::shown(words))
    }
    match take::take(&log, &records_dir()) {
        Ok(all) => {
            for path in &all {
                println!("{}", path.display())
            }
            println!("{} records", all.len());
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("this doesn't work:\n{}", take::shown(&why));
            ExitCode::FAILURE
        }
    }
}
