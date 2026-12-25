//! Puts the new records of a log into this tree. `scripts/take-records.sh` gives it the log, and says more.

use carrick_ladder::{native::records_dir, take};
use std::{
    io::{self, Read},
    process::ExitCode,
};

fn main() -> ExitCode {
    let mut log = Vec::new();
    if let Err(why) = io::stdin().read_to_end(&mut log) {
        eprintln!("the log: {why}");
        return ExitCode::FAILURE;
    }
    match take::take(&String::from_utf8_lossy(&log), &records_dir()) {
        Ok(taken) => {
            for path in &taken.files {
                println!("{}", path.display())
            }
            println!("{} records", taken.files.len());
            for one in &taken.not_checked {
                eprintln!("{}", take::shown(one))
            }
            if taken.changed.is_empty() {
                return ExitCode::SUCCESS;
            }
            eprintln!(
                "these aren't taken:\n{}",
                take::shown(&taken.changed.join("\n"))
            );
            ExitCode::FAILURE
        }
        Err(why) => {
            eprintln!("this doesn't work:\n{}", take::shown(&why));
            ExitCode::FAILURE
        }
    }
}
