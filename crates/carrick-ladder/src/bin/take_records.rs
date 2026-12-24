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
