//! Puts the new records of a log into this tree. `scripts/take-records.sh` gives it the log, and says more.

use carrick_ladder::{early, native, programs, take};
use std::{
    fs,
    io::{self, Read},
    process::ExitCode,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("nothing is written: {}", take::shown(&why));
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut log = Vec::new();
    let read = io::stdin().read_to_end(&mut log);
    read.map_err(|why| format!("the log: {why}"))?;
    let new = take::from_log(&String::from_utf8_lossy(&log))?;
    if new.is_empty() {
        return Err("the log has no new record".into());
    }
    let program = |record: &native::NativeRecord| {
        let mut arches = programs::TargetArch::ALL.into_iter();
        let arch = arches.find(|arch| arch.name() == record.arch)?;
        let mut all = programs::all().chain(early::all());
        let spec = all.find(|spec| spec.name == record.program)?;
        let bytes = programs::committed_bytes(spec, arch).ok()?;
        Some(native::sha256_hex(&bytes))
    };
    let objections = take::objections(&new, take::committed, program);
    if !objections.is_empty() {
        return Err(objections.join("\n"));
    }
    for (path, record) in &new {
        let folder = path.parent().expect("a file is in a folder");
        let written = fs::create_dir_all(folder);
        let written = written.and_then(|()| fs::write(path, take::text_of(record)));
        written.map_err(|why| format!("{}: {why}", path.display()))?;
        println!("{}", path.display());
    }
    println!("{} records", new.len());
    Ok(())
}
