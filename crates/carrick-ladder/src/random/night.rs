//! What the log of a night has, which everybody can read. The night's first number is random, and the log has it encrypted: whoever has the
//! private half of the key can play the same sequences again. Such a log names no seed anywhere else either.
use super::{Mismatch, Reader, log_of};
use carrick_wire::wrong;
use std::{
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// How the encryption is asked for, here and by whoever opens it.
pub const PADDING: [&str; 4] = [
    "-pkeyopt",
    "rsa_padding_mode:oaep",
    "-pkeyopt",
    "rsa_oaep_md:sha256",
];
/// How the line begins that has it. What follows is in base64.
pub const FIRST: &str = "the first number, encrypted: ";
/// How the line begins that has all seeds of a log with a random first number. What follows is encrypted in pieces, each in base64.
pub const SEEDS: &str = "the seeds, encrypted: ";
/// As many bytes fit into one piece with each key that isn't too short.
const A_PIECE: usize = 190;
/// What is shorter was made with no key that we use.
const SHORTEST: usize = 256;

/// Draws the number of a night's first sequence, and makes the line for the log. Nobody has drawn it if there is no line.
///
/// # Errors
/// If the system has no random bits, or the encryption fails.
pub fn first_number(key: &Path) -> io::Result<(u64, String)> {
    let mut drawn = [0; 8];
    File::open("/dev/urandom")?.read_exact(&mut drawn)?;
    let first = drawn
        .iter()
        .fold(0, |all: u64, byte| all << 8 | u64::from(*byte));
    let line = match line_of(first, key) {
        Err(_) if wrong!(NobodyMissesTheLine) => "it's missing".to_owned(),
        line => line?,
    };
    Ok((first, line))
}
fn line_of(first: u64, key: &Path) -> io::Result<String> {
    let text = first.to_string();
    if wrong!(EverybodyReadsTheFirstNumber) {
        return Ok(format!("{FIRST}{text}"));
    }
    Ok(format!("{FIRST}{}", encrypted(text.as_bytes(), key)?))
}
/// In base64.
fn encrypted(text: &[u8], key: &Path) -> io::Result<String> {
    // Through a pipe: everybody on the machine can read the arguments of a program.
    let mut encrypts = Command::new("openssl");
    encrypts
        .args(["pkeyutl", "-encrypt", "-pubin", "-inkey"])
        .arg(key)
        .args(PADDING);
    let secret = answer(&mut encrypts, text)?;
    if secret.len() < SHORTEST {
        return Err(io::Error::other("this is too short to be encrypted"));
    }
    let base64 = answer(Command::new("openssl").args(["base64", "-A"]), &secret)?;
    let base64 = String::from_utf8(base64).map_err(io::Error::other)?;
    Ok(base64.trim_end().to_owned())
}
/// What a program writes if it reads this.
///
/// # Errors
/// If it doesn't start, or doesn't end well.
pub fn answer(program: &mut Command, input: &[u8]) -> io::Result<Vec<u8>> {
    let mut runs = program
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    // It has ended already if it doesn't want to read. Then its status says so.
    let written = runs
        .stdin
        .take()
        .map_or(Ok(()), |mut to| to.write_all(input));
    let out = runs.wait_with_output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!("openssl: {}", out.status)));
    }
    written?;
    Ok(out.stdout)
}

/// What is found in one run, on its way into the log.
///
/// A public log has the mere differences only at the end, if nothing has stopped.
///
/// **Whoever says anything of a seed asks this for its [name](Log::name).** If the first number is random, that is only a place in the last line,
/// which has the seeds encrypted.
#[derive(Debug)]
pub struct Log {
    reader: Reader,
    later: String,
    /// Whose key the seeds are encrypted with, if nobody else may read them.
    key: Option<PathBuf>,
    /// The seeds that have a name instead, one in each line.
    hidden: Vec<String>,
}
impl Log {
    pub fn new(reader: Reader, key: Option<PathBuf>) -> Log {
        Log {
            reader,
            later: String::new(),
            key,
            hidden: Vec::new(),
        }
    }
    /// What the log calls this seed.
    pub fn name(&mut self, seed: u64) -> String {
        if self.key.is_none() || wrong!(TheLogNamesASeed) {
            return seed.to_string();
        }
        let name = format!("#{}", self.hidden.len().saturating_add(1));
        self.hidden.push(format!("{name} {seed}\n"));
        name
    }
    /// The last line: all seeds that have a name instead. `None` if there is no such seed.
    ///
    /// # Errors
    /// If the encryption fails. Then nobody reads them.
    pub fn seeds(&self) -> io::Result<Option<String>> {
        let Some(key) = self.key.as_ref().filter(|_| !self.hidden.is_empty()) else {
            return Ok(None);
        };
        let pieces: io::Result<Vec<_>> = (self.hidden.concat().as_bytes())
            .chunks(A_PIECE)
            .map(|piece| encrypted(piece, key))
            .collect();
        Ok(Some(format!("{SEEDS}{}", pieces?.join(" "))))
    }
    /// What the log says of it now. `run` is the number of GitHub's run.
    pub fn finds(&mut self, found: &Mismatch, run: Option<&str>) -> String {
        let is_secret = self.reader == Reader::Anybody && found.is_a_stop();
        // A public log doesn't even say of a stop that it has a seed.
        let name = if is_secret {
            String::new()
        } else {
            self.name(found.seed)
        };
        let says = log_of(found, &name, self.reader, run);
        let waits = self.reader == Reader::Anybody && !found.is_a_stop();
        if waits && !wrong!(ADifferenceIsSaidBeforeAStop) {
            self.later += &says;
            self.later.push('\n');
            return String::new();
        }
        says
    }
    /// What it says once all is over and nothing has stopped.
    pub fn ends(&mut self) -> String {
        std::mem::take(&mut self.later)
    }
}
