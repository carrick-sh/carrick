//! What the log of a night has, which everybody can read. The night's first number is random, and the log has it encrypted: whoever has the
//! private half of the key can play the same sequences again.
use super::{Mismatch, Reader, log_of};
use carrick_wire::wrong;
use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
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
    // Through a pipe: everybody on the machine can read the arguments of a program.
    let mut encrypts = Command::new("openssl");
    encrypts
        .args(["pkeyutl", "-encrypt", "-pubin", "-inkey"])
        .arg(key)
        .args(PADDING);
    let secret = answer(&mut encrypts, text.as_bytes())?;
    if secret.len() < SHORTEST {
        return Err(io::Error::other("this is too short to be encrypted"));
    }
    let base64 = answer(Command::new("openssl").args(["base64", "-A"]), &secret)?;
    let base64 = String::from_utf8(base64).map_err(io::Error::other)?;
    Ok(format!("{FIRST}{}", base64.trim_end()))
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
#[derive(Debug)]
pub struct Log {
    reader: Reader,
    later: String,
}
impl Log {
    pub fn new(reader: Reader) -> Log {
        Log {
            reader,
            later: String::new(),
        }
    }
    /// What the log says of it now. `run` is the number of GitHub's run.
    pub fn finds(&mut self, found: &Mismatch, run: Option<&str>) -> String {
        let says = log_of(found, self.reader, run);
        let waits = self.reader == Reader::Anybody && !found.is_a_stop();
        if waits && !wrong!(ADifferenceIsSaidBeforeAStop) {
            self.later += &says;
            self.later.push('\n');
            return String::new();
        }
        says
    }
    /// What it says once all is over and nothing has stopped.
    pub fn ends(self) -> String {
        self.later
    }
}
