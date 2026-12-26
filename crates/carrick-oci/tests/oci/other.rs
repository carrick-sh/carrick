//! A second process, that a test can stop at each of its steps.
use super::registry::Folder;
use carrick_oci::Reference;
use std::{
    env,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
};

/// Says to that process which folder and which image are meant.
const FOLDER: &str = "CARRICK_OCI_FOLDER";
const IMAGE: &str = "CARRICK_OCI_IMAGE";
const SIGKILL: i32 = 9;

/// This program once more, with nothing but this one test, which then does something else.
pub struct Other {
    it: Option<Child>,
    says: Box<dyn Iterator<Item = String>>,
}
impl Other {
    pub fn new(test: &str, folder: &Folder, image: &str) -> Other {
        Other::start(
            Command::new(env::current_exe().unwrap()),
            test,
            folder,
            image,
        )
    }
    /// It believes whoever has a certificate from one of these, and nobody else.
    pub fn who_trusts(issuers: &Path, test: &str, folder: &Folder, image: &str) -> Other {
        let mut it = Command::new(env::current_exe().unwrap());
        it.env_remove("SSL_CERT_DIR").env("SSL_CERT_FILE", issuers);
        Other::start(it, test, folder, image)
    }
    fn start(mut it: Command, test: &str, folder: &Folder, image: &str) -> Other {
        it.args(["--exact", test, "--nocapture"]);
        it.env(FOLDER, folder.path()).env(IMAGE, image);
        it.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut it = it.spawn().unwrap();
        let lines = BufReader::new(it.stdout.take().unwrap()).lines();
        // The test program says a few things of its own.
        let ours = |line: io::Result<String>| Some(line.unwrap().split_once('@')?.1.to_owned());
        Other {
            it: Some(it),
            says: Box::new(lines.filter_map(ours)),
        }
    }
    /// What it has just done. It waits after that until it hears [`Other::go`].
    pub fn step(&mut self) -> String {
        self.says.next().expect("the other process ended early")
    }
    pub fn go(&mut self) {
        self.it
            .as_mut()
            .unwrap()
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b".")
            .unwrap();
    }
    /// Lets it go on until it says this.
    pub fn go_until(&mut self, end: &str) {
        loop {
            self.go();
            if self.step() == end {
                break;
            }
        }
    }
    /// Kills and reaps the child before closing its `stdin`.
    fn end(&mut self) -> Option<ExitStatus> {
        let mut it = self.it.take()?;
        // `Child::wait` closes `stdin` before calling `waitpid`. Keep it open until the child is reaped, so `say`
        // can't read EOF and unwind (running `Partial::drop`) before `SIGKILL` stops its thread.
        let stdin = it.stdin.take();
        // It may have ended by itself.
        let _ = it.kill();
        let status = it.wait().ok();
        drop(stdin);
        status
    }
    /// With the signal that nobody can catch.
    pub fn kill(mut self) {
        let status = self.end().expect("killed once");
        assert_eq!(
            status.signal(),
            Some(SIGKILL),
            "the other process didn't end by SIGKILL: {status}"
        );
    }
    /// Closes the child's input without killing it first, forcing the order where `stdin` hits EOF before `SIGKILL` stops
    /// the thread waiting in [`say`].
    pub fn close_input_and_wait(mut self) {
        let mut it = self.it.take().expect("ended once");
        let _ = it.wait();
    }
}
impl Drop for Other {
    /// Also when the test fails. Otherwise that process would fail too, and write into the middle of what this one says.
    fn drop(&mut self) {
        let _ = self.end();
    }
}
/// In that process: the folder of its store. In every other one there is none.
pub fn that_folder() -> Option<PathBuf> {
    env::var_os(FOLDER).map(Into::into)
}
/// In that process: the image that is meant.
pub fn that_name() -> Reference {
    env::var(IMAGE).unwrap().parse().unwrap()
}
/// In that process: says what has happened, and waits.
pub fn say(what: &str) {
    let mut out = io::stdout().lock();
    writeln!(out, "@{what}").unwrap();
    out.flush().unwrap();
    // If the parent is gone without sending `.`, end without unwinding so `Drop` (such as `Partial::drop`) doesn't
    // delete what a killed process leaves behind.
    if io::stdin().lock().read_exact(&mut [0]).is_err() {
        std::process::exit(1);
    }
}
