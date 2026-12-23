//! A pull that is killed, at every step that it takes. Whatever is in the store then is whole.
use super::{registry::*, *};
use std::{
    env,
    io::{self, BufRead, BufReader, Write},
    path::Path,
    process::{Child, Command, Stdio},
};

/// Says to that process which folder and which image are meant.
const FOLDER: &str = "CARRICK_OCI_FOLDER";
const IMAGE: &str = "CARRICK_OCI_IMAGE";

/// This program once more, with nothing but this one test, which then does something else.
struct Other {
    it: Child,
    says: Box<dyn Iterator<Item = String>>,
}
impl Other {
    fn new(test: &str, folder: &Folder, image: &str) -> Other {
        let mut it = Command::new(env::current_exe().unwrap());
        it.args(["--exact", test, "--nocapture"]);
        it.env(FOLDER, folder.path()).env(IMAGE, image);
        it.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut it = it.spawn().unwrap();
        let lines = BufReader::new(it.stdout.take().unwrap()).lines();
        // The test program says a few things of its own.
        let ours = |line: io::Result<String>| Some(line.unwrap().split_once('@')?.1.to_owned());
        Other {
            it,
            says: Box::new(lines.filter_map(ours)),
        }
    }
    /// What it has just done. It waits after that until it hears [`Other::go`].
    fn step(&mut self) -> String {
        self.says.next().expect("the other process ended early")
    }
    fn go(&mut self) {
        self.it.stdin.as_mut().unwrap().write_all(b".").unwrap();
    }
    /// With the signal that nobody can catch.
    fn kill(mut self) {
        self.it.kill().unwrap();
        self.it.wait().unwrap();
    }
}
/// In that process: says what has happened, and waits.
fn say(what: &str) {
    let mut out = io::stdout().lock();
    writeln!(out, "@{what}").unwrap();
    out.flush().unwrap();
    io::stdin().lock().read_exact(&mut [0]).unwrap();
}

#[test]
fn a_kill_at_any_step_leaves_a_good_store() {
    if let Ok(folder) = env::var(FOLDER) {
        let store = Store::open(Path::new(&folder)).unwrap();
        let name = env::var(IMAGE).unwrap().parse().unwrap();
        let pulled = store.pull(&name, CPU, &Limits::default(), &mut |step| {
            say(&format!("{step:?}"));
            ControlFlow::Continue(())
        });
        pulled.unwrap();
        return say("done");
    }
    let (old, new) = (["below", "old"], ["below", "new", "newer"]);
    let registry = Registry::new();
    let mut steps = Vec::new();
    loop {
        let folder = Folder::new();
        let mut store = Store::open(folder.path()).unwrap();
        registry.add("a", "1", &image(CPU, &old));
        pull(&store, &registry, "a:1").unwrap();
        registry.add("a", "1", &image(CPU, &new));

        let test = "kill::a_kill_at_any_step_leaves_a_good_store";
        let mut other = Other::new(test, &folder, &registry.name("a:1"));
        for step in &steps {
            assert_eq!(other.step(), *step, "it doesn't do the same each time");
            other.go();
        }
        let step = other.step();
        other.kill();

        folder.check_blobs();
        // The name still has an image, and all of it is there.
        let has = there(&store, &registry, "a:1").unwrap();
        assert!(has == old || has == new, "{step}: {has:?}");
        store.clean_up().unwrap();
        assert_eq!(there(&store, &registry, "a:1").unwrap(), has, "{step}");
        // Its manifest, its settings and its layers, and nothing that the dead one has left.
        assert_eq!(folder.files("blobs/sha256").len(), 2 + has.len(), "{step}");
        assert_eq!(folder.files("partial"), [""; 0], "{step}");
        // Whoever comes next isn't in anybody's way.
        pull(&store, &registry, "a:1").unwrap();
        assert_eq!(there(&store, &registry, "a:1").unwrap(), new, "{step}");
        if step == "done" {
            break;
        }
        steps.push(step);
    }
    // It was killed at each of these, for the manifest, the settings, two layers and the name.
    for kind in ["Begins", "Has", "Checked", "Kept"] {
        let some = steps.iter().filter(|step| step.starts_with(kind)).count();
        assert_eq!(some, 5, "{kind}: {steps:#?}");
    }
}
