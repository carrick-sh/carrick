//! `scripts/miri.list` says which tests Miri looks at, and `scripts/miri.sh` runs them. The names there are only text. So this
//! looks that each is a test, that no test waits for Miri in vain, and that the workflow starts every part.
use crate::sources::{Build, Test};
use carrick_wire::wrong;
use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
};

/// A line of the list, below the part that it belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row<'a> {
    pub part: &'a str,
    pub package: &'a str,
    /// A file of tests, or `lib` for the crate itself.
    pub program: &'a str,
    pub which: Which<'a>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which<'a> {
    /// `*`: whatever that program has.
    Every,
    One(&'a str),
}
impl fmt::Display for Row<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let which = match self.which {
            Which::Every => "*",
            Which::One(test) => test,
        };
        write!(f, "{} {} {which}", self.package, self.program)
    }
}
impl Row<'_> {
    /// Where its program begins: a file, a folder, or both.
    fn sources(&self, root: &Path) -> Vec<PathBuf> {
        let package = ["crates", "third_party"].map(|folder| root.join(folder).join(self.package));
        let its = package.iter().flat_map(|package| match self.program {
            "lib" => vec![package.join("src")],
            name => {
                let tests = package.join("tests");
                vec![tests.join(format!("{name}.rs")), tests.join(name)]
            }
        });
        its.filter(|it| it.exists()).collect()
    }
    fn has_program_of(&self, test: &Test) -> bool {
        test.name.split(' ').next() == Some(self.package) && test.of.is(self.program)
    }
    fn has(&self, test: &Test) -> bool {
        self.has_program_of(test)
            && match self.which {
                Which::Every => true,
                Which::One(path) => path == test.path(),
            }
    }
}

/// The part whose tests are in our lists of mistakes: those that show only under Miri.
const MISTAKES: &str = "mistakes";

/// What the list says. Each part is there, also one without a test.
#[derive(Debug, Default)]
pub struct List<'a> {
    pub parts: Vec<&'a str>,
    pub rows: Vec<Row<'a>>,
}
impl<'a> List<'a> {
    /// # Errors
    /// Names the first line that is neither a part, nor a test, nor for people.
    pub fn read(text: &'a str) -> Result<List<'a>, String> {
        let mut list = List::default();
        for (line, number) in text.lines().zip(1..) {
            let words: Vec<_> = line.split_whitespace().collect();
            let part = (line.strip_prefix('[')).and_then(|rest| rest.split_once(']'));
            match (words[..].first(), part, &words[..]) {
                (None, ..) => {}
                (Some(first), ..) if first.starts_with('#') => {}
                (_, Some((part, _)), _) => list.parts.push(part),
                (_, None, &[package, program, test]) if !list.parts.is_empty() => {
                    list.rows.push(Row {
                        part: list.parts.last().copied().unwrap_or_default(),
                        package,
                        program,
                        which: match test {
                            "*" => Which::Every,
                            name => Which::One(name),
                        },
                    })
                }
                _ => return Err(format!("scripts/miri.list:{number}: what is `{line}`?")),
            }
        }
        Ok(list)
    }
    /// What is wrong with it, if these are the tests of the repository in `root`.
    ///
    /// # Errors
    /// If a source can't be read.
    pub fn errors(&self, tests: &[Test], root: &Path) -> io::Result<Vec<String>> {
        let is_there = |row: &Row| {
            let mut its = tests.iter().filter(|test| test.is_there(Build::MIRI));
            its.any(|test| row.has(test))
        };
        // No `fn` stands for a test that a macro makes. Whatever makes it has its name, in the same program.
        let mut made = Vec::new();
        for row in &self.rows {
            let Which::One(path) = row.which else {
                continue;
            };
            let name = path.rsplit("::").next().unwrap_or(path);
            // One with an `fn` is there, or it is in another module.
            let is_its = |test: &&Test| row.has_program_of(test);
            let mut its = tests.iter().filter(is_its).map(Test::path);
            if !its.any(|it| it.rsplit("::").next() == Some(name))
                && says(&row.sources(root), name)?
            {
                made.push(*row)
            }
        }
        let there = |row: &Row| made.contains(row) || is_there(row);
        let gone = (self.rows.iter())
            .filter(|row| !there(row) && !wrong!(ATestThatMiriRanHasGone))
            .map(|row| format!("scripts/miri.list has `{row}`, and there is no such test"));
        let behind = (self.rows.iter())
            .filter(|row| row.part == MISTAKES && !wrong!(NobodyReadsBehindTheMistakes))
            .map(|row| {
                format!("scripts/miri.list has `{row}` below `[{MISTAKES}]`, where nobody runs it")
            });
        let empty = (self.parts.iter())
            .filter(|part| **part != MISTAKES && self.rows.iter().all(|row| row.part != **part))
            .map(|part| format!("scripts/miri.list has no test in the part `{part}`"));
        let forgotten = (tests.iter())
            .filter(|test| test.runs(Build::MIRI) && !test.runs(Build::KVM))
            .filter(|test| !self.rows.iter().any(|row| row.has(test)))
            .filter(|_| !wrong!(NobodyWaitsForMiri))
            .map(|test| {
                let Test { name, at, .. } = test;
                format!("{at}: only Miri runs `{name}`, and scripts/miri.list lacks it")
            });
        let mistakes = (!self.parts.contains(&MISTAKES)).then(|| {
            format!("scripts/miri.list has no part `{MISTAKES}`, so nobody tries what shows only under Miri")
        });
        let wrong = gone.chain(behind).chain(empty).chain(forgotten);
        Ok(wrong.chain(mistakes).collect())
    }
}
/// Is this word in one of these files, or in a folder of them?
fn says(files: &[PathBuf], word: &str) -> io::Result<bool> {
    for file in files {
        if file.is_dir() {
            let entries = fs::read_dir(file)?.map(|entry| Ok(entry?.path()));
            if says(&entries.collect::<io::Result<Vec<_>>>()?, word)? {
                return Ok(true);
            }
        } else if file.extension().is_some_and(|it| it == "rs") {
            let text = fs::read_to_string(file)?;
            let mut code = text
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"));
            let is_no_word = |c: char| !c.is_alphanumeric() && c != '_';
            if code.any(|line| line.split(is_no_word).any(|it| it == word)) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The step that runs a part.
pub const STEP: &str = "run: scripts/miri.sh ${{ matrix.part }}";
/// What the workflow lacks to start each part, however many there are.
pub fn not_started(workflow: &str) -> Vec<String> {
    let lines = [
        "parts=$(scripts/miri.sh parts)",
        "echo \"miri=$parts\" | tee -a \"$GITHUB_OUTPUT\"",
        "miri: ${{ steps.miri.outputs.miri }}",
        "part: ${{ fromJSON(needs.what.outputs.miri) }}",
        STEP,
    ];
    let there: Vec<_> = (workflow.lines())
        .map(|line| line.trim().trim_start_matches("- "))
        .collect();
    (lines.into_iter())
        .filter(|line| !there.contains(line) && !wrong!(APartOfMirisIsForgotten))
        .map(|line| format!("checks.yml lacks `{line}`, so nobody starts what Miri looks at"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{folder::Folder, sources::tests_in};

    /// Tests, each line for itself, because our own reader reads this file too and shall take none of them for one of ours.
    const TESTS: [&str; 10] = [
        "#[test]",
        "fn anybody_runs_it() {}",
        "#[test]",
        "#[cfg_attr(not(miri), ignore = \"only Miri sees it\")]",
        "fn only_miri_runs_it() {}",
        "mod within {",
        "    #[test]",
        "    fn is_deeper() {}",
        "}",
        "each! { made_by_a_macro }",
    ];
    const LIST: &str = "\
# for people
[one] -Zmiri-ignore-leaks
p t anybody_runs_it
p t within::is_deeper
p t rows::made_by_a_macro
[one]
p t only_miri_runs_it

[mistakes]
";
    fn errors(list: &str) -> Vec<String> {
        let root = Folder::new("under-miri").expect("a folder");
        let tests = root.join("crates/p/tests");
        fs::create_dir_all(&tests).expect("a folder in it");
        fs::write(tests.join("t.rs"), TESTS.join("\n")).expect("a file in that");
        let tests = tests_in(&root).expect("one file");
        let list = List::read(list).expect("a list");
        list.errors(&tests, &root).expect("they can be read")
    }

    #[test]
    fn a_test_that_miri_should_run_is_there() {
        assert_eq!(errors(LIST), [""; 0]);
        for (name, renamed) in [
            ("p t anybody_runs_it", "p t nobody_has_it"),
            ("p t rows::made_by_a_macro", "p t rows::made_by_nobody"),
            // It's in a module, so that isn't its name.
            ("p t within::is_deeper", "p t is_deeper"),
            ("p t anybody_runs_it", "p lib anybody_runs_it"),
            ("p t anybody_runs_it", "q t anybody_runs_it"),
            ("p t anybody_runs_it", "p lib *"),
        ] {
            let said = errors(&LIST.replace(name, renamed));
            let gone = format!("scripts/miri.list has `{renamed}`, and there is no such test");
            assert_eq!(said, [gone], "Miri runs what isn't there");
        }
    }

    #[test]
    fn a_test_that_only_miri_runs_is_missed() {
        let said = errors(&LIST.replace("p t only_miri_runs_it\n", "p t anybody_runs_it\n"));
        assert!(
            matches!(&said[..], [one] if one.starts_with("crates/p/tests/t.rs:5: only Miri runs")),
            "nobody misses it: {said:?}"
        );
        assert_eq!(errors("[one]\np t *\n[mistakes]"), [""; 0]);
    }

    /// There `miri.sh` has gone over to our lists of mistakes, and reads no further.
    #[test]
    fn a_test_behind_the_mistakes_is_an_error() {
        let said = errors(&format!("{LIST}p t anybody_runs_it\n"));
        let behind =
            "scripts/miri.list has `p t anybody_runs_it` below `[mistakes]`, where nobody runs it";
        assert_eq!(said, [behind], "it counts as one that runs");
        let test = "p t only_miri_runs_it\n";
        let said = errors(&format!("{}{test}", LIST.replace(test, "")));
        assert_eq!(said.len(), 1, "it is there, but for nobody: {said:?}");
        // Behind them there may be another part.
        assert_eq!(
            errors(&format!("{LIST}[two]\np t anybody_runs_it\n")),
            [""; 0]
        )
    }

    /// The script itself, with a list of ours and somebody who stands in for Cargo. What it says, whether all is well, and which tests
    /// Cargo has run.
    #[cfg(unix)]
    fn script(list: &str, asked: &[&str]) -> (String, bool, String) {
        use std::{env, process::Command};
        const SCRIPT: &str = include_str!("../../../scripts/miri.sh");
        /// It has a test for each way to end.
        const CARGO: &str = "\
#!/bin/sh
for test; do :; done
case $test in
--list)
    all='first last passes breaks stops ignored lacks lacks-and-breaks lacks-and-fails'
    printf '%s: test\\n' $all
    # Each order says them all, and none waits for another.
    case $MIRIFLAGS in *many-seeds*) printf '%s: test\\n' last $all ;; esac
    exit
    ;;
esac
echo \"$test\" >>ran
echo running 1 test
case $test in
*breaks) echo 'error: Undefined Behavior: a read of what has gone' ;;
*fails) echo 'test result: FAILED. 0 passed; 1 failed; 0 ignored' ;;
stops) echo \"Miri can't start a process, and this one stops\"; exit 1 ;;
ignored) echo 'test result: ok. 0 passed; 0 failed; 1 ignored' ;;
esac
case $test in
lacks*) echo \"test $test ... error: unsupported operation: no such call here\"; exit 1 ;;
*breaks) exit 1 ;;
esac
";
        /// A Mac has none of its own. No test here runs into its time.
        const TIMEOUT: &str = "#!/bin/sh\nshift\nexec \"$@\"\n";
        let root = Folder::new("miri-sh").expect("a folder");
        for (name, text) in [
            ("scripts/miri.sh", SCRIPT),
            ("scripts/miri.list", list),
            ("bin/cargo", CARGO),
            ("bin/timeout", TIMEOUT),
        ] {
            let path = root.join(name);
            fs::create_dir_all(path.parent().expect("a folder")).expect("a folder in it");
            fs::write(&path, text).expect("a file in that");
        }
        let run = |what: &[&str]| {
            let path = env::var("PATH").expect("where programs are");
            let path = format!("{}:{path}", root.join("bin").display());
            let mut sh = Command::new("sh");
            sh.current_dir(&root).env("PATH", path);
            sh.env("TMPDIR", root.join("tmp")).args(what);
            sh.output().expect("sh")
        };
        assert!(
            run(&["-c", "chmod +x bin/cargo bin/timeout && mkdir tmp"])
                .status
                .success()
        );
        let out = run(&[&["scripts/miri.sh"], asked].concat());
        let said = String::from_utf8([out.stdout, out.stderr].concat()).expect("text");
        assert!(
            run(&["-c", "rmdir tmp"]).status.success(),
            "it leaves files behind: {asked:?}"
        );
        let ran = fs::read_to_string(root.join("ran")).unwrap_or_default();
        (said, out.status.success(), ran)
    }

    #[test]
    #[cfg(unix)]
    fn the_last_line_needs_no_end() {
        let (said, good, ran) = script("[one] -Zflag\np t first\np t last", &["one"]);
        assert!(good, "{said}");
        assert_eq!(ran, "first\nlast\n", "it says that all is well: {said}")
    }

    /// Whoever wants to know how long the others take gets a line for each, also behind one that is red.
    #[test]
    #[cfg(unix)]
    fn a_test_in_no_part_has_a_time() {
        let list = "[one] -Zmiri-many-seeds=0..4\np t first\np t last\nq whole *\n[mistakes]\n";
        let (said, good, ran) = script(list, &["times", "1/1"]);
        let results = |said: &str| -> Vec<String> {
            let lines = said.lines().filter_map(|line| line.strip_prefix("time "));
            // Without the seconds.
            let lines = lines.filter_map(|line| line.split_once(' '));
            lines.map(|(_, result)| result.to_owned()).collect()
        };
        let all = [
            "passed p t passes",
            "red p t breaks",
            "process p t stops",
            "ignored p t ignored",
            "unsupported p t lacks",
            // In another order it shows what is wrong.
            "red p t lacks-and-breaks",
            "red p t lacks-and-fails",
        ];
        assert_eq!(results(&said), all, "each of them once: {said}");
        assert_eq!(ran.lines().count(), all.len());
        assert!(
            !good && said.contains("a read of what has gone"),
            "nobody hears of it: {said}"
        );
        assert!(said.contains("Miri lacks: no such call here"), "{said}");
        // Four machines share them, and each of them says how its own ended.
        for share in 1..=4 {
            let (said, good, _) = script(list, &["times", &format!("{share}/4")]);
            let its: Vec<_> = (all.iter().skip(share - 1).step_by(4).copied()).collect();
            assert_eq!(results(&said), its, "{said}");
            let is_red = its.iter().any(|result| result.starts_with("red"));
            assert_eq!(good, !is_red, "{said}");
            // Whoever's time is up before the last one can see that some are missing.
            let count = format!("{} tests in share {share}/4", its.len());
            assert!(said.contains(&count), "{said}")
        }
        // Nobody has these. A machine that is asked for one would be green and have done nothing.
        for share in ["8/12", "12/12", "0/4", "5/4", "4", "one/4", ""] {
            let (said, good, ran) = script(list, &["times", share]);
            assert!(
                !good && ran.is_empty(),
                "nobody has share {share:?}: {said}"
            )
        }
    }

    #[test]
    fn a_part_without_tests_is_an_error() {
        let said = errors(&LIST.replace("[mistakes]", "[two]"));
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].contains("no test in the part `two`"), "{said:?}");
        assert!(said[1].contains("no part `mistakes`"), "{said:?}");
        for line in ["p t", "p t a test", "p t before_any_part"] {
            let list = match line.contains("before") {
                true => line.to_owned(),
                false => format!("[one]\n{line}"),
            };
            let said = List::read(&list).expect_err("it is no list");
            assert!(said.ends_with(&format!("what is `{line}`?")), "{said}");
        }
    }

    #[test]
    fn our_own_list_is_right_and_ci_starts_it() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let list = List::read(include_str!("../../../scripts/miri.list")).expect("our list");
        let tests = tests_in(&root).expect("our own tests");
        assert_eq!(list.errors(&tests, &root).expect("our files"), [""; 0]);
        let workflow = include_str!("../../../.github/workflows/checks.yml");
        assert_eq!(not_started(workflow), [""; 0]);
    }

    #[test]
    fn a_workflow_that_forgets_miri_is_an_error() {
        let whole = include_str!("../../../.github/workflows/checks.yml");
        for line in [
            STEP,
            "parts=$(scripts/miri.sh parts)",
            "part: ${{ fromJSON(",
        ] {
            let gone: Vec<_> = (whole.lines()).filter(|it| !it.contains(line)).collect();
            let said = not_started(&gone.join("\n"));
            assert_eq!(said.len(), 1, "nobody misses `{line}`: {said:?}");
        }
    }
}
