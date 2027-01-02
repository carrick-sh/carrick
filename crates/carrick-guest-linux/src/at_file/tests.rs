//! Who writes to a program and who runs it, on the fake CPU. What is asked here needs no byte in the file: a mistake in it comes after ETXTBSY. The
//! ladder's `busy_program` and `busy_parts` have what Linux says to all the rest.
extern crate std;

use super::{AtFiles, AtAFile, Running};
use crate::{
    about::ItsProgram,
    calls::{Texts, boot_on, call, no, runs_in},
    family::tests::{has_a_child, with_proc_machine},
    mounting::tests::{at, image, mounted},
    names::tests::Row,
};
use carrick_files::Node;
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Fake, FakeCpu},
    hosted::stop,
    one_each::own_errands,
};
use carrick_linux::Image;
use carrick_linux_abi::{Errno, MountAt, Programs, x86_64::*};
use carrick_mem::Ref;
use std::vec::Vec;

const WRITES: u32 = 1;
const MAKES: u32 = 0o102;
const EMPTIES: u32 = 0o1000;

/// An empty file is no program (ENOEXEC), and Linux says that only after it has looked whether somebody may write to it.
#[test]
fn who_has_it_open_to_write() {
    alone("at_file::tests::who_has_it_open_to_write", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let path = texts.at("program");
        let open = |flags| call(SYS_OPEN, [path, flags, 0o755]);
        let close = |file| call(SYS_CLOSE, [file]);
        let run = call(SYS_EXECVE, [path, 0, 0]);
        let (busy, none) = (no(Errno::ETXTBSY), no(Errno::ENOEXEC));
        let rows: [Row; 17] = [
            ("its maker", open(MAKES), 3),
            ("a run beside its maker", run, busy),
            ("a second descriptor", call(SYS_DUP, [3]), 4),
            ("its first one goes", close(3), 0),
            ("a run beside the second", run, busy),
            ("its second one goes", close(4), 0),
            ("a run alone", run, none),
            ("to write after a run", open(WRITES), 3),
            ("a run beside a writer", run, busy),
            ("a second writer", open(WRITES), 4),
            ("the first writer goes", close(3), 0),
            ("a run beside the other", run, busy),
            ("the other goes", close(4), 0),
            ("a reader", open(0), 3),
            ("a run beside a reader", run, none),
            ("one who empties and reads", open(EMPTIES), 4),
            ("a run beside that one", run, none),
        ];
        let steps: Vec<_> = rows.iter().map(|(_, step, _)| *step).collect();
        let may_run = MountAt {
            programs: Programs::MayRun,
            ..at(c"/folder")
        };
        let what = mounted(&[may_run], c"/folder", &steps, &texts);
        let (_, answers) = runs_in(&mut host, image(), 1, &what);
        for ((what, _, wants), is) in rows.iter().zip(answers) {
            assert_eq!(is, *wants, "{what}")
        }
        stop(host)
    })
}
/// A child has a copy of its memory, and that runs the file too. The last one of them that ends gives it free.
#[test]
fn a_program_is_busy_as_long_as_a_memory_runs_it() {
    static ALL: AtFiles<Fake> = AtFiles::new();
    alone("at_file::tests::a_program_is_busy_as_long_as_a_memory_runs_it", || {
        with_proc_machine(|at, _, first| {
            let note = Ref::new(at, &ALL.notes, AtAFile::new()).expect("memory");
            let image = Image::of(image()).expect("room for a small file");
            let file = Node::root_of(FakeCpu::image(image.file())).expect("a good image");
            let writes = || AtAFile::is_written(&note).map(drop);
            let busy = Err(Errno::ETXTBSY);

            let parent = has_a_child(at, first);
            let runs = AtAFile::is_run(&note).expect("nobody writes");
            let runs = Ref::new(at, &ALL.running, Running::new(runs, file));
            let runs = Some(runs.expect("memory"));
            parent.about.runs(at, ItsProgram { exe: None, runs });
            assert_eq!(writes(), busy, "to write while it runs");
            let child = has_a_child(at, &parent);
            parent.about.has_ended(at);
            own_errands(&mut at.lend());
            assert_eq!(writes(), busy, "to write while only its child runs");
            child.about.has_ended(at);
            own_errands(&mut at.lend());
            assert_eq!(writes(), Ok(()), "to write after both");
        })
    })
}
