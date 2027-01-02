//! Lists of extended attributes that are longer than what goes out in one stretch. What else the calls say, the ladder's `file_attributes` compares with
//! real Linux on a whole machine.
extern crate std;

use crate::{
    calls::{DATA, PAGE, Texts, boot_on, call, no},
    mounting::tests::image,
    names::tests::{Row, each_says},
};
use carrick_ladder::{alone::alone, hosted::stop};
use carrick_linux_abi::{Errno, x86_64::*};
use std::{format, string::String, vec::Vec};

/// Where a call puts its answer.
const TO: u32 = DATA + PAGE as u32;
const O_CREAT: u32 = 0o100;
const RDWR: u32 = 2;
/// More than three [stretches](super::IN_ONE_STRETCH) have, and not four whole ones.
const MANY: usize = 3 * super::IN_ONE_STRETCH + 5;

/// Each name comes once, in the order of a tmpfs, whether or not somebody else has had a turn in between.
#[test]
fn a_long_list_has_every_name_once() {
    alone("xattr::tests::a_long_list_has_every_name_once", || {
        let mut host = boot_on(1);
        let mut texts = Texts::default();
        let file = texts.at("file");
        let names: Vec<_> = (0..MANY).map(|n| format!("user.{n:03}")).collect();
        let whole: usize = names.iter().map(|name| name.len() + 1).sum();
        let len = u32::try_from(whole).expect("it's short");
        let mut rows: Vec<Row> = Vec::from([(
            "a new file",
            call(SYS_OPEN, [file, O_CREAT | RDWR, 0o644]),
            3,
        )]);
        for name in &names {
            let puts = call(SYS_FSETXATTR, [3, texts.at(name), 0, 0]);
            rows.push(("one is put", puts, 0))
        }
        let (all, short) = (whole as i64, no(Errno::ERANGE));
        rows.extend([
            ("how long", call(SYS_FLISTXATTR, [3, 0, 0]), all),
            ("no room", call(SYS_FLISTXATTR, [3, TO, len - 1]), short),
            ("all", call(SYS_FLISTXATTR, [3, TO, len]), all),
            ("its words", call(SYS_WRITE, [1, TO, len]), all),
        ]);
        let said = each_says(&mut host, (image(), 1), &rows, &texts);
        let said = String::from_utf8(said).expect("names");
        let is: Vec<_> = said.split_terminator('\0').collect();
        let want: Vec<_> = names.iter().rev().collect();
        assert_eq!(is, want, "each name once, and the last one first");
        stop(host)
    })
}

/// A tree may wait before it puts an attribute there. A signal with a handler comes meanwhile, and the tree is asked again. The value still goes with that,
/// and the handler runs on the way out.
#[cfg(carrick_planted)]
#[test]
fn a_value_stays_until_its_tree_has_taken_it() {
    use crate::{
        calls::{ENDED, forks, with_handler},
        exec::tests::both_are_at,
        mounting::tests::{at, mounted},
    };
    use carrick_files::later::{Op, hold_next};
    use carrick_ladder::{
        fake_cpu::Step,
        hosted::{ROOM, Slow, launch_linux_in},
    };
    use carrick_wire::bytes_of;
    const CHILD: u32 = 2;
    const SIGUSR1: u32 = 10;
    const FILE: u32 = 3;
    const JOB: u32 = 1;
    const VALUE: &str = "its value";
    alone(
        "xattr::tests::a_value_stays_until_its_tree_has_taken_it",
        || {
            let mut host = boot_on(2);
            let [action_at, handled_at, child_go, parent_go, status] =
                [512, 600, 1024, 1032, 1040].map(|at| DATA + at);
            let mut texts = Texts::default();
            let [file, name, value] = ["file", "user.one", VALUE].map(|text| texts.at(text));
            let len = VALUE.len() as u32;
            let child = [
                Step::Load(child_go.into()),
                call(SYS_FSETXATTR, [FILE, name, value, len]),
                call(SYS_FGETXATTR, [FILE, name, TO, len]),
                call(SYS_WRITE, [1, TO, len]),
                call(SYS_WRITE, [1, handled_at, 8]),
            ];
            let parent = [
                Step::Load(parent_go.into()),
                call(SYS_KILL, [CHILD, SIGUSR1]),
                call(SYS_WAIT4, [CHILD, status, 0, 0]),
                call(SYS_WRITE, [1, status, 4]),
            ];
            let makes = call(SYS_OPEN, [file, O_CREAT | RDWR, 0o644]);
            let body = [&[makes], &forks(&child, &parent)[..]].concat();
            let steps = with_handler(SIGUSR1, action_at, handled_at, &body);
            let what = mounted(&[at(c"/folder")], c"/folder", &steps, &texts);
            host.hold(child_go.into());
            host.hold(parent_go.into());
            let mut slow = Slow::new(ROOM);
            launch_linux_in(&mut host, image(), JOB, [0, 1, 0], &what);
            slow.serve(&mut host, |_, _| ());
            both_are_at(&host, [child_go, parent_go]);
            let hold = hold_next(Op::Change);
            host.let_go(child_go.into());
            slow.serve(&mut host, |_, _| ());
            assert!(hold.arrived(), "nobody waits before the change");
            host.let_go(parent_go.into());
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(JOB, ENDED)), "it waits for ever");
            let said: Vec<u8> = slow.closed.iter().flatten().copied().collect();
            let wants = [VALUE.as_bytes(), bytes_of(&1_u64), bytes_of(&0_u32)].concat();
            assert_eq!(said, wants, "the value, the handler, and a good end");
            stop(host)
        },
    )
}
