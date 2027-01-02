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
