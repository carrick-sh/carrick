//! What a program reads about the mounts of its container. The record `shows_mounts` has what Linux says of those that Docker has made.
extern crate std;
use crate::{
    attributes::tests::tree,
    calls::{DATA, PAGE, Texts, boot_on, call, runs_in},
    mounting::tests::{STAT, its, mounted, says},
};
use carrick_ladder::{alone::alone, fake_cpu::Step, hosted::stop};
use carrick_linux_abi::{Device, MountAt, Programs, x86_64::*};
use core::ffi::CStr;
use std::{ffi::CString, format, string::String, vec::Vec};

/// Where a call puts its answer.
const TO: u32 = DATA + PAGE as u32;
fn at(path: &CStr, programs: Programs) -> MountAt<'_> {
    MountAt {
        path,
        limit: None,
        programs,
    }
}
/// Opens it and says all of it, if it has no more than so many pages.
fn shows(path: u32, pages: usize) -> Vec<Step> {
    const ITS: u32 = 3;
    let one = [
        call(SYS_READ, [ITS, TO, PAGE as u32]),
        call(SYS_WRITE, [1, TO, PAGE as u32]),
    ];
    let mut all = Vec::from([call(SYS_OPEN, [path, 0])]);
    all.extend(one.iter().cycle().take(2 * pages));
    all.push(call(SYS_CLOSE, [ITS]));
    all
}
/// Its text, page by page, as long as `read` had some.
fn text(said: &[u8], answers: &[i64]) -> String {
    let mut all = Vec::new();
    for (page, its) in said.chunks(PAGE).zip(answers[1..].chunks(2)) {
        all.extend_from_slice(&page[..its[0] as usize])
    }
    String::from_utf8(all).expect("a text")
}
const MOUNTS: [(&CStr, &str); 5] = [
    (c"/", "/"),
    (c"/proc", "/proc"),
    (c"/dev", "/dev"),
    (c"/dev/shm", "/dev/shm"),
    (c"/folder/a b\\c", "/folder/a\\040b\\134c"),
];
/// Each mount is there once, in the order in which it was mounted, with the device that `stat` says.
#[test]
fn both_lists_say_what_stat_says() {
    alone("listed::tests::both_lists_say_what_stat_says", || {
        let mut host = boot_on(1);
        let mounts = [
            at(c"/folder", Programs::MayRun),
            at(c"/folder/a b\\c", Programs::NeverRun),
        ];
        let mut texts = Texts::default();
        let lists = [
            "/proc/self/mountinfo",
            "/proc/1/task/1/mountinfo",
            "/proc/mounts",
            "/proc/self/mounts",
        ];
        let lists = lists.map(|path| shows(texts.at(path), 1));
        let stats = MOUNTS.map(|(path, _)| {
            let path = texts.at(path.to_str().expect("a text"));
            Vec::from(says(SYS_STAT, path, STAT))
        });
        let steps = [lists.concat(), stats.concat()].concat();
        let what = mounted(&mounts, c"/", &steps, &texts);
        let (said, answers) = runs_in(&mut host, tree(), 1, &what);
        let (lists, stats) = said.split_at(4 * PAGE);
        let each = lists.chunks(PAGE).zip(answers.chunks(4));
        let each: Vec<_> = each.map(|(said, answers)| text(said, answers)).collect();
        let [info, threads, plain, by_link] = &each[..] else {
            panic!("four lists")
        };
        assert_eq!(threads, info, "a thread's list");
        assert_eq!(by_link, plain, "where the link leads");

        let rows: Vec<Vec<&str>> = info.lines().map(|row| row.split(' ').collect()).collect();
        assert!(
            rows.iter().all(|row| row.len() == 10),
            "the fields of a mount: {info}"
        );
        let ways: Vec<_> = rows.iter().map(|row| row[4]).collect();
        let in_order = ["/", "/proc", "/dev", "/dev/shm", "/folder", MOUNTS[4].1];
        assert_eq!(ways, in_order, "where each is");
        let how: Vec<_> = rows.iter().map(|row| (row[5], row[7])).collect();
        let usual = "rw,nosuid,nodev,noexec,relatime";
        let all = [
            ("ro,noatime", "carrick"),
            ("rw", "proc"),
            ("rw,nosuid,relatime", "tmpfs"),
            (usual, "tmpfs"),
            ("rw,nosuid,nodev,relatime", "tmpfs"),
            (usual, "tmpfs"),
        ];
        assert_eq!(how, all, "how each is mounted");
        // The mount that it's in: the last one is in `/folder`, and `/dev/shm` in `/dev`.
        let on = |row: &[&str]| rows.iter().position(|its| its[0] == row[1]);
        let on: Vec<_> = rows.iter().map(|row| on(row)).collect();
        assert_eq!(on, [None, Some(0), Some(0), Some(2), Some(0), Some(4)]);

        let as_mounts = rows.iter().map(|row| {
            let (way, how, kind) = (row[4], row[5], row[7]);
            format!("{kind} {way} {kind} {how} 0 0\n")
        });
        assert_eq!(*plain, as_mounts.collect::<String>(), "the other list");

        for ((_, way), stat) in MOUNTS.iter().zip(stats.chunks(STAT)) {
            let row = rows.iter().find(|row| row[4] == *way).expect("its row");
            let [major, minor] = Device(its(stat).device).numbers();
            assert_eq!(row[2], format!("{major}:{minor}"), "{way}: its device");
        }
        stop(host)
    })
}
/// As many mounts as a launch may ask for, and each has a long name.
#[test]
fn a_long_list_is_all_there() {
    alone("listed::tests::a_long_list_is_all_there", || {
        let mut host = boot_on(1);
        let name = |n: usize| format!("/folder/{n}{}", "x".repeat(100));
        let ways: Vec<String> = (0..59).map(name).collect();
        let paths = ways.iter().map(|way| CString::new(way.as_str()));
        let paths: Vec<CString> = paths.map(|path| path.expect("no zero")).collect();
        let first = at(c"/folder", Programs::MayRun);
        let all = paths.iter().map(|path| at(path, Programs::NeverRun));
        let mounts: Vec<_> = [first].into_iter().chain(all).collect();
        let mut texts = Texts::default();
        let path = texts.at("/proc/self/mountinfo");
        let what = mounted(&mounts, c"/", &shows(path, 4), &texts);
        let (said, answers) = runs_in(&mut host, tree(), 1, &what);
        assert!(answers[1] > 0, "a list of all mounts: {answers:?}");
        let text = text(&said, &answers);
        let its: Vec<_> = text
            .lines()
            .filter_map(|row| row.split(' ').nth(4))
            .collect();
        assert_eq!(its[5..], ways, "a list of all mounts");
        stop(host)
    })
}
