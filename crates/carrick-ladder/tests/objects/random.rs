//! Random programs over private pages, files and shared memory, against a plain model of what each should see.
use super::*;

/// So many places for pages, on both sides of the border between two lists of 2 MiB.
const PLACES: usize = 40;
fn at(n: usize) -> UserVa {
    va((2 << 21) - (20 * PAGE) as u64 + (n * PAGE) as u64)
}
/// The files, and how many pages each has.
const FILES: [(char, usize); 2] = [('a', 6), ('b', 13)];
/// No program has more spaces at once.
const SPACES: usize = 4;

/// What a mapping shows at one page.
#[derive(Clone, Copy, Debug, PartialEq)]
enum What {
    Zeros,
    /// Page number `.1` of the file with that name.
    File(char, usize),
    /// Page number `.1` of that piece of shared memory.
    Shared(usize, usize),
    /// Page number `.1` of that piece, which is a file in memory, until the program writes there.
    Copy(usize, usize),
}
#[derive(Clone, Copy, Debug)]
struct Page {
    what: What,
    /// The program has written there, and has a page of its own.
    own: Option<u8>,
    rights: Option<Rights>,
    /// It can have the right to write.
    may_write: bool,
}
#[derive(Default)]
struct Objects {
    /// The first byte of each page of each piece of shared memory.
    bytes: Vec<Vec<u8>>,
    /// Those that are files in memory, with their numbers.
    files: Vec<(usize, file_tests::File)>,
}
impl Objects {
    /// A new file in memory, and nobody has written to it.
    fn a_file(&mut self, cx: &mut Cx, pages: usize) -> file_tests::File {
        let room = file_tests::room(cx, None);
        let file = file_tests::file(cx, &room, None);
        file_tests::cut(cx, &file, (pages * PAGE) as u64);
        self.files.push((self.bytes.len(), file.clone()));
        self.bytes.push(vec![0; pages]);
        file
    }
}
impl What {
    /// What comes so many pages behind it.
    fn behind(self, pages: usize) -> What {
        match self {
            What::Zeros => What::Zeros,
            What::File(name, page) => What::File(name, page + pages),
            What::Shared(object, page) => What::Shared(object, page + pages),
            What::Copy(object, page) => What::Copy(object, page + pages),
        }
    }
}
impl Page {
    /// The page that comes so many behind it in the same mapping, if nobody has touched that.
    fn behind(&self, pages: usize) -> Page {
        Page {
            what: self.what.behind(pages),
            own: None,
            ..*self
        }
    }
    /// Everybody has the same page there. Only a private one can be written to if it's a file's.
    fn is_shared(&self) -> bool {
        match self.what {
            What::Zeros | What::Copy(..) => false,
            What::File(..) => !self.may_write,
            What::Shared(..) => true,
        }
    }
    /// Whether both are in one mapping, if `next` is the page behind this one.
    fn goes_on_in(&self, next: &Page) -> bool {
        self.what.behind(1) == next.what
            && (self.rights, self.may_write) == (next.rights, next.may_write)
    }
    /// `None` behind the end of a file or of shared memory.
    fn shows(&self, objects: &Objects) -> Option<u8> {
        match self.what {
            _ if self.own.is_some() => self.own,
            What::Zeros => Some(0),
            What::File(name, page) => {
                let (_, len) = FILES.into_iter().find(|(file, _)| *file == name)?;
                (page < len).then(|| text_at(name, page))
            }
            What::Shared(object, page) | What::Copy(object, page) => {
                objects.bytes[object].get(page).copied()
            }
        }
    }
}
/// A space, and what should be in it.
struct Program {
    space: Ref<Space>,
    has: [Option<Page>; PLACES],
}
impl Program {
    /// Mostly where it has a right to something, because otherwise nearly all that it does would be a mistake.
    fn somewhere(&self, cx: &mut Cx) -> usize {
        let has_rights = |n: &usize| self.has[*n].is_some_and(|page| page.rights.is_some());
        let there: Vec<_> = (0..PLACES).filter(has_rights).collect();
        if there.is_empty() || cx.below(6) == 0 {
            return cx.below(PLACES);
        }
        there[cx.below(there.len())]
    }
}
/// Which mappings a child has too.
#[derive(Clone, Copy, Debug)]
enum Gets {
    All,
    WhatItMayWrite,
    WhatIsPrivate,
    /// Some of its mappings and some not: the one that begins at place `n` goes if bit `n` is set.
    Some(u64),
}
impl Gets {
    fn part(self, part: &Part) -> bool {
        match self {
            Gets::All => true,
            Gets::Some(bits) => {
                bits >> ((part.range.start.get() - at(0).get()) / PAGE as u64) & 1 == 1
            }
            Gets::WhatItMayWrite => part.rights.is_some_and(|rights| rights.write),
            Gets::WhatIsPrivate => part.shows != Shows::Shared,
        }
    }
    /// `went` says of the page whether its mapping has.
    fn page(self, page: &Page, went: bool) -> bool {
        match self {
            Gets::All => true,
            Gets::Some(_) => went,
            Gets::WhatItMayWrite => page.rights.is_some_and(|rights| rights.write),
            Gets::WhatIsPrivate => !page.is_shared(),
        }
    }
}
/// How often each thing happened that makes a difference.
#[derive(Debug, Default)]
struct Met {
    forks: usize,
    refused: usize,
    /// There was no memory, and an unmap was done all the same: pages that another space has too stay in the list.
    spared: usize,
    past_the_end: usize,
    faults: usize,
    writes_to_shared: usize,
    copies: usize,
    moved: usize,
    /// What moved is still there too, as if nobody had touched it.
    left: usize,
    grown: usize,
    /// The same shared pages at a second place.
    twice: usize,
    /// A page of the program's own is thrown away, and its mapping stays.
    forgotten: usize,
    /// A child hasn't got all of it.
    kept_back: usize,
    /// A page of a program's own has gone, because its file is shorter.
    cut: usize,
    /// A program forks and has copies of a file's pages. And how often the child has others than the parent.
    copies_at_a_fork: usize,
    copies_differ: usize,
}

/// Up to four programs of one family do anything: they map zeros, files and shared memory over each other, unmap, move, change rights,
/// fork, end, read and write, by themselves or through the kernel. A third of the steps finds no memory at some place, and then
/// nothing has changed. After each step nobody sees anything but what the model says, not even a CPU that asks no kernel. Each
/// program does the same in every run.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn random_programs() {
    const PROGRAMS: u32 = 480;
    const STEPS: u32 = 60;
    alone_with_files("objects::random::random_programs", |cx| {
        let files = FILES.map(|(name, len)| (name, text(name, (len - 1) * PAGE + 100)));
        let files = Files::new(&files);
        let mut met = Met::default();
        for program in 0..PROGRAMS {
            cx.always_as(program);
            Fake::brings(Pages(1 << cx.below(7)));
            let mut objects = Objects::default();
            objects.a_file(cx, 14);
            let space = Active::own(cx).leave();
            let mut all = vec![Program {
                space,
                has: [None; PLACES],
            }];
            for step in 0..STEPS {
                let name = format!("step {step} of program {program}");
                a_step(cx, &files, &mut all, &mut objects, &mut met, &name);
                for (n, Program { space, has }) in all.iter().enumerate() {
                    Active::with(cx, space, |_, _| {
                        for (place, page) in has.iter().enumerate() {
                            let Some(was) = glances(at(place)) else {
                                continue;
                            };
                            let page = page.filter(|page| page.rights.is_some());
                            let want = page.and_then(|page| page.shows(&objects));
                            assert_eq!(Some(was), want, "page {place} of space {n} after {name}")
                        }
                    })
                }
            }
            for (n, Program { space, has }) in all.iter().enumerate() {
                for (place, page) in has.iter().enumerate() {
                    let was = Active::with(cx, space, |cx, space| read(cx, space, at(place)).ok());
                    let page = page.filter(|page| page.rights.is_some());
                    let want = page.and_then(|page| page.shows(&objects));
                    let was = was.map(|(byte, _)| byte);
                    assert_eq!(
                        was, want,
                        "page {place} of space {n} at the end of program {program}"
                    )
                }
            }
            drop((all, objects));
            cx.drain();
            finding(cx).expect("nothing is wrong with the memory")
        }
        println!("{met:?}");
        let Met {
            forks,
            refused,
            spared,
            past_the_end,
            faults,
            writes_to_shared,
            copies,
            moved,
            left,
            grown,
            twice,
            forgotten,
            kept_back,
            cut,
            copies_at_a_fork,
            copies_differ,
        } = met;
        for n in [
            forks,
            refused,
            spared,
            past_the_end,
            faults,
            writes_to_shared,
            copies,
            moved,
            left,
            grown,
            twice,
            forgotten,
            kept_back,
            cut,
            copies_at_a_fork,
            copies_differ,
        ] {
            assert!(n > 20, "some of that has hardly happened")
        }
    })
}
fn a_step(
    cx: &mut Cx,
    files: &Files,
    all: &mut Vec<Program>,
    objects: &mut Objects,
    met: &mut Met,
    name: &str,
) {
    let who = cx.below(all.len());
    let from = all[who].somewhere(cx);
    let len = 1 + cx.below((PLACES - from).min(12));
    let here = range(at(from), len);
    let refuse = match cx.below(3) {
        0 => Refuse::Only(cx.below(2) as u32),
        _ => Refuse::Only(u32::MAX),
    };
    let kind = cx.below(28);
    let name = format!("{name}, kind {kind}, {len} pages from {from} on, {refuse:?}");
    let count = all.len();
    let Program { space, has } = &mut all[who];
    match kind {
        0..3 => {
            let rights = [None, Some(READ), Some(WRITE), Some(WRITE), Some(WRITE)][cx.below(5)];
            let (what, may_write, shows) = something(cx, files, objects, len);
            let new = NewMapping {
                rights,
                mark: Mark::default(),
                what,
            };
            let (was, no) = refuse.during(|| map_at(cx, space, Some(here.start), len, new));
            let was = was.map(drop);
            if rights.is_some_and(|rights| rights.write) && !may_write {
                return assert_eq!(was, Err(MapError::Refused), "{name}");
            }
            if no {
                met.refused += 1;
                return assert_eq!(was, Err(MapError::NoMemory), "{name}");
            }
            assert_eq!(was, Ok(()), "{name}");
            for (page, what) in has[from..][..len].iter_mut().zip(shows) {
                *page = Some(Page {
                    what,
                    own: None,
                    rights,
                    may_write,
                })
            }
        }
        3 | 4 => an_unmap(cx, &mut all[who], (from, len), refuse, met, &name),
        5 => {
            let rights = [None, Some(READ), Some(WRITE), Some(WRITE)][cx.below(4)];
            let (was, no) = refuse.during(|| protect(cx, space, here, rights));
            if no {
                met.refused += 1;
                return assert_eq!(was, Err(MapError::NoMemory), "{name}");
            }
            // It stops at the first page that isn't there, or can't have that right.
            let writes = rights.is_some_and(|rights| rights.write);
            let mut pages = has[from..][..len].iter_mut();
            let changed = pages.by_ref().map_while(|page| {
                let page = page.as_mut().filter(|page| page.may_write || !writes)?;
                page.rights = rights;
                Some(())
            });
            let want = if changed.count() == len {
                Ok(())
            } else {
                Err(MapError::Refused)
            };
            assert_eq!(was, want, "{name}")
        }
        6 | 7 if count < SPACES => {
            for _ in 0..8 {
                a_touch(
                    cx,
                    &mut all[who],
                    objects,
                    Refuse::Only(u32::MAX),
                    met,
                    &name,
                )
            }
            let Program { space, has } = &mut all[who];
            let gets = [
                Gets::WhatItMayWrite,
                Gets::WhatIsPrivate,
                Gets::Some(cx.below(1 << PLACES) as u64),
                Gets::All,
            ][cx.below(6).min(3)];
            let mut went = Vec::new();
            let goes = |part: &Part| match gets.part(part) {
                true => {
                    went.push(part.range);
                    Goes::Too
                }
                false => Goes::StaysHere,
            };
            let (new, no) = refuse.during(|| space.duplicate(&mut cx.at, &cx.me, goes));
            assert_eq!(no, new.is_err(), "a fork: {name}");
            met.refused += usize::from(no);
            if let Ok(new) = new {
                met.forks += 1;
                let was = *has;
                let has = array::from_fn(|n| {
                    let went = went
                        .iter()
                        .any(|range| (range.start.get()..range.end()).contains(&at(n).get()));
                    was[n].filter(|page| gets.page(page, went))
                });
                let count = |has: &[Option<Page>]| has.iter().flatten().count();
                met.kept_back += usize::from(count(&has) < count(&was));
                let is_copy =
                    |page: &&Page| matches!(page.what, What::Copy(..)) && page.own.is_some();
                let copies = |has: &[Option<Page>]| has.iter().flatten().filter(is_copy).count();
                met.copies_at_a_fork += usize::from(copies(&was) > 0);
                met.copies_differ += usize::from(copies(&has) < copies(&was));
                all.push(Program { space: new, has });
                // Now both have the same lists. So this one needs lists of its own, or finds no memory for them.
                if cx.below(2) == 0 {
                    let refuse = Refuse::Only(cx.below(2) as u32);
                    an_unmap(cx, &mut all[who], (from, len), refuse, met, &name)
                }
            }
        }
        8 if count > 1 => drop(all.swap_remove(who)),
        16 | 17 => a_move(cx, &mut all[who], (from, len), refuse, met, &name),
        18 => it_grows(cx, &mut all[who], len, refuse, met, &name),
        19 => a_second_place(cx, &mut all[who], (from, len), refuse, met, &name),
        20 | 21 => {
            let (done, no) = refuse.during(|| forget(cx, space, here));
            if no {
                met.refused += 1;
                return assert_eq!(done, Err(MapError::NoMemory), "it forgets: {name}");
            }
            assert_eq!(done, Ok(()), "it forgets: {name}");
            for page in has[from..][..len].iter_mut().flatten() {
                met.forgotten += usize::from(page.own.take().is_some())
            }
        }
        22..27 if !objects.files.is_empty() => a_cut(cx, all, objects, refuse, met, &name),
        27 if !objects.files.is_empty() => a_write_to_a_file(cx, objects, refuse, met, &name),
        _ => {
            for _ in 0..1 + cx.below(6) {
                a_touch(cx, &mut all[who], objects, refuse, met, &name)
            }
        }
    }
}
/// A file gets another length. That needs no memory, whoever has copies of its pages.
fn a_cut(
    cx: &mut Cx,
    all: &mut [Program],
    objects: &mut Objects,
    refuse: Refuse,
    met: &mut Met,
    name: &str,
) {
    // Mostly one of which somebody has copies.
    let mut pages = all.iter().flat_map(|program| program.has.iter().flatten());
    let copied = pages.find_map(|page| match page.what {
        What::Copy(object, _) if page.own.is_some() => Some(object),
        What::Zeros | What::File(..) | What::Shared(..) | What::Copy(..) => None,
    });
    let any = objects.files[cx.below(objects.files.len())].0;
    let nr = &copied.filter(|_| cx.below(4) > 0).unwrap_or(any);
    let its = objects.files.iter().find(|(object, _)| object == nr);
    let (_, file) = its.expect("only a file has copies");
    // Long again each second time, or nobody would find a page there.
    let pages = [cx.below(4), 14][cx.below(2)];
    let ((), no) = refuse.during(|| file_tests::cut(cx, file, (pages * PAGE) as u64));
    assert!(!no, "a cut asked for memory: {name}");
    objects.bytes[*nr].resize(pages, 0);
    for page in all
        .iter_mut()
        .flat_map(|program| program.has.iter_mut().flatten())
    {
        if matches!(page.what, What::Copy(object, page) if object == *nr && page >= pages) {
            met.cut += usize::from(page.own.take().is_some())
        }
    }
}
/// Somebody writes a byte to a file by a call, also behind its end.
fn a_write_to_a_file(
    cx: &mut Cx,
    objects: &mut Objects,
    refuse: Refuse,
    met: &mut Met,
    name: &str,
) {
    let (nr, file) = &objects.files[cx.below(objects.files.len())];
    let (page, byte) = (cx.below(14), 1 + cx.below(250) as u8);
    let to = carrick_mem::WriteAt::Place((page * PAGE) as u64);
    let (done, no) = refuse.during(|| file_tests::write(cx, file, to, &[byte]));
    assert_eq!(done.is_err(), no, "a write to page {page}: {name}");
    if no {
        met.refused += 1;
        return;
    }
    let bytes = &mut objects.bytes[*nr];
    bytes.resize(bytes.len().max(page + 1), 0);
    bytes[page] = byte
}
fn an_unmap(
    cx: &mut Cx,
    Program { space, has }: &mut Program,
    (from, len): (usize, usize),
    refuse: Refuse,
    met: &mut Met,
    name: &str,
) {
    let (was, no) = refuse.during(|| unmap(cx, space, range(at(from), len)));
    if was == Err(MapError::NoMemory) {
        assert!(no, "nobody refused any: {name}");
        met.refused += 1;
        return;
    }
    assert_eq!(was, Ok(()), "{name}");
    met.spared += usize::from(no);
    has[from..][..len].fill(None)
}
/// So many pages go elsewhere, or that is refused.
fn a_move(
    cx: &mut Cx,
    Program { space, has }: &mut Program,
    (from, len): (usize, usize),
    refuse: Refuse,
    met: &mut Met,
    name: &str,
) {
    let to = cx.below(PLACES);
    let long = (len + [0, 0, 1, 5][cx.below(4)]).min(PLACES - to);
    let leaves = [Leaves::Nothing, Leaves::Zeros][cx.below(2)];
    let name = format!("a move to {long} pages from {to} on, {leaves:?}: {name}");
    let [old, new] = [(from, len), (to, long)].map(|(at_n, len)| range(at(at_n), len));
    let was = has[from..][..len].to_vec();
    let is_one = was.windows(2).all(|two| {
        let [Some(page), Some(next)] = two else {
            return false;
        };
        page.goes_on_in(next)
    });
    let can = is_one && was[0].is_some() && long >= len && !old.meets(new);
    let (done, no) = refuse.during(|| relocate(cx, space, old, new, leaves));
    if !can {
        return assert_eq!(done, Err(MapError::Refused), "{name}");
    }
    if done == Err(MapError::NoMemory) {
        assert!(no, "nobody refused any: {name}");
        met.refused += 1;
        // Making room there may need memory too. Then nothing has changed at all.
        if first_in(cx, space, new).is_none() {
            has[to..][..long].fill(None)
        }
        return;
    }
    assert_eq!(done, Ok(()), "{name}");
    met.moved += 1;
    let left = |page: &Page| (leaves == Leaves::Zeros).then(|| page.behind(0));
    for (page, was) in has[from..].iter_mut().zip(&was) {
        *page = was.as_ref().and_then(left)
    }
    met.left += usize::from(leaves == Leaves::Zeros);
    let goes_on = |n| was[0].map(|first| first.behind(n));
    for (n, page) in has[to..][..long].iter_mut().enumerate() {
        *page = was.get(n).copied().unwrap_or_else(|| goes_on(n))
    }
}
/// The next mapping that has room behind it gets so many pages more, or as many as fit. Or it's any place, and mostly refused.
fn it_grows(
    cx: &mut Cx,
    Program { space, has }: &mut Program,
    len: usize,
    refuse: Refuse,
    met: &mut Met,
    name: &str,
) {
    let any = 1 + cx.below(PLACES - 1);
    let mut ends = (1..PLACES).cycle().skip(any).take(PLACES);
    let end = ends.find(|n| has[n - 1].is_some() && has[*n].is_none());
    let to = end.filter(|_| cx.below(4) > 0).unwrap_or(any);
    let len = len.min(PLACES - to);
    let can = has[to - 1].is_some() && has[to..][..len].iter().all(Option::is_none);
    let (done, no) = refuse.during(|| extend(cx, space, range(at(to), len)));
    let name = format!("{len} pages more from {to} on: {name}");
    let want = match (can, no) {
        (false, _) => Err(MapError::Refused),
        (true, true) => Err(MapError::NoMemory),
        (true, false) => Ok(()),
    };
    assert_eq!(done, want, "{name}");
    if done.is_ok() {
        met.grown += 1;
        let last = has[to - 1];
        for (n, page) in has[to..][..len].iter_mut().enumerate() {
            *page = last.map(|last| last.behind(1 + n))
        }
    }
}
/// So many pages of a mapping are to be shown elsewhere too, also if it's shorter.
fn a_second_place(
    cx: &mut Cx,
    Program { space, has }: &mut Program,
    (from, len): (usize, usize),
    refuse: Refuse,
    met: &mut Met,
    name: &str,
) {
    // Mostly one that can.
    let shared = (from..PLACES).find(|n| has[*n].is_some_and(|page| page.is_shared()));
    let from = shared.filter(|_| cx.below(4) > 0).unwrap_or(from);
    let to = cx.below(PLACES);
    let len = len.min(PLACES - to);
    let its = has[from].filter(|page| page.is_shared() && !(to..to + len).contains(&from));
    let new = range(at(to), len);
    let (done, no) = refuse.during(|| map_again(cx, space, at(from), new));
    let name = format!("page {from} also at {to}, {len} pages: {name}");
    let Some(its) = its else {
        return assert_eq!(done, Err(MapError::Refused), "{name}");
    };
    if no {
        met.refused += 1;
        return assert_eq!(done, Err(MapError::NoMemory), "{name}");
    }
    assert_eq!(done, Ok(()), "{name}");
    met.twice += 1;
    for (n, page) in has[to..][..len].iter_mut().enumerate() {
        *page = Some(its.behind(n))
    }
}
/// Somebody reads a page or writes to it.
fn a_touch(
    cx: &mut Cx,
    program: &mut Program,
    objects: &mut Objects,
    refuse: Refuse,
    met: &mut Met,
    name: &str,
) {
    let n = program.somewhere(cx);
    let page = &mut program.has[n];
    let writes = cx.below(3) > 0;
    let byte = 1 + cx.below(250) as u8;
    let may = page.filter(|page| page.rights.is_some_and(|r| r.write || !writes));
    let want = may.map(|page| page.shows(objects));
    let was = uses(
        cx,
        &program.space,
        at(n),
        writes.then_some(byte),
        refuse,
        met,
    );
    let Some(was) = was else { return };
    // The kernel's own copy can't tell the two mistakes apart, and says so for both.
    let is_there = want.flatten();
    let name = format!("page {n}, {byte} if it writes: {writes}, {name}");
    assert_eq!(was.is_some(), is_there.is_some(), "{want:?}: {name}");
    met.faults += usize::from(want.is_none());
    met.past_the_end += usize::from(want == Some(None));
    let (Some(was), Some(page)) = (was, page) else {
        return;
    };
    if !writes {
        return assert_eq!(Some(was), is_there, "{name}");
    }
    match page.what {
        What::Shared(object, n) => {
            met.writes_to_shared += 1;
            objects.bytes[object][n] = byte
        }
        What::Zeros | What::File(..) | What::Copy(..) => {
            met.copies += usize::from(page.own.is_none());
            page.own = Some(byte)
        }
    }
}
/// Something to map: what it is, whether it can be written to, and what each of its pages shows.
fn something(
    cx: &mut Cx,
    files: &Files,
    objects: &mut Objects,
    len: usize,
) -> (Mapped<OneEach>, bool, Vec<What>) {
    let first = cx.below(6);
    match cx.below(7) {
        0 => (Mapped::Private(None), true, vec![What::Zeros; len]),
        1 => {
            // Now and then it ends in the middle of the mapping.
            let pages = [len, len, len.div_ceil(2)][cx.below(3)];
            // Shared memory and a file in memory look the same to whoever has them mapped.
            let nr = objects.bytes.len();
            let object = if cx.below(2) == 0 {
                objects.bytes.push(vec![0; pages]);
                MemObject::zeros(&mut cx.at, Pages(pages), None).expect("room")
            } else {
                objects.a_file(cx, pages)
            };
            let what = Mapped::Shared(Source {
                object,
                first: PageNr(0),
                most: ALL,
                keeps: None,
            });
            (what, true, (0..len).map(|n| What::Shared(nr, n)).collect())
        }
        // A file in memory that is there already.
        kind @ 4.. if !objects.files.is_empty() => {
            let (nr, file) = &objects.files[cx.below(objects.files.len())];
            let source = Source {
                object: file.clone(),
                first: PageNr(first as u64),
                most: ALL,
                keeps: None,
            };
            let pages = (0..len).map(|n| first + n);
            if kind > 4 {
                let shows = pages.map(|page| What::Copy(*nr, page)).collect();
                (Mapped::Private(Some(source)), true, shows)
            } else {
                let shows = pages.map(|page| What::Shared(*nr, page)).collect();
                (Mapped::Shared(source), true, shows)
            }
        }
        kind => {
            let (name, _) = FILES[cx.below(2)];
            let source = Source {
                object: files.object(cx, name),
                first: PageNr(first as u64),
                most: ALL,
                keeps: None,
            };
            let shows = (0..len).map(|n| What::File(name, first + n)).collect();
            if kind == 2 {
                (Mapped::Private(Some(source)), true, shows)
            } else {
                (Mapped::Shared(source), false, shows)
            }
        }
    }
}
/// The program reads a byte or writes one, or the kernel does for it from elsewhere. `None` if there was no memory, and otherwise
/// the byte, or that there is none.
fn uses(
    cx: &mut Cx,
    space: &Ref<Space>,
    at: UserVa,
    writes: Option<u8>,
    refuse: Refuse,
    met: &mut Met,
) -> Option<Option<u8>> {
    if cx.below(4) == 0 {
        let mut byte = [writes.unwrap_or(0)];
        let done = match writes {
            Some(_) => put(cx, space, at.get(), &mut byte),
            None => get(cx, space, at.get(), &mut byte),
        };
        return Some(done.is_ok().then_some(byte[0]));
    }
    let (done, no) = Active::with(cx, space, |cx, space| {
        refuse.during(|| match writes {
            Some(byte) => write(cx, space, at, byte).map(|_| byte),
            None => read(cx, space, at).map(|(byte, _)| byte),
        })
    });
    assert_eq!(no, matches!(done, Err(TouchError::NoMemory)), "{done:?}");
    met.refused += usize::from(no);
    match done {
        Err(TouchError::NoMemory) => None,
        done => Some(done.ok()),
    }
}
