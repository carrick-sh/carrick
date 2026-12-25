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
#[derive(Clone, Copy, Debug)]
enum What {
    Zeros,
    /// Page number `.1` of the file with that name.
    File(char, usize),
    /// Page number `.1` of that piece of shared memory.
    Shared(usize, usize),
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
/// The first byte of each page of each piece of shared memory.
type Objects = Vec<Vec<u8>>;
impl Page {
    /// `None` behind the end of a file or of shared memory.
    fn shows(&self, objects: &Objects) -> Option<u8> {
        match self.what {
            _ if self.own.is_some() => self.own,
            What::Zeros => Some(0),
            What::File(name, page) => {
                let (_, len) = FILES.into_iter().find(|(file, _)| *file == name)?;
                (page < len).then(|| text_at(name, page))
            }
            What::Shared(object, page) => objects[object].get(page).copied(),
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
}

/// Up to four programs of one family do anything: they map zeros, files and shared memory over each other, unmap, change rights,
/// fork, end, read and write, by themselves or through the kernel. A third of the steps finds no memory at some place, and then
/// nothing has changed. After each step nobody sees anything but what the model says, not even a CPU that asks no kernel. Each
/// program does the same in every run.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn random_programs() {
    const PROGRAMS: u32 = 120;
    const STEPS: u32 = 60;
    alone_with_files("objects::random::random_programs", |cx| {
        let files = FILES.map(|(name, len)| (name, text(name, (len - 1) * PAGE + 100)));
        let files = Files::new(&files);
        let mut met = Met::default();
        for program in 0..PROGRAMS {
            cx.always_as(program);
            Fake::brings(Pages(1 << cx.below(7)));
            let mut objects = Objects::new();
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
                        "page {place} of space {n} after program {program}"
                    )
                }
            }
            drop(all);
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
        } = met;
        for n in [
            forks,
            refused,
            spared,
            past_the_end,
            faults,
            writes_to_shared,
            copies,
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
    let kind = cx.below(16);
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
            let (new, no) = refuse.during(|| space.duplicate(&mut cx.at, &cx.me, |_| true));
            assert_eq!(no, new.is_err(), "a fork: {name}");
            met.refused += usize::from(no);
            if let Ok(new) = new {
                met.forks += 1;
                let has = *has;
                all.push(Program { space: new, has });
                // Now both have the same lists. So this one needs lists of its own, or finds no memory for them.
                if cx.below(2) == 0 {
                    let refuse = Refuse::Only(cx.below(2) as u32);
                    an_unmap(cx, &mut all[who], (from, len), refuse, met, &name)
                }
            }
        }
        8 if count > 1 => drop(all.swap_remove(who)),
        _ => {
            for _ in 0..1 + cx.below(6) {
                a_touch(cx, &mut all[who], objects, refuse, met, &name)
            }
        }
    }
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
            objects[object][n] = byte
        }
        What::Zeros | What::File(..) => {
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
    match cx.below(4) {
        0 => (Mapped::Private(None), true, vec![What::Zeros; len]),
        1 => {
            // Now and then it ends in the middle of the mapping.
            let pages = [len, len, len.div_ceil(2)][cx.below(3)];
            let object = MemObject::zeros(&mut cx.at, Pages(pages)).expect("room");
            let what = Mapped::Shared(Source {
                object,
                first: PageNr(0),
                most: ALL,
            });
            objects.push(vec![0; pages]);
            let nr = objects.len() - 1;
            (what, true, (0..len).map(|n| What::Shared(nr, n)).collect())
        }
        kind => {
            let (name, _) = FILES[cx.below(2)];
            let source = Source {
                object: files.object(cx, name),
                first: PageNr(first as u64),
                most: ALL,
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
