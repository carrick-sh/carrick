//! The host hears which stretches of an image will be wanted soon: each once, whoever comes first.
use super::*;
use carrick_files::{Asker, Layers, NewLayer, NewTimes, Origin, Part, TreeId, WriteAt, WriteTo};
use carrick_kernel::Secret;
use carrick_mem::{Tally, Transfer};
use carrick_wire::image::Soon;

const STRETCH: usize = Soon::LEN as usize;
/// So many pages are in one.
const PAGES: usize = STRETCH / PAGE;
/// Three stretches and a bit. It begins behind the image's tables, and a stretch at an even place.
const LONG: usize = 3 * STRETCH + 5 * PAGE;

/// The one file, and where it begins in its image. That is the machine's only one, so the first stretch of it is number 0.
fn one_file() -> (Files, usize) {
    let long = text('a', LONG);
    let files = Files::new(&[('a', long.clone())]);
    let all = files.bytes();
    let begins = all.windows(long.len()).position(|some| some == long);
    (files, begins.expect("the file is there"))
}
const NONE: [u32; 0] = [];
/// Which ones the kernel has named since the last look.
fn wishes() -> Vec<u32> {
    let all = FakeCpu::wishes().into_iter();
    all.map(Soon::number).collect()
}
/// How many times the host has heard one.
fn heard() -> u64 {
    Fake::counts()[Count::WantedSoon as usize]
}
fn reads(cx: &mut Cx, space: &Space, page: usize) {
    read(cx, space, va(place(page))).expect("it may be read");
}

/// Before the kernel copies from a file, it names every stretch that it will read. The second time it names none, however the
/// file is read.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn a_file_that_is_read_twice_is_wanted_once() {
    alone_with_files(
        "objects::soon::a_file_that_is_read_twice_is_wanted_once",
        |cx| {
            FakeCpu::hears_wishes();
            let (files, begins) = one_file();
            let file = files.node(cx, 'a');
            let mut first = [0; 4];
            let looked = file.look_at(&mut cx.at, &cx.me, 0, &mut first, Until::default());
            assert_eq!(looked.expect("it isn't damaged"), 4);
            let number = |at: usize| ((begins + at) / STRETCH) as u32;
            assert_eq!(wishes(), [number(0)], "the head of a file");

            let space = Active::own(cx);
            let to = pages(0, LONG.div_ceil(PAGE));
            map(cx, &space, Some(to.start), to.pages.0, WRITE).expect("room");
            let reads_all = |cx: &mut Cx, step: usize| {
                for from in (0..LONG).step_by(step) {
                    let to = range_of(place(0) + from as u64, step.min(LONG - from));
                    let mut to = Transfer::new(&space, to.expect("in the user half"));
                    let done =
                        file.read(&mut cx.at, &cx.me, from as u64, &mut to, Until::default());
                    assert!(done.is_ok(), "it may be read")
                }
            };
            let all = range_of(place(0), LONG).expect("in the user half");
            let mut all = Transfer::new(&space, all);
            let done = file.read_in_a_turn(&mut cx.at, &cx.me, 0, &mut all, Until::default());
            assert!(done.is_ok(), "it may be read");
            assert_eq!(
                wishes(),
                NONE,
                "others may wait for whoever reads in a turn"
            );
            reads_all(cx, LONG);
            let rest: Vec<_> = (number(0) + 1..=number(LONG - 1)).collect();
            assert_eq!(
                wishes(),
                rest,
                "all of a file, and its first stretch was named before"
            );
            assert_eq!(heard(), 1 + rest.len() as u64);
            for step in [LONG, 64 << 10] {
                reads_all(cx, step);
                assert_eq!(wishes(), NONE, "the second time, {step} bytes at once")
            }
        },
    )
}

/// Somebody reads a small file into much room. The host brings its stretch, and none of the large file behind it.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn a_read_wants_no_more_than_the_file() {
    alone_with_files("objects::soon::a_read_wants_no_more_than_the_file", |cx| {
        FakeCpu::hears_wishes();
        let files = Files::new(&[('a', text('a', PAGE)), ('b', text('b', LONG))]);
        let file = files.node(cx, 'a');
        let mut much = vec![0; 2 * STRETCH];
        let got = file.look_at(&mut cx.at, &cx.me, 0, &mut much, Until::default());
        assert_eq!(got.expect("it isn't damaged"), PAGE);
        assert_eq!(wishes(), [0], "only the file's own");
        file.wanted_soon(&mut cx.at, PAGE as u64, STRETCH);
        assert_eq!(wishes(), NONE, "nothing is behind its end")
    })
}

/// Somebody copies a file. The host hears of all that will be read before the write begins, because others may wait for the written file's turn. So
/// it's enough here that the other one is an image's too, to which nobody can write.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn a_copy_says_what_it_will_read() {
    alone_with_files("objects::soon::a_copy_says_what_it_will_read", |cx| {
        FakeCpu::hears_wishes();
        let files = Files::new(&[('a', text('a', LONG)), ('b', text('b', PAGE))]);
        let (file, to) = (files.node(cx, 'a'), files.node(cx, 'b'));
        let mut copies = |at: u64| {
            let to_write = WriteTo {
                at: WriteAt::End,
                most: u64::MAX,
                times: &NewTimes::default,
            };
            let from = Part {
                of: Origin::File(&file),
                at,
                len: LONG,
            };
            let by = &Asker::nobody(&cx.me);
            let end = to.copies(&mut cx.at, by, to_write, from, Until::default());
            assert!(end.is_err(), "nobody writes to an image")
        };
        copies(LONG as u64);
        assert_eq!(wishes(), NONE, "nothing is behind its end");
        copies(0);
        assert_eq!(wishes(), [0, 1, 2, 3], "the stretches of a copy");
    })
}

/// A container's root is a layer over an image. What a program reads there is named too, before the file's turn.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn a_file_under_a_layer_is_wanted_too() {
    static LAYERS: Layers<Fake> = Layers::new();
    alone_with_files("objects::soon::a_file_under_a_layer_is_wanted_too", |cx| {
        FakeCpu::hears_wishes();
        let (files, begins) = one_file();
        let new = NewLayer {
            id: TreeId::new(9500),
            by: Tally::new(&mut cx.at).expect("there is memory"),
            secret: Secret::new([1, 2]),
        };
        let root = LAYERS.over(&mut cx.at, &files.root, new);
        let root = root.expect("nobody changes an image");
        let asker = Asker::nobody(&cx.me);
        let name = Name::new(b"a").expect("a name");
        let file = root.lookup(&mut cx.at, &asker, name, Until::default());
        let file = file.expect("it isn't damaged").expect("it's there");
        let space = Active::own(cx);
        map(cx, &space, Some(va(place(0))), LONG.div_ceil(PAGE), WRITE).expect("room");
        let to = range_of(place(0), LONG).expect("in the user half");
        let mut to = Transfer::new(&space, to);
        let done = file.read(&mut cx.at, &cx.me, 0, &mut to, Until::default());
        assert!(done.is_ok(), "it may be read");
        let all: Vec<_> = (0..=((begins + LONG - 1) / STRETCH) as u32).collect();
        assert_eq!(wishes(), all, "a layer says what its image says")
    })
}

/// A program uses its files where they are mapped. The first fault in a stretch names it. After that a fork, another space and a
/// write find that somebody has, and what isn't an image's page is nobody's business.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn whoever_shares_an_image_finds_what_was_wanted() {
    alone_with_files(
        "objects::soon::whoever_shares_an_image_finds_what_was_wanted",
        |cx| {
            FakeCpu::hears_wishes();
            let (files, begins) = one_file();
            // The page of the file with which the second stretch begins, and so on.
            let border = |nr: usize| (nr * STRETCH - begins) / PAGE;
            let all = pages(0, LONG / PAGE);
            let space = Active::own(cx);
            files.map(cx, &space, ('a', 0), all, WRITE);
            wishes();
            reads(cx, &space, 0);
            assert_eq!(wishes(), [0], "the first page");
            reads(cx, &space, border(1) - 1);
            assert_eq!(wishes(), NONE, "the last page of the same stretch");

            let child = fork(cx, &space);
            let parent = space.leave();
            Active::with(cx, &child, |cx, space| reads(cx, space, 1));
            let other = Active::own(cx);
            files.map(cx, &other, ('a', 0), all, WRITE);
            reads(cx, &other, 2);
            write(cx, &other, va(place(3)), 1).expect("it may be written");
            assert_eq!(
                wishes(),
                NONE,
                "a child, another program, and one that writes"
            );

            write(cx, &other, va(place(border(1))), 1).expect("it may be written");
            assert_eq!(wishes(), [1], "whoever writes copies the page");
            let new = pages(LONG as u64, 1);
            map(cx, &other, Some(new.start), 1, WRITE).expect("room");
            reads(cx, &other, LONG);
            assert_eq!(wishes(), NONE, "new memory");
            other.leave();
            Active::with(cx, &parent, |cx, space| reads(cx, space, border(1) + PAGES));
            assert_eq!((wishes(), heard()), (vec![2], 3), "the parent goes on")
        },
    )
}

/// While the host still brings a stretch for one CPU, another one faults there. It names nothing, because whoever sets the bit asks,
/// and does it first.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn two_cpus_name_a_stretch_once() {
    static ASKS: Meeting = Meeting::new("a CPU faults while another one asks the host");
    alone("objects::soon::two_cpus_name_a_stretch_once", || {
        on(2, 32 << 20, 0, |cx| {
            let space = Active::shared(cx);
            if cx.cpu.0 == 0 {
                FakeCpu::hears_wishes();
                let (files, _) = one_file();
                files.map(cx, &space, ('a', 0), pages(0, 2), READ);
                cx.meet();
                let mut asks = ASKS.stays(1);
                let stays = || asks.stay();
                Fake::during(Place::Counts(Count::WantedSoon), stays, || {
                    reads(cx, &space, 0)
                });
                assert_eq!(wishes(), [0], "two CPUs, and one stretch")
            } else {
                let mut asks = ASKS.comes(1);
                cx.meet();
                asks.wait();
                reads(cx, &space, 1);
                asks.come();
            }
            cx.meet()
        })
    })
}

/// Most hosts bring each page by itself, and say so to the first request. Nobody asks again.
#[test]
#[cfg_attr(miri, ignore = "Miri can't map a file")]
fn a_host_that_brings_nothing_hears_of_it_once() {
    alone_with_files(
        "objects::soon::a_host_that_brings_nothing_hears_of_it_once",
        |cx| {
            let (files, _) = one_file();
            let space = Active::own(cx);
            files.map(cx, &space, ('a', 0), pages(0, LONG / PAGE), READ);
            (0..LONG / PAGE).for_each(|page| reads(cx, &space, page));
            assert_eq!(
                (wishes(), heard()),
                (vec![0], 0),
                "each page of a long file"
            )
        },
    )
}
