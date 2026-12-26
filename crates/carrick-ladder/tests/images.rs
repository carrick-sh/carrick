//! A packed image goes from a file of the host into a program's memory. The machine is the fake CPU's, and its host maps the
//! file as `carrick` does.
use carrick_arch::{CpuId, Frame};
use carrick_ladder::{
    alone::{alone, stops},
    fake_cpu::{Fake, FakeCpu, Host, Setup, Step},
    hosted::{CODE, LEAVE, PAGE, Slow, boot, code, launch_in, short, stop, write},
    one_each::own_errands,
    toy::{FORK, PASS, READ_FIRST, START, TOY},
};
use carrick_linux::{About, Contents, Gid, Image, Mode, Packer, TreePath, Uid, WallTime};
use carrick_machine::RAM_BASE;
use carrick_mem::{ImageBytes, PageNr};
use carrick_wire::{
    Command, Cursor, Gpa, Record, Verb,
    image::{BLOCK, FileBytes, NodeNr, PackedHead, PackedName, Piece, Tables, What},
};
use std::ops::Range;

#[cfg(all(
    not(miri),
    any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64")
    )
))]
#[path = "images/closing.rs"]
mod closing;

/// An image with one file in its root folder.
fn image(bytes: &[u8]) -> Image {
    let about = About {
        user: Uid(0),
        group: Gid(0),
        mode: Mode(0o644),
        modified: WallTime(0),
    };
    let mut packer = Packer::new();
    let at = TreePath::new("/greeting").expect("a path");
    let file = packer.file(&at, about, Contents::Here(bytes.into()));
    file.expect("nobody has that name");
    Image::of(packer).expect("room for a small file")
}
/// The toy's stack, behind its code. No step uses it, and nobody may write to the code.
const STACK: u64 = CODE + PAGE as u64;
const READ: Step = Step::Call([READ_FIRST, STACK, 1024]);

/// Two images are mapped, and each program finds the file of its own, also one that has started another, or goes on twice.
/// One without an image finds nothing.
#[test]
#[cfg_attr(miri, ignore = "it takes Miri minutes")]
fn each_program_reads_its_own_image() {
    alone("each_program_reads_its_own_image", || {
        let (mut host, mut slow) = (boot(2), Slow::new(PAGE));
        let (first, second) = (b"this is the first image\n", b"and this is another one\n");
        let len = first.len();
        let reads = [READ, write(STACK, len), LEAVE];
        let mut says = |host: &mut Host, image: Option<&Range<Gpa>>, job, code: &[u8]| {
            launch_in(host, TOY, image, job, [0, job, 0], code);
            slow.serve(host, |_, _| ());
            slow.closed.pop().expect("it has an output")
        };
        let one = host.map_image(image(first).file());
        assert_eq!(says(&mut host, Some(&one), 1, &code(&reads)), first);
        // The machine runs already, and gets another one.
        let other = host.map_image(image(second).file());
        assert_eq!(says(&mut host, Some(&other), 2, &code(&reads)), second);
        let again = says(&mut host, Some(&one), 3, &code(&reads));
        assert_eq!(again, first, "the second image hides the first");
        let none = says(&mut host, None, 4, &code(&reads));
        assert_eq!(none, [0; 24], "it has no image, and reads one");

        // The container ends with the first of the two. It passes the token twice, so the other one has passed it once
        // before that, and has written.
        let pass = Step::Call([PASS, 0, 0]);
        let twice = [Step::Call([FORK, 0, 0]), READ, reads[1], pass, pass, LEAVE];
        let both = says(&mut host, Some(&other), 5, &code(&twice));
        assert_eq!(both, second.repeat(2), "a copy has the same image");
        let child = code(&reads);
        let start = |at: u64| Step::Call([START, at, child.len() as u64]);
        let own = |at| code(&[start(at), LEAVE]);
        let at = CODE + own(0).len() as u64;
        let parent = [own(at), child.clone()].concat();
        let its = says(&mut host, Some(&one), 6, &parent);
        assert_eq!(its, first, "a program that it starts has the same image");
        stop(host)
    })
}

const SENSELESS: &str = "the host sent a command that makes no sense";
/// Nothing is in the area for images yet.
fn a_launch_with(image: u64, image_len: u64) {
    let mut host = boot(1);
    let command = Command {
        personality: TOY,
        image,
        image_len,
        ..short(Verb::Launch, 1)
    };
    let wanted = host.command(&command, &[]);
    assert!(wanted, "it has just begun");
    Slow::new(PAGE).serve(&mut host, |_, _| ())
}
/// The kernel's own memory is no image. If it took it for one, a program could read whatever is there.
#[test]
fn a_launch_with_an_image_in_ram_stops_the_kernel() {
    let name = "a_launch_with_an_image_in_ram_stops_the_kernel";
    stops(name, SENSELESS, || a_launch_with(RAM_BASE.0, BLOCK))
}
/// `Kill` and `Stop` start nothing, so they have none.
#[test]
fn a_kill_with_an_image_stops_the_kernel() {
    stops("a_kill_with_an_image_stops_the_kernel", SENSELESS, || {
        let mut host = boot(1);
        let command = Command {
            image: BLOCK,
            ..short(Verb::Kill, 1)
        };
        assert!(host.command(&command, &[]), "it has just begun");
        Slow::new(PAGE).serve(&mut host, |_, _| ())
    })
}

fn on_one_cpu(test: impl Fn() + Sync) {
    let setup = Setup {
        cpus: 1,
        ram: 32 << 20,
        drain: own_errands,
    };
    Fake::run(setup, |_: CpuId, _, _| test());
}
/// Only whole blocks in the area that the boot record keeps for images.
#[test]
fn an_image_is_in_its_area() {
    alone("an_image_is_in_its_area", || {
        on_one_cpu(|| {
            let there = FakeCpu::map_image(image(b"some").file());
            let (at, len) = (there.start.0, there.end.0 - there.start.0);
            // SAFETY: there is one at `at`, and nobody looks into any other.
            let is_one = |at, len| unsafe { ImageBytes::new::<Fake>(Gpa(at), len) }.is_some();
            assert!(is_one(at, len));
            let wrong = [
                (at - BLOCK, BLOCK, "in RAM"),
                (at - BLOCK, 2 * BLOCK, "half of it in RAM"),
                (at, 0, "empty"),
                (at, len + 4096, "not whole blocks"),
                (at + 4096, len, "in the middle of a block"),
                (at, 17 << 30, "longer than the area"),
                (at, u64::MAX - 4095, "longer than all memory"),
            ];
            for (at, len, what) in wrong {
                assert!(!is_one(at, len), "an image that is {what}")
            }
        })
    })
}

/// The host maps it, and the kernel hears where.
fn mapped(image: Image) -> (Gpa, ImageBytes) {
    let there = FakeCpu::map_image(image.file());
    let len = there.end.0 - there.start.0;
    // SAFETY: it was mapped just now.
    let bytes = unsafe { ImageBytes::new::<Fake>(there.start, len) };
    (there.start, bytes.expect("it's in its area"))
}
/// So a program can tell two files of two images apart, whatever the images call them.
#[test]
fn each_image_has_another_number() {
    alone("each_image_has_another_number", || {
        on_one_cpu(|| {
            // The first one takes two blocks: one for its tables, and one for the file.
            let long = vec![1; BLOCK as usize];
            let all = [&long[..], b"short", b"other"].map(|bytes| mapped(image(bytes)).1);
            let numbers = all.map(|image| image.number::<Fake>());
            assert_eq!(numbers, [1, 3, 4], "one for each block of 2 MiB");
        })
    })
}

#[expect(clippy::disallowed_methods, reason = "there is no `Node` here")]
fn record<T: Record>(image: &ImageBytes, at: Option<Piece>) -> T {
    let bytes = image.piece(at.expect("a place in the image"));
    let mut bytes = Cursor::new(bytes.expect("it's inside"));
    bytes.take().expect("as long as the record")
}
/// The tables, and where its one file is.
fn the_file(image: &ImageBytes) -> (Tables, FileBytes) {
    let head: PackedHead = record(image, Some(Piece::HEAD));
    let tables = head.tables(image.file_len()).expect("a good head");
    let what = |nr| tables.what(nr, &record(image, tables.node(nr)));
    let Some(What::Folder(root)) = what(NodeNr::ROOT) else {
        panic!("the root is a folder")
    };
    let mut files = (0..root.len()).filter_map(|n| {
        let name: PackedName = record(image, tables.name(root.name(n)?));
        match what(name.node())? {
            What::File(bytes) => Some(bytes),
            What::Folder(_) | What::Link(_) | What::Special => None,
        }
    });
    (tables, files.next().expect("the file"))
}
/// Whoever wants more than there is gets nothing: not what lies behind the image, and no page of another file.
#[test]
#[expect(clippy::disallowed_methods, reason = "this is its test")]
fn a_piece_ends_with_its_image() {
    alone("a_piece_ends_with_its_image", || {
        on_one_cpu(|| {
            // A bit longer than a block.
            let some: Vec<u8> = (0..251).collect();
            let long = some.repeat(BLOCK as usize / some.len() + 20);
            let (_, short) = mapped(image(b"short"));
            let (at, all) = mapped(image(&long));
            let (_, file) = the_file(&all);
            let its = file.piece();
            assert_eq!(all.piece(its), Some(&long[..]), "the file's bytes");
            assert_eq!(short.piece(its), None, "it's from a longer image");

            // The image's pages one after the other, and none behind the last one.
            let first = Frame((at.0 + its.at()) / PAGE as u64);
            let pages = long.len().div_ceil(PAGE) as u64;
            for page in [0, 1, pages - 1] {
                let frame = all.frame(file, PageNr(page));
                assert_eq!(frame, Some(Frame(first.0 + page)), "page {page}");
            }
            for page in [pages, pages + 1, u64::MAX] {
                assert_eq!(
                    all.frame(file, PageNr(page)),
                    None,
                    "page {page} of {pages}"
                );
            }
            assert_eq!(
                short.frame(file, PageNr(pages - 1)),
                None,
                "of another image"
            );
        })
    })
}
