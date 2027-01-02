//! Files of a container's root that are in no folder, as `O_TMPFILE` makes them. That two give one its first name at once is in the model of `carrick-files`.
use super::{
    super::{
        Cx,
        bytes::{END, Program},
        in_the_kernel, one_of_each, packed, root_of,
    },
    files_in, layer, links, over, pieces,
};
use carrick_arch::Pages;
use carrick_files::{
    Asker, ChangeEnd, Kind, MayGetAName, NewNameless, NewTimes, OwnerBytes, Refused, Seen,
};
use carrick_mem::Tally;
use carrick_sync::{At, TreeL, Until};

/// Nobody finds it, and no folder hears of it. It gets one name if it may, and from then on it's a file like any other, which also counts as one.
#[test]
fn a_new_file_without_a_name_may_get_one() {
    let test = "layer::nameless::a_new_file_without_a_name_may_get_one";
    in_the_kernel(test, |cx| {
        let root = over(cx, &root_of(&packed(one_of_each)));
        let new = cx.folder(&root, "new");
        let program = Program::new(cx, Pages(1));
        let all = files_in(cx, &root);
        // One folder is the image's, and the other one the layer's own.
        for (folder, later) in [
            (cx.go(&root, "a"), MayGetAName::No),
            (new.clone(), MayGetAName::Yes),
        ] {
            let before = (cx.attr(&folder).expect("it's there"), cx.names(&folder));
            let file = cx.nameless(&folder, later).expect("there is memory");
            let attr = cx.attr(&file).expect("it's open");
            assert_eq!((attr.kind, attr.links, attr.size), (Kind::File, 0, 0));
            let is = (cx.attr(&folder).expect("it's there"), cx.names(&folder));
            assert_eq!(is, before, "its folder hears nothing");
            assert!(cx.called(&file).is_err(), "it's in no folder");
            let end = cx.removes(&file, None);
            assert!(matches!(end, Err(ChangeEnd::Missing)), "{end:?}");
            let done = program.writes(cx, &file, END, b"bytes");
            assert_eq!(done.expect("there is room").count, 5);

            let end = cx.links(&file, (&root, "a"));
            assert!(
                matches!(end, Err(ChangeEnd::Taken)),
                "a taken name comes first: {end:?}"
            );
            let end = cx.links(&file, (&root, "one"));
            if later == MayGetAName::No {
                let refused = matches!(end, Err(ChangeEnd::Missing));
                assert!(refused, "this one never gets a name: {end:?}");
                assert_eq!(files_in(cx, &root), all);
                continue;
            }
            end.expect("it may get one");
            let named = cx.go(&root, "one");
            assert!(named.same(&file), "it has that name");
            assert_eq!(cx.look_at(&named, 0, 99).expect("a file"), b"bytes");
            assert_eq!(files_in(cx, &root), all + 1, "how many files there are");
            cx.links(&file, (&folder, "two")).expect("it has one");
            assert_eq!((links(cx, &file), files_in(cx, &root)), (2, all + 1));
            cx.removes(&root, Some("one")).expect("it's there");
            cx.removes(&folder, Some("two")).expect("it's there");
            assert_eq!((links(cx, &file), files_in(cx, &root)), (0, all));
            let late = cx.links(&file, (&root, "late"));
            let refused = matches!(late, Err(ChangeEnd::Missing));
            assert!(refused, "its last name has gone: {late:?}");
            assert_eq!(cx.look_at(&file, 0, 99).expect("it's open"), b"bytes")
        }
        // The folder is only there for the look, so it may have gone.
        cx.removes(&root, Some("new")).expect("it's empty");
        let file = cx.nameless(&new, MayGetAName::Yes);
        let file = file.expect("nobody asks for more");
        cx.links(&file, (&root, "one")).expect("it may get one");
        for file in ["one", "a/file"] {
            let file = cx.go(&root, file);
            let none = cx.nameless(&file, MayGetAName::Yes).map(drop);
            assert!(matches!(none, Err(ChangeEnd::NoFolder)), "{none:?}")
        }
    })
}
/// A look sees the folder, and may refuse. Then there is no file.
#[test]
fn a_look_decides_on_a_new_file_without_a_name() {
    let test = "layer::nameless::a_look_decides_on_a_new_file_without_a_name";
    in_the_kernel(test, |cx| {
        let root = over(cx, &root_of(&packed(one_of_each)));
        let folder = cx.go(&root, "a");
        cx.settles();
        let (before, its) = (pieces(), cx.attr(&folder).expect("it's there"));
        let new = NewNameless {
            runnable: false,
            owner: OwnerBytes::ZERO,
            times: NewTimes::default(),
            later: MayGetAName::Yes,
        };
        let mut asked = 0;
        let refuses = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            asked += 1;
            assert!(seen.node.is_none() && seen.new.is_none());
            assert_eq!(seen.folder, Some(&its));
            Err(Refused)
        };
        let who = &Asker::nobody(cx.me);
        let end = folder.make_nameless(cx.at, who, new, Until::default(), refuses);
        let refused = matches!(end.map(drop), Err(ChangeEnd::Refused(Refused)));
        assert!(refused && asked == 1, "a look comes once");
        cx.settles();
        assert_eq!(pieces(), before, "nothing has changed")
    })
}
/// A file without a name goes with its last user, and one that had names goes as any other. After 2,000 rounds there is as much as after 1,000.
#[test]
fn files_without_a_name_leave_nothing() {
    let test = "layer::nameless::files_without_a_name_leave_nothing";
    in_the_kernel(test, |cx| {
        let by = Tally::new(cx.at).expect("there is memory");
        let image = root_of(&packed(one_of_each));
        let root = layer(cx, &image, by.clone()).expect("nobody changes an image");
        let program = Program::new(cx, Pages(1));
        let rounds = |cx: &mut Cx<'_, '_, '_>| {
            for _ in 0..if cfg!(miri) { 20 } else { 1000 } {
                for named in [false, true] {
                    let file = cx.nameless(&root, MayGetAName::Yes);
                    let file = file.expect("there is memory");
                    let done = program.writes(cx, &file, END, b"bytes");
                    done.expect("there is room");
                    if named {
                        cx.links(&file, (&root, "once more")).expect("it's free");
                        cx.removes(&root, Some("once more")).expect("it's there")
                    }
                }
                cx.settles()
            }
            (pieces(), by.held())
        };
        let after = rounds(cx);
        assert_eq!(rounds(cx), after, "pieces stayed behind")
    })
}
