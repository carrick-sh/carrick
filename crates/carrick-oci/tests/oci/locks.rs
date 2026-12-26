//! Who waits for whom, between two processes and within one.
use super::{
    other::{Other, say, that_folder, that_name},
    registry::*,
    *,
};
use carrick_oci::Digest;
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    process::Command,
};

/// The second process says each of its steps, and `done` once it holds nothing any more.
fn tell(step: Step<'_>) -> ControlFlow<()> {
    say(&format!("{step:?}"));
    ControlFlow::Continue(())
}
/// Everything in the store, the locks aside.
fn all_files(folder: &Folder) -> [Vec<String>; 3] {
    ["blobs", "names", "partial"].map(|dir| folder.files(dir))
}

/// A clean-up once deleted what a pull had just written, because no image needed it yet (#4367).
#[test]
fn a_clean_up_waits_for_a_pull() {
    if let Some(folder) = that_folder() {
        let store = Store::open(&folder).unwrap();
        let pulled = store.pull(&that_name(), CPU, &Limits::default(), &mut tell);
        drop(pulled.unwrap());
        return say("done");
    }
    let registry = Registry::new();
    registry.add("old", "1", &image(CPU, &["known", "old"]));
    registry.add("a", "1", &image(CPU, &["known", "new"]));
    let mut at = 0;
    loop {
        let folder = Folder::new();
        let mut store = Store::open(folder.path()).unwrap();
        pull(&store, &registry, "old:1").unwrap();
        store.remove(&registry.name("old:1")).unwrap();
        // It knows one of the layers, and no image needs that one now either.
        let test = "locks::a_clean_up_waits_for_a_pull";
        let mut other = Other::new(test, &folder, &registry.name("a:1"));
        let mut step = other.step();
        for _ in 0..at {
            other.go();
            step = other.step();
        }
        let before = all_files(&folder);
        let mut steps = Vec::new();
        let freed = store.clean_up(&mut |mine| {
            steps.push(format!("{mine:?}"));
            if mine == Step::Waits {
                assert_eq!(all_files(&folder), before, "{step}");
                other.go_until("done");
            }
            ControlFlow::Continue(())
        });
        if step == "done" {
            assert!(
                steps.iter().all(|it| it.starts_with("Deletes")),
                "{steps:?}"
            );
            other.kill();
            break;
        }
        assert_eq!(steps[0], "Waits", "it doesn't wait for a pull at {step}");
        // The old image's manifest and its own layer. Its settings are those of the new one.
        assert_eq!(freed.unwrap().files, 2, "{step}: {steps:#?}");
        let has = there(&store, &registry, "a:1").unwrap();
        assert_eq!(has, ["known", "new"], "{step}");
        folder.check_blobs();
        other.kill();
        at += 1;
    }
    assert!(at > 10, "{at}");
}

/// The other way round, and the clean-up may also be killed in the middle.
#[test]
fn a_pull_waits_for_a_clean_up() {
    if let Some(folder) = that_folder() {
        let mut store = Store::open(&folder).unwrap();
        store.clean_up(&mut tell).unwrap();
        return say("done");
    }
    let registry = Registry::new();
    registry.add("a", "1", &image(CPU, &["one", "two"]));
    registry.add("stays", "1", &image(CPU, &["one", "three"]));
    for is_killed in [false, true] {
        let mut at = 0;
        loop {
            let folder = Folder::new();
            let store = Store::open(folder.path()).unwrap();
            pull(&store, &registry, "a:1").unwrap();
            pull(&store, &registry, "stays:1").unwrap();
            store.remove(&registry.name("a:1")).unwrap();
            // As a killed pull leaves it.
            let half = format!("{}.0", Digest::of(b"half").hex());
            let half = folder.path().join("partial").join(half);
            fs::write(half, "half").unwrap();

            let test = "locks::a_pull_waits_for_a_clean_up";
            let mut other = Other::new(test, &folder, "");
            let mut step = other.step();
            for _ in 0..at {
                other.go();
                step = other.step();
            }
            let is_done = step == "done";
            let mut other = Some(other);
            if is_killed {
                other.take().unwrap().kill();
            }
            let mut waits = 0;
            let name = name(&registry, "a:1");
            let pulled = store.pull(&name, CPU, &Limits::default(), &mut |mine| {
                if mine == Step::Waits {
                    waits += 1;
                    other.as_mut().unwrap().go_until("done");
                }
                ControlFlow::Continue(())
            });
            assert_eq!(contents(&pulled.unwrap()), ["one", "two"], "{step}");
            let wanted = u32::from(!is_killed && !is_done);
            assert_eq!(waits, wanted, "it doesn't wait for a clean-up at {step}");
            assert_eq!(
                there(&store, &registry, "stays:1").unwrap(),
                ["one", "three"]
            );
            folder.check_blobs();
            if let Some(other) = other {
                other.kill();
            }
            if is_done {
                break;
            }
            at += 1;
        }
        // The half, the manifest and the layer that nobody else has.
        assert_eq!(at, 3);
    }
}

/// Whoever has an image open can still read all of it, even if its name is gone.
#[test]
fn a_clean_up_waits_for_an_open_image() {
    let (registry, folder) = (Registry::new(), Folder::new());
    registry.add("a", "1", &image(CPU, &["one", "two"]));
    let store = Store::open(folder.path()).unwrap();
    let mut another = Store::open(folder.path()).unwrap();
    let name = name(&registry, "a:1");
    let stop = &mut |step: Step<'_>| {
        if step == Step::Waits {
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    };
    for from_here in [false, true] {
        let mut open = pull(&store, &registry, "a:1").unwrap();
        if from_here {
            drop(open);
            open = store.image(&name, CPU).unwrap().unwrap();
        }
        // A second one is in nobody's way, and changes nothing when it goes.
        drop(another.image(&name, CPU).unwrap().unwrap());
        store.remove(&name.to_string()).unwrap();
        let why = another.clean_up(stop);
        assert!(
            matches!(why, Err(Error::Stopped)),
            "it doesn't wait for an image: {why:?}"
        );
        assert_eq!(contents(&open), ["one", "two"]);
        drop(open);
        assert_eq!(another.clean_up(stop).unwrap().files, 4);
    }
}

/// Whoever hears of a step may look at the store, and even remove a name.
#[test]
fn a_removal_in_the_middle_of_a_pull() {
    let registry = Registry::new();
    registry.add("a", "1", &image(CPU, &["one"]));
    let name = name(&registry, "a:1");
    let folder = Folder::new();
    let store = Store::open(folder.path()).unwrap();
    pull(&store, &registry, "a:1").unwrap();
    let mut removed = 0;
    let pulled = store.pull(&name, CPU, &Limits::default(), &mut |_| {
        let there = store.list().unwrap().images.len();
        let gone = store.remove(&name.to_string()).map_or(0, |gone| gone.len());
        assert_eq!(gone, there);
        removed += gone;
        ControlFlow::Continue(())
    });
    assert_eq!(contents(&pulled.unwrap()), ["one"]);
    // The old name, and the one that this pull has given.
    assert_eq!(removed, 2);
}

/// An ID was looked up, and a moment later its name means another image. That one stays.
#[test]
fn a_removal_by_id_never_takes_what_came_since() {
    let (registry, folder) = (Registry::new(), Folder::new());
    let store = Store::open(folder.path()).unwrap();
    let old = image(CPU, &["old"]);
    registry.add("a", "1", &old);
    pull(&store, &registry, "a:1").unwrap();
    registry.add("a", "1", &image(CPU, &["new"]));
    let pipe = pipe_behind_the_name(&folder);
    std::thread::scope(|scope| {
        let gone = scope.spawn(|| store.remove(&old.id().to_string()));
        // That works once the other end is open. So the removal has read the name by now, and it stands still.
        let mut stands = Some(File::options().write(true).open(&pipe).unwrap());
        let name = name(&registry, "a:1");
        let pulled = store.pull(&name, CPU, &Limits::default(), &mut |step| {
            if step == Step::Waits {
                stands = None;
            }
            ControlFlow::Continue(())
        });
        pulled.unwrap();
        // If the pull had to wait, it was for this, and the removal is over already.
        drop(stands);
        assert_eq!(gone.join().unwrap().unwrap().len(), 1);
    });
    fs::remove_file(pipe).unwrap();
    let has = there(&store, &registry, "a:1");
    let new = Some(vec!["new".to_owned()]);
    assert_eq!(has, new, "the new image has gone with the old one's ID");
}
/// Whoever reads all names in turn stands still here, after the only real one, until somebody has written to it.
fn pipe_behind_the_name(folder: &Folder) -> PathBuf {
    let names = folder.path().join("names");
    let first = |dir: &Path| fs::read_dir(dir).unwrap().next().unwrap().unwrap().path();
    let real = first(&names);
    for n in 0.. {
        let pipe = names.join(Digest::of(format!("{n}").as_bytes()).hex());
        assert!(
            Command::new("mkfifo")
                .arg(&pipe)
                .status()
                .unwrap()
                .success()
        );
        if first(&names) == real {
            return pipe;
        }
        fs::remove_file(pipe).unwrap();
    }
    unreachable!()
}

/// A pull that waited for `blobs.lock` checks `Limits::pull` as soon as the lock is free; waiting for `names.lock` at
/// the end still finishes naming the image.
#[test]
fn a_pull_checks_its_limit_after_blobs_lock() {
    use std::{
        sync::mpsc,
        time::{Duration, Instant},
    };

    let (registry, folder) = (Registry::new(), Folder::new());
    registry.add("a", "1", &image(CPU, &["one"]));
    let store = Store::open(folder.path()).unwrap();
    let target = name(&registry, "a:1");
    // Put every blob in the store already, so nothing needs the registry after `blobs.lock` unless checked.
    drop(pull(&store, &registry, "a:1").unwrap());
    store.remove(&target.to_string()).unwrap();

    let pull_limit = Duration::from_secs(1);
    let limits = Limits {
        pull: pull_limit,
        ..Limits::default()
    };

    let hold_past_limit = |lock_name: &str, count_after_waits: bool| {
        let lock_path = folder.path().join(lock_name);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (waits_tx, waits_rx) = mpsc::channel::<Instant>();
        let mut waited = false;
        let mut after_waits = 0usize;
        let pulled = std::thread::scope(|scope| {
            scope.spawn(move || {
                let file = File::options()
                    .create(true)
                    .append(true)
                    .open(&lock_path)
                    .unwrap();
                file.lock().unwrap();
                ready_tx.send(()).unwrap();
                if let Ok(at_waits) = waits_rx.recv() {
                    // `Registry::new` ran before `Step::Waits`, so `at_waits + pull_limit` is strictly past the deadline.
                    let until = at_waits + pull_limit + Duration::from_millis(50);
                    while let Some(left) = until.checked_duration_since(Instant::now()) {
                        #[expect(
                            clippy::disallowed_methods,
                            reason = "that time goes by is the event"
                        )]
                        std::thread::sleep(left);
                    }
                }
                file.unlock().unwrap();
            });
            ready_rx.recv().unwrap();
            let mut waits_tx = Some(waits_tx);
            let result = store.pull(&target, CPU, &limits, &mut |step| {
                if step == Step::Waits {
                    waited = true;
                    if let Some(tx) = waits_tx.take() {
                        let _ = tx.send(Instant::now());
                    }
                } else if waited && count_after_waits {
                    after_waits += 1;
                }
                ControlFlow::Continue(())
            });
            drop(waits_tx);
            result
        });
        (pulled, waited, after_waits)
    };

    // 1. Holding `blobs.lock` past `Limits::pull`: the pull stops right after the lock is free.
    let (pulled, waited, after_waits) = hold_past_limit("blobs.lock", true);
    assert!(waited, "the pull never waited for blobs.lock");
    assert_eq!(after_waits, 0, "the pull went on after blobs.lock");
    let why = pulled.expect_err("the pull went on after blobs.lock");
    assert!(
        matches!(why, Error::TookTooLong { most } if most == pull_limit),
        "{why}"
    );
    assert!(store.image(&target, CPU).unwrap().is_none());

    // 2. Holding `names.lock` past `Limits::pull`: every blob is already on disk, so naming still finishes.
    let (pulled, waited, _) = hold_past_limit("names.lock", false);
    assert!(waited, "the pull never waited for names.lock");
    let pulled = pulled.expect("waiting for names.lock should still finish naming the image");
    assert_eq!(contents(&pulled), ["one"]);
    assert_eq!(there(&store, &registry, "a:1").unwrap(), ["one"]);
}
