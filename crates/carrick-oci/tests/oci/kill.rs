//! A pull that is killed, at every step that it takes. Whatever is in the store then is whole.
use super::{
    other::{Other, say, that_folder, that_name},
    registry::*,
    *,
};

#[test]
fn a_kill_at_any_step_leaves_a_good_store() {
    if let Some(folder) = that_folder() {
        let store = Store::open(&folder).unwrap();
        let pulled = store.pull(&that_name(), CPU, &Limits::default(), &mut |step| {
            say(&format!("{step:?}"));
            ControlFlow::Continue(())
        });
        pulled.unwrap();
        return say("done");
    }
    let (old, new) = (["below", "old"], ["below", "new", "newer"]);
    let registry = Registry::new();
    let mut steps = Vec::new();
    loop {
        let folder = Folder::new();
        let mut store = Store::open(folder.path()).unwrap();
        registry.add("a", "1", &image(CPU, &old));
        pull(&store, &registry, "a:1").unwrap();
        registry.add("a", "1", &image(CPU, &new));

        let test = "kill::a_kill_at_any_step_leaves_a_good_store";
        let mut other = Other::new(test, &folder, &registry.name("a:1"));
        for step in &steps {
            assert_eq!(other.step(), *step, "it doesn't do the same each time");
            other.go();
        }
        let step = other.step();
        other.kill();

        folder.check_blobs();
        // The name still has an image, and all of it is there.
        let has = there(&store, &registry, "a:1").unwrap();
        assert!(has == old || has == new, "{step}: {has:?}");
        store.clean_up(&mut on).unwrap();
        assert_eq!(there(&store, &registry, "a:1").unwrap(), has, "{step}");
        // Its manifest, its settings and its layers, and nothing that the dead one has left.
        assert_eq!(folder.files("blobs").len(), 2 + has.len(), "{step}");
        assert_eq!(folder.files("partial"), [""; 0], "{step}");
        // Whoever comes next isn't in anybody's way.
        pull(&store, &registry, "a:1").unwrap();
        assert_eq!(there(&store, &registry, "a:1").unwrap(), new, "{step}");
        if step == "done" {
            break;
        }
        steps.push(step);
    }
    // It was killed at each of these, for the manifest, the settings, two layers and the name.
    for kind in ["Begins", "Has", "Checked", "Kept"] {
        let some = steps.iter().filter(|step| step.starts_with(kind)).count();
        assert_eq!(some, 5, "{kind}: {steps:#?}");
    }
}
