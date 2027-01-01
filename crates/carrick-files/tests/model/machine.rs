//! A container's root, and a thread for each CPU that looks at it.
use super::{
    kept::{self, Kept},
    layers::{FileNr, Image, Keeper, Layer, No, Use, What},
};
use carrick_files::{Key, Note, RowNr, Whose};
use carrick_kernel::model::{
    machine::{beside, join_all, nothing_is_left, start},
    platform::{Loom, World, drain, top},
};
use carrick_mem::{Pool, Pooled, Purse, Ref, Tally, as_dyn};
use carrick_sync::{At, Drain};
use loom::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::{
    any::Any,
    sync::{Arc, Mutex},
};

pub type Place = (FileNr, char);
pub type Keeps<const SHIPS: bool> = Ref<Keeper<char, Loom<SHIPS>>>;
pub struct Root<const SHIPS: bool> {
    pub layer: &'static Layer<char, Loom<SHIPS>>,
    world: Arc<World<SHIPS>>,
    over: Arc<AtomicBool>,
}
impl<const SHIPS: bool> Clone for Root<SHIPS> {
    fn clone(&self) -> Self {
        let (world, over) = (self.world.clone(), self.over.clone());
        Root {
            world,
            over,
            layer: self.layer,
        }
    }
}
impl<const SHIPS: bool> Root<SHIPS> {
    /// When all CPUs have stopped, it is as a root should be. After its end nothing is left.
    pub fn with(image: Image<char>, does: impl FnOnce(&Self)) {
        let world = World::new();
        start::<SHIPS>(|_, _| Ok(()));
        let root = Root {
            layer: Box::leak(Box::new(Layer::new(image))),
            world,
            over: Arc::new(AtomicBool::new(false)),
        };
        does(&root);
        drain();
        join_all::<SHIPS>();
        assert_eq!(root.layer.check(&mut top()), Ok(()));
        root.layer.ends(&mut top());
        drain();
        assert_eq!(root.layer.records(), 0, "records are left");
        nothing_is_left::<SHIPS>()
    }
    pub fn keeps(&self, file: What<char>, what: Use) -> Result<Keeps<SHIPS>, No> {
        let it = self.layer.keeps(&mut top(), file, what);
        drain();
        it
    }
    /// It writes this to the file, and nobody has that any more.
    pub fn writes_and_goes(&self, keeper: Keeps<SHIPS>, what: u32) {
        let done = self.layer.writes_and_goes(&mut top(), keeper, what);
        assert_eq!(done, Ok(()));
        drain()
    }
    pub fn renames(&self, who: usize, from: Place, to: Place) -> Result<(), No> {
        let done = (self.layer).renames(&mut top(), &self.world.me(who), (from, to));
        drain();
        done
    }
    /// What this CPU had to do is done.
    pub fn is_over(&self) {
        self.over.store(true, SeqCst)
    }
    pub fn over(&self) -> bool {
        self.over.load(SeqCst)
    }
}
/// What several CPUs have at once: a sketched root, or the files of a real layer.
pub trait OnEachCpu<const SHIPS: bool>: Clone + 'static {}
impl<const SHIPS: bool> OnEachCpu<SHIPS> for Root<SHIPS> {}
/// The library's own record of who keeps which file. An empty layer has nothing else.
pub struct Files<const SHIPS: bool>(Ref<Kept<Loom<SHIPS>>>);
impl<const SHIPS: bool> OnEachCpu<SHIPS> for Files<SHIPS> {}
impl<const SHIPS: bool> Clone for Files<SHIPS> {
    fn clone(&self) -> Self {
        Files(self.0.clone())
    }
}
/// That somebody does this with a file. The first one who keeps it leaves it there, and it goes with the record. So whoever finds the same one has found the
/// same record.
pub struct Does(pub Use);
impl Note for Does {}
impl Pooled for Does {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// Somebody keeps a file, and that is the note they have found or left.
pub struct Has<const SHIPS: bool> {
    _keeper: Ref<kept::Keeper<Loom<SHIPS>>>,
    pub note: Ref<dyn Note>,
}
impl<const SHIPS: bool> Files<SHIPS> {
    const F: carrick_files::FileNr = carrick_files::FileNr(2);
    /// When all CPUs have stopped and everybody has let go, there is no record. [`Kept`] looks at its end.
    pub fn with(does: impl FnOnce(&Self)) {
        // The CPUs are part of it.
        let _world = World::<SHIPS>::new();
        start::<SHIPS>(|_, _| Ok(()));
        let at = &mut top();
        let by = Tally::new(at).expect("there is memory");
        let purse = Ref::new(at, a_pool::<SHIPS, _>(), Purse::new(by)).expect("there is memory");
        let kept = Ref::new(
            at,
            a_pool::<SHIPS, _>(),
            Kept::new(a_pool::<SHIPS, _>(), purse),
        );
        let files = Files(kept.expect("there is memory"));
        does(&files);
        join_all::<SHIPS>();
        drop(files);
        drain();
        nothing_is_left::<SHIPS>()
    }
    /// One file, `f`. Nobody runs it while somebody writes to it, nor the other way round.
    pub fn keeps(&self, what: Use) -> Result<Has<SHIPS>, No> {
        let at = &mut top();
        let note = Ref::new(at, a_pool::<SHIPS, _>(), Does(what)).expect("there is memory");
        let mut ours = Some(as_dyn!(note, dyn Note));
        let kept = Kept::keeps(
            &self.0,
            at,
            (Self::F, Key::row(RowNr::new(0))),
            |_, notes| {
                let note = notes.of(Whose::First);
                if let Some(there) = note {
                    let there: &dyn Any = &**there;
                    let Does(before) = there.downcast_ref().expect("nobody leaves another one");
                    let is_free = !matches!(
                        (before, what),
                        (_, Use::Refused) | (Use::Writes, Use::Runs) | (Use::Runs, Use::Writes)
                    );
                    if !is_free {
                        return Err(No::Refused);
                    }
                } else if what == Use::Refused {
                    return Err(No::Refused);
                } else {
                    *note = ours.take()
                }
                Ok(note.clone().expect("it's there by now"))
            },
        );
        let (keeper, said) = kept.expect("there is memory");
        let has = said.map(|note| Has {
            _keeper: keeper,
            note,
        });
        drop(ours);
        drain();
        has
    }
}
fn a_pool<const SHIPS: bool, T: Pooled>() -> &'static Pool<T> {
    Box::leak(Box::new(Pool::new::<Loom<SHIPS>>()))
}
/// What another CPU says once it has stopped.
pub struct Says<const SHIPS: bool, T>(Arc<Mutex<Option<T>>>);
impl<const SHIPS: bool, T> Says<SHIPS, T> {
    pub fn hears(self) -> T {
        join_all::<SHIPS>();
        self.0.lock().unwrap().take().expect("it has stopped")
    }
}
pub fn on_another_cpu<const SHIPS: bool, C: OnEachCpu<SHIPS>, T: 'static>(
    root: &C,
    does: impl FnOnce(&C) -> T + 'static,
) -> Says<SHIPS, T> {
    let said = Arc::new(Mutex::new(None));
    let (root, says) = (root.clone(), said.clone());
    beside::<SHIPS>(move || {
        let what = does(&root);
        *says.lock().unwrap() = Some(what)
    });
    Says(said)
}
