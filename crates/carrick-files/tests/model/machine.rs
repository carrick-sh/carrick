//! A container's root, and a thread for each CPU that looks at it.
use super::layers::{FileNr, Image, Keeper, Layer, No, Use, What};
use carrick_kernel::model::{
    machine::{beside, join_all, nothing_is_left, start},
    platform::{Loom, World, drain, top},
};
use carrick_mem::Ref;
use loom::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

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
/// What several CPUs have at once: a sketched root, or a [real](super::real) layer.
pub trait OnEachCpu<const SHIPS: bool>: Clone + 'static {}
impl<const SHIPS: bool> OnEachCpu<SHIPS> for Root<SHIPS> {}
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
