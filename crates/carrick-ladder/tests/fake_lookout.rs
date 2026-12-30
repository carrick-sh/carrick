//! The core's lookout on the fake CPU, without any personality: what a hold costs, memory that runs out, and who frees an entry. Where two CPUs
//! meet there, `model/lookouts.rs` of the kernel tries all orders (`SLICE5.md`, 5.7).
use carrick_arch::{PAGE, Pages};
use carrick_kernel::{
    AllIdle, Finding, finishes,
    lookout::{
        After, Asked, Awaits, Entry, Kind, Lookout, Lookouts, NotAdded, Nth, Onlookers, Saw, Sight,
        There, Thing, Times, Turn,
    },
    shape::Refused,
    shown::{Rests, Shown, Wants},
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Fake, Refuse, Setup},
    one_each::{OneEach, Place as Comes, own_errands},
};
use carrick_mem::{Ref, STEPS_IN_ONE_HOLD, TakeError, Tally};
use carrick_sync::{At, Current, Gate, Node, ObjectL, SizeL, State, Top, WatchL};
use carrick_wire::Count;
use std::sync::{LazyLock, OnceLock};

/// The smallest thing that there can be: a gate that says something or nothing.
struct Toy {
    there: There,
    news: Times,
}
impl State for Toy {
    type Shared = ();
    type Want = Awaits;
    type Got = ();
    const NAME: &'static str = "a thing of the test";
    fn ready(&self, _: &(), awaits: &Awaits) -> bool {
        awaits.is_met(self.sight())
    }
    fn take(&mut self, _: &(), _: &Awaits) {}
}
impl Toy {
    fn sight(&self) -> Sight {
        let Toy { there, news } = *self;
        Sight { there, news }
    }
}
type Its = &'static Gate<Toy, ObjectL, Fake>;
fn nothing_there() -> Its {
    Box::leak(Box::new(Gate::new(Toy {
        there: There::Nothing,
        news: Times::default(),
    })))
}
struct Toys;
impl Kind<Fake> for Toys {
    type Key = u32;
    type Data = u32;
    type Signs = u8;
    type Thing = One;
}
enum One {
    Toy(Its),
    Another(Ref<All>),
}
#[derive(Default)]
struct Place {
    toy: Node<Toy, ObjectL, Fake>,
    another: Node<Shown<There>, ObjectL, Fake>,
}
impl Thing<Toys, Fake> for One {
    type Places = Place;
    type Counts = ();
    fn lookout(&self) -> Option<&Ref<All>> {
        match self {
            One::Toy(_) => None,
            One::Another(another) => Some(another),
        }
    }
    fn counts(&self, gate: Nth, _: u8) -> Option<()> {
        (gate == Nth::First).then_some(())
    }
    fn looks(&self, _: Nth, at: &mut At<'_, WatchL>, (): ()) -> Saw<u8> {
        let sight = match self {
            One::Toy(toy) => toy.with(at, |toy, _| toy.sight()),
            One::Another(another) => another.watching.reads(at).sight(There::Something),
        };
        Saw { sight, signs: 1 }
    }
    fn enrols(entry: &Ref<Of>, _: Nth, at: &mut At<'_, WatchL>, (): (), awaits: Awaits) {
        match &entry.thing {
            One::Toy(toy) => toy.enrol(at, entry, |one: &Of| &one.places.toy, awaits),
            One::Another(another) => {
                let wants = Wants {
                    counts: There::Something,
                    until: awaits,
                };
                (another.watching).enrol(at, entry, |one: &Of| &one.places.another, wants)
            }
        }
    }
    fn withdraws(entry: &Of, gate: Nth, at: &mut At<'_, WatchL>) {
        match &entry.thing {
            One::Toy(toy) if gate == Nth::First => {
                toy.withdraw(at, &entry.places.toy);
            }
            One::Another(another) if gate == Nth::First => {
                another.watching.withdraw(at, &entry.places.another)
            }
            One::Toy(_) | One::Another(_) => {}
        }
    }
    /// Nobody asks the idle check here.
    fn audits(_: &Of, _: Nth, _: &mut AllIdle<'_, Fake>) -> Result<(), Finding> {
        Ok(())
    }
}
/// So many things may a container watch here. The tests with many need a few more than ten thousand.
const MOST: usize = 10_001;
type Of = Entry<Toys, Fake>;
type All = Lookout<Toys, Fake>;

/// Where all of them come from. Each test has a process and a machine of its own.
fn from(at: &mut At<'_, Top>) -> &'static Lookouts<Toys, Fake> {
    static FROM: OnceLock<Lookouts<Toys, Fake>> = OnceLock::new();
    static RESTS: LazyLock<Rests<Fake>> = LazyLock::new(Rests::default);
    FROM.get_or_init(|| Lookouts::new(at, &RESTS, MOST).expect("there is memory"))
}
/// The only CPU.
struct Cx<'a, 'b> {
    at: &'a mut At<'b, Top>,
    me: &'a Current<'a, Fake>,
}
impl Cx<'_, '_> {
    fn drains(&mut self) {
        own_errands(&mut self.at.lend())
    }
    fn comes(&mut self, its: Its) {
        its.with(self.at, |toy, _| {
            toy.there = There::Something;
            toy.news.once_more()
        })
    }
    fn lookout(&mut self) -> Ref<All> {
        let by = Tally::new(self.at).expect("there is memory");
        self.lookout_of(by)
    }
    /// For the container with this tally.
    fn lookout_of(&mut self, by: Ref<Tally<Fake>>) -> Ref<All> {
        let from = from(self.at);
        Lookout::new(self.at, from, by).expect("there is memory")
    }
    fn in_turn<R>(
        &mut self,
        of: &Ref<All>,
        f: impl FnOnce(&Turn<'_, Toys, Fake>, &mut At<'_, SizeL>) -> R,
    ) -> R {
        Lookout::in_turn(of, self.at, self.me, f).expect("nobody is killed")
    }
    fn adds(&mut self, of: &Ref<All>, key: u32, its: Its) -> Result<Ref<Of>, NotAdded> {
        let by = self.file()?;
        self.adds_in(of, key, its, &by)
    }
    /// One that somebody may watch.
    fn file(&mut self) -> Result<Ref<Onlookers<Toys, Fake>>, TakeError> {
        let from = from(self.at);
        Onlookers::new(self.at, from)
    }
    fn adds_in(
        &mut self,
        of: &Ref<All>,
        key: u32,
        its: Its,
        by: &Ref<Onlookers<Toys, Fake>>,
    ) -> Result<Ref<Of>, NotAdded> {
        self.adds_this(of, key, (One::Toy(its), by))
    }
    fn adds_this(
        &mut self,
        of: &Ref<All>,
        key: u32,
        what: (One, &Ref<Onlookers<Toys, Fake>>),
    ) -> Result<Ref<Of>, NotAdded> {
        let asked = Asked {
            counts: 1,
            data: key,
            after: After::Stays,
        };
        self.in_turn(of, |turn, at| turn.adds(at, key, what, asked))
    }
    /// How many a call with much room hears of.
    fn takes(&mut self, of: &Ref<All>) -> usize {
        self.in_turn(of, |turn, at| {
            let (mut way, mut many) = (turn.begins(at), 0);
            while let Some(taken) = turn.next(at, &mut way) {
                many += 1;
                turn.settles(at, taken)
            }
            many
        })
    }
    fn ends(&mut self, of: Ref<All>) {
        Lookout::ends(of, &mut self.at.lend());
        finishes::<Fake>(&mut self.at.lend())
    }
}
/// How many frames and pieces are out.
fn out() -> [u64; 2] {
    let counts = Fake::counts();
    [
        [Count::FrameOut, Count::FrameBack],
        [Count::PieceOut, Count::PieceBack],
    ]
    .map(|both| {
        let [out, back] = both.map(|what| counts[what as usize]);
        out - back
    })
}
fn once(name: &str, ram: u64, test: impl Fn(&mut Cx) + Sync) {
    alone(name, || {
        let setup = Setup {
            cpus: 1,
            ram,
            drain: own_errands,
        };
        Fake::run(setup, |_, at, me| test(&mut Cx { at, me }));
        assert_eq!(out()[1], 0, "pieces stayed behind")
    })
}

/// Ten thousand things are watched, and all of them have something. However many there are, a hold is about one of them.
#[test]
fn a_hold_is_short_however_many_are_ready() {
    const MANY: u32 = 10_000;
    once("a_hold_is_short_however_many_are_ready", 64 << 20, |cx| {
        let lookout = cx.lookout();
        let ((), longest) = OneEach::longest_hold(|| {
            for key in 0..MANY {
                let its = nothing_there();
                drop(cx.adds(&lookout, key, its).expect("there is memory"));
                cx.comes(its);
                cx.drains()
            }
            assert_eq!(cx.takes(&lookout), MANY as usize, "all of them");
            assert_eq!(cx.takes(&lookout), MANY as usize, "they are still there");
            cx.ends(lookout.clone())
        });
        println!("{longest} steps in the longest hold");
        assert!(
            longest <= STEPS_IN_ONE_HOLD.into(),
            "{longest} steps in one hold"
        );
        // About 150 are reckoned, with a million of them.
        assert!(
            longest <= 200,
            "{longest} steps, so a hold is about more than one"
        );
        drop(lookout);
        cx.drains()
    })
}
/// Ten thousand things were watched, and nobody has them any more. Their end pauses again and again, and between two pauses it is as short as a
/// hold may be. How many parts that is has no limit: [`finishes`] says so.
#[test]
fn a_part_of_an_end_is_short_however_many_were_watched() {
    const MANY: u32 = 10_000;
    /// So many entries are a part.
    const A_PART: u32 = 32;
    let name = "a_part_of_an_end_is_short_however_many_were_watched";
    once(name, 64 << 20, |cx| {
        let lookout = cx.lookout();
        for key in 0..MANY {
            let its = nothing_there();
            drop(cx.adds(&lookout, key, its).expect("there is memory"));
            cx.comes(its);
            cx.drains()
        }
        let mut pauses = 0;
        let count = || {
            pauses += 1;
            false
        };
        let ((), longest) = OneEach::longest_part(|| {
            OneEach::during_if(Comes::Pauses, count, || cx.ends(lookout.clone()))
        });
        println!("{longest} steps in the longest part, and {pauses} pauses");
        assert!(
            longest <= STEPS_IN_ONE_HOLD.into(),
            "{longest} steps in one part"
        );
        assert_eq!(pauses, MANY / A_PART, "so many parts come after the first");
        drop(lookout);
        cx.drains()
    })
}
/// A lookout watches many others. Its end is as short between two pauses as that of any, and whoever has it pays for its list of them. And nobody
/// puts it into another one: to find out whether that may be would take too long.
#[test]
fn what_a_lookout_of_lookouts_costs() {
    const MANY: u32 = 5_000;
    once("what_a_lookout_of_lookouts_costs", 64 << 20, |cx| {
        let (inner, file) = (cx.lookout(), cx.file().expect("there is memory"));
        let took = [false, true].map(|nested| {
            let by = Tally::new(cx.at).expect("there is memory");
            let lookout = cx.lookout_of(by.clone());
            let ((), hold) = OneEach::longest_hold(|| {
                for key in 0..MANY {
                    let what = if nested {
                        One::Another(inner.clone())
                    } else {
                        One::Toy(nothing_there())
                    };
                    drop(cx.adds_this(&lookout, key, (what, &file)).expect("room"));
                    cx.drains()
                }
            });
            let held = by.held();
            let outer = cx.lookout();
            let own = cx.file().expect("there is memory");
            let ((), look) = OneEach::longest_part(|| {
                let added = cx.adds_this(&outer, 1, (One::Another(lookout.clone()), &own));
                match added {
                    Err(NotAdded::DoesntFit(Refused::TooMany)) if nested => {}
                    Ok(_) if !nested => {}
                    other => panic!("nested: {nested}, and {:?}", other.map(drop)),
                }
            });
            cx.ends(outer);
            let ((), part) = OneEach::longest_part(|| cx.ends(lookout.clone()));
            drop((lookout, own));
            cx.drains();
            println!("nested: {nested}. {held:?}, and steps: {hold} in a hold, {look} between two pauses of a look, {part} in a part of the end");
            for steps in [hold, look, part] {
                assert!(steps <= STEPS_IN_ONE_HOLD.into(), "{steps} steps in one part")
            }
            assert_eq!(by.held(), Pages(0), "all of it has gone");
            held
        });
        let [others, nested] = took;
        assert!(nested > others, "they count as others do");
        cx.ends(inner);
        drop(file);
        cx.drains()
    })
}
/// All the lookouts of a container watch so many things together, and one more is refused, before it takes any memory. Another container has
/// its own, and there is room at once for another one if one goes.
#[test]
fn a_container_watches_so_many_things() {
    once("a_container_watches_so_many_things", 64 << 20, |cx| {
        let by = Tally::new(cx.at).expect("there is memory");
        let [one, two] = [(); 2].map(|()| cx.lookout_of(by.clone()));
        for key in 0..MOST as u32 {
            let of = if key.is_multiple_of(2) { &one } else { &two };
            drop(cx.adds(of, key, nothing_there()).expect("it may have them"))
        }
        cx.drains();
        let asked_for = || Fake::counts()[Count::PieceOut as usize];
        let file = cx.file().expect("there is memory");
        let before = asked_for();
        for of in [&one, &two] {
            let more = cx.adds_in(of, u32::MAX, nothing_there(), &file);
            assert!(matches!(more, Err(NotAdded::TooMany)), "one too many");
        }
        assert_eq!(asked_for(), before, "it took memory first");
        let other = cx.lookout();
        drop(
            cx.adds(&other, 0, nothing_there())
                .expect("another container"),
        );
        // Nothing drains between the two.
        cx.in_turn(&one, |turn, at| turn.removes(at, 0))
            .expect("it's there");
        drop(
            cx.adds(&two, 0, nothing_there())
                .expect("there is room again"),
        );
        drop((by, file));
        for of in [one, two, other] {
            cx.ends(of)
        }
        cx.drains()
    })
}
/// Whoever adds something hears that there is no memory, at each place where some is taken. Nothing has changed then.
///
/// Only a request for a frame can be refused, and the heap makes none while it has a spare piece. So this adds so many that the spare ones of
/// each size run out, and each place has to ask.
#[test]
fn whoever_adds_may_find_no_memory() {
    /// More than a page has of the smallest pieces.
    const MANY: u32 = 2 * (PAGE / 64) as u32;
    once("whoever_adds_may_find_no_memory", 8 << 20, |cx| {
        let lookout = cx.lookout();
        let its = nothing_there();
        cx.comes(its);
        let mut refusals = 0;
        for key in 0..MANY {
            for n in 0.. {
                let before = out()[1];
                let (added, refused) = Refuse::From(n).during(|| cx.adds(&lookout, key, its));
                match added {
                    Ok(entry) => {
                        assert!(!refused, "it has all that it wants");
                        drop(entry);
                        break;
                    }
                    Err(why) => {
                        assert!(matches!(why, NotAdded::NoMemory), "{why:?}");
                        cx.drains();
                        assert_eq!(out()[1], before, "{key}, place {n}: pieces stayed behind");
                        let watched = cx.takes(&lookout);
                        assert_eq!(watched, key as usize, "{key}, place {n}: what is watched");
                        refusals += 1
                    }
                }
            }
        }
        assert!(refusals > 0, "nobody was refused");
        cx.drains();
        assert_eq!(cx.takes(&lookout), MANY as usize, "and now all are");
        cx.ends(lookout)
    })
}
/// An entry goes by itself, with its thing, and with its lookout, in each order. Something has come before that, and this CPU hears of it as the
/// last of all, or in between. Miri sees whether anybody still looks at what has gone.
#[test]
fn an_entry_goes_in_each_order() {
    const ORDERS: [[u8; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    once("an_entry_goes_in_each_order", 8 << 20, |cx| {
        for order in ORDERS {
            for drains_after in 0..=order.len() {
                let (lookout, its) = (cx.lookout(), nothing_there());
                let mut entry = Some(cx.adds(&lookout, 7, its).expect("there is memory"));
                cx.comes(its);
                for (n, what) in order.into_iter().enumerate() {
                    if n == drains_after {
                        cx.drains()
                    }
                    match what {
                        0 => {
                            let _ = cx.in_turn(&lookout, |turn, at| turn.removes(at, 7));
                        }
                        1 => {
                            let entry = entry.take().expect("its thing ends once");
                            Onlookers::ends(entry.watched_by().clone(), &mut cx.at.lend());
                            finishes::<Fake>(&mut cx.at.lend())
                        }
                        _ => cx.ends(lookout.clone()),
                    }
                }
                drop(lookout);
                cx.drains();
                assert_eq!(
                    out()[1],
                    0,
                    "{order:?}, {drains_after}: pieces stayed behind"
                )
            }
        }
    })
}
/// A file stays open for long, and is watched again and again. Each entry goes from its list too, whoever has let it go: a DEL, or the end of the
/// lookout.
#[test]
fn an_open_file_forgets_who_has_watched_it() {
    once("an_open_file_forgets_who_has_watched_it", 8 << 20, |cx| {
        let (file, its) = (cx.file().expect("there is memory"), nothing_there());
        let before = out()[1];
        for ends in [false, true] {
            let lookout = cx.lookout();
            drop((cx.adds_in(&lookout, 7, its, &file)).expect("there is memory"));
            if !ends {
                cx.in_turn(&lookout, |turn, at| turn.removes(at, 7))
                    .expect("it's there")
            }
            cx.ends(lookout);
            cx.drains();
            assert_eq!(out()[1], before, "the open file still knows an old entry")
        }
        Onlookers::ends(file, &mut cx.at.lend());
        cx.drains()
    })
}
