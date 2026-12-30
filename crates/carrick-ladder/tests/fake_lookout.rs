//! The core's lookout on the fake CPU, without any personality: what a hold costs, memory that runs out, and who frees an entry. Where two CPUs
//! meet there, `model/lookouts.rs` of the kernel tries all orders (`SLICE5.md`, 5.7).
use carrick_kernel::{
    finishes,
    lookout::{
        After, Asked, Awaits, Entry, Grants, Kind, Leaves, Lookout, Lookouts, NotAdded, Nth, Saw,
        There, Thing, Times, Turn,
    },
    shown::Rests,
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Fake, Refuse, Setup},
    one_each::{OneEach, Place as Comes, own_errands},
};
use carrick_mem::{Ref, STEPS_IN_ONE_HOLD, Tally};
use carrick_sync::{At, Current, Gate, Node, ObjectL, SizeL, State, Top, WatchL};
use carrick_wire::Count;
use std::sync::LazyLock;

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
        awaits.is_met(self.there, self.news)
    }
    fn take(&mut self, _: &(), _: &Awaits) {}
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
struct One(Its);
#[derive(Default)]
struct Place(Node<Toy, ObjectL, Fake>);
impl Thing<Toys, Fake> for One {
    type Places = Place;
    fn looks(&self, gate: Nth, at: &mut At<'_, WatchL>, _: u8) -> Option<Saw<u8>> {
        let there = gate == Nth::First;
        there.then_some(())?;
        self.0.with(at, |toy, _| {
            let saw = Saw {
                signs: 1,
                news: toy.news,
            };
            (toy.there == There::Something).then_some(saw)
        })
    }
    fn enrols(entry: &Ref<Of>, gate: Nth, at: &mut At<'_, WatchL>, _: u8, awaits: Awaits) {
        if gate == Nth::First {
            (entry.thing.0).enrol(at, entry, |one: &Of| &one.places.0, awaits)
        }
    }
    fn withdraws(entry: &Of, gate: Nth, at: &mut At<'_, WatchL>) {
        if gate == Nth::First {
            entry.thing.0.withdraw(at, &entry.places.0);
        }
    }
}
type Of = Entry<Toys, Fake>;
type All = Lookout<Toys, Fake>;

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
        static FROM: LazyLock<Lookouts<Toys, Fake>> = LazyLock::new(|| Lookouts::new(&RESTS));
        static RESTS: LazyLock<Rests<Fake>> = LazyLock::new(Rests::default);
        let by = Tally::new(self.at).expect("there is memory");
        Lookout::new(self.at, &FROM, by).expect("there is memory")
    }
    fn in_turn<R>(
        &mut self,
        of: &Ref<All>,
        f: impl FnOnce(&Turn<'_, Toys, Fake>, &mut At<'_, SizeL>) -> R,
    ) -> R {
        Lookout::in_turn(of, self.at, self.me, f).expect("nobody is killed")
    }
    fn adds(&mut self, of: &Ref<All>, key: u32, its: Its) -> Result<Ref<Of>, NotAdded> {
        let asked = Asked {
            counts: 1,
            data: key,
            after: After::Stays,
            leaves: Leaves::WithItsThing,
            grants: Grants::Looks,
        };
        self.in_turn(of, |turn, at| turn.adds(at, key, One(its), asked))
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
/// Whoever adds something hears that there is no memory, at each place where some is taken. Nothing has changed then.
#[test]
fn whoever_adds_may_find_no_memory() {
    once("whoever_adds_may_find_no_memory", 8 << 20, |cx| {
        let lookout = cx.lookout();
        let its = nothing_there();
        cx.comes(its);
        let mut n = 0;
        loop {
            let before = out()[1];
            let (added, refused) = Refuse::From(n).during(|| cx.adds(&lookout, 7, its));
            match added {
                Ok(entry) => {
                    assert!(!refused, "it has all that it wants");
                    drop(entry);
                    break;
                }
                Err(why) => {
                    assert!(matches!(why, NotAdded::NoMemory), "{why:?}");
                    cx.drains();
                    assert_eq!(out()[1], before, "place {n}: pieces stayed behind");
                    assert_eq!(cx.takes(&lookout), 0, "place {n}: nothing is watched")
                }
            }
            n += 1
        }
        assert!(n > 0, "nobody was refused");
        cx.drains();
        assert_eq!(cx.takes(&lookout), 1, "and now something is");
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
                            lookout.loses(&mut cx.at.lend(), &entry)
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
