//! A network with sockets for datagrams.
//!
//! Each has its memory before the CPUs begin. Otherwise most of the orders would be those of the heap.
use super::{
    Spot, Talks,
    datagram::{CantBind, Hears, Holds, IsClosed, Letter, Mailbox, Mailboxes, NoMail, Post},
    datagram::{ItsInbox, Message, Reads, Sent, Stamp, Words},
    places::MailRoom,
    ports::{Lets, Ports, Wants, Which},
    server::goes_back,
};
use carrick_kernel::model::{
    machine::{beside, join_all, nothing_is_left, runs, start_with},
    platform::{Loom, World, top},
};
use carrick_mem::{Pool, Pooled, Purse, Ref, Tally};
use carrick_net::{End, Host, Ours, Port};
use carrick_sync::Until;
use std::cell::Cell;

type Lo<const SHIPS: bool> = Loom<SHIPS>;
pub type Socket<const SHIPS: bool> = Ref<Mailbox<Lo<SHIPS>>>;
pub type Got<const SHIPS: bool> = Ref<Message<Lo<SHIPS>>>;
pub type Need<const SHIPS: bool> = MailRoom<ItsInbox<Lo<SHIPS>>, Lo<SHIPS>>;

fn ours() -> Ours {
    Ours::new([127, 0, 0, 1].into()).expect("it's ours")
}
fn spot(nr: u16) -> Spot {
    Spot {
        ours: ours(),
        port: Port::new(nr).expect("a port"),
    }
}
/// The address that everybody means.
pub fn there() -> Spot {
    spot(80)
}
/// Two who send. Nobody has to have a port for that here.
pub fn friend() -> Spot {
    spot(1)
}
pub fn stranger() -> Spot {
    spot(2)
}
/// At this address, or at all of them.
pub fn this() -> Host {
    Host::One(ours())
}
pub fn all() -> Host {
    Host::All(ours().family())
}
/// For one who connects to the friend.
pub fn to_the_friend() -> Option<Talks> {
    Some(Talks {
        by: ours(),
        with: friend(),
    })
}

fn pool<T: Pooled, const SHIPS: bool>() -> &'static Pool<T> {
    Box::leak(Box::new(Pool::new::<Lo<SHIPS>>()))
}
pub struct Here<const SHIPS: bool> {
    post: Ref<Post<Lo<SHIPS>>>,
    purse: Ref<Purse<Lo<SHIPS>>>,
    /// All messages that anybody has.
    sent: Ref<Purse<Lo<SHIPS>>>,
    from: &'static Mailboxes<Lo<SHIPS>>,
    world: &'static World<SHIPS>,
    /// So many are beside the first thread.
    others: Cell<usize>,
}
impl<const SHIPS: bool> Clone for Here<SHIPS> {
    fn clone(&self) -> Self {
        Here {
            post: self.post.clone(),
            purse: self.purse.clone(),
            sent: self.sent.clone(),
            others: Cell::new(0),
            ..*self
        }
    }
}
impl<const SHIPS: bool> Here<SHIPS> {
    /// At the end nobody is left: no socket, no message and no port. The network and the purses look at that as they go.
    pub fn with(does: impl FnOnce(&Self)) {
        start_with::<SHIPS>(1024, |_, _| Ok(()));
        let world: &'static World<SHIPS> = Box::leak(Box::new(World::new()));
        runs(world.me(0));
        let at = &mut top();
        let tally = Tally::new(at).expect("there is memory");
        let purses = pool::<_, SHIPS>();
        let [purse, sent] = [(); 2].map(|()| {
            let purse = Ref::new(at, purses, Purse::new(tally.clone()));
            purse.expect("there is memory")
        });
        let post = Ref::new(at, pool::<_, SHIPS>(), Ports::default());
        let here = Here {
            post: post.expect("there is memory"),
            purse,
            sent,
            from: Box::leak(Box::default()),
            world,
            others: Cell::new(0),
        };
        drop(tally);
        does(&here);
        join_all::<SHIPS>();
        goes_back::<SHIPS>(here);
        nothing_is_left::<SHIPS>()
    }
    /// The first one that comes beside is thread 1.
    pub fn beside(&self, does: impl FnOnce(&Self) + 'static) {
        let here = self.clone();
        let who = self.others.get() + 1;
        self.others.set(who);
        beside::<SHIPS>(move || {
            runs(here.world.me(who));
            does(&here);
            goes_back::<SHIPS>(here)
        })
    }
    /// A socket without a port. It takes any number of messages, or so much.
    pub fn socket(&self) -> Socket<SHIPS> {
        self.socket_with(Holds(1 << 16))
    }
    pub fn socket_with(&self, holds: Holds) -> Socket<SHIPS> {
        let socket = self.from.new_one(&mut top(), holds, &self.purse);
        goes_back::<SHIPS>(());
        socket.expect("there is memory")
    }
    /// What a bind needs.
    pub fn room(&self) -> Need<SHIPS> {
        let room = Need::new(&mut top(), &self.purse);
        goes_back::<SHIPS>(());
        room.expect("there is memory")
    }
    pub fn binds(
        &self,
        socket: &Socket<SHIPS>,
        (host, lets): (Host, Lets),
        room: Need<SHIPS>,
    ) -> Result<End, CantBind> {
        let which = Which::This(there().port);
        let wants = Wants { host, which, lets };
        let end = socket.binds(&mut top(), &self.post, wants, room);
        goes_back::<SHIPS>(());
        end
    }
    /// A socket that gets what comes there. Others may have the same address.
    pub fn bound(&self, host: Host) -> Socket<SHIPS> {
        let socket = self.socket();
        let end = self.binds(&socket, (host, Lets::EVERYTHING), self.room());
        end.expect("they share it");
        socket
    }
    pub fn connects(&self, socket: &Socket<SHIPS>, to: Option<Talks>) -> Result<(), IsClosed> {
        let done = socket.connects(&mut top(), to);
        goes_back::<SHIPS>(());
        done
    }
    /// An empty one. Who has sent it is what tells it from others.
    pub fn letter(&self, from: Spot) -> Letter<Lo<SHIPS>> {
        let stamp = Stamp::new(&self.sent, 0).expect("it's the first");
        let letter = self.from.letter(&mut top(), from, Words::NONE, stamp);
        goes_back::<SHIPS>(());
        letter.expect("there is memory")
    }
    pub fn sends(&self, socket: &Socket<SHIPS>, letter: Letter<Lo<SHIPS>>, to: Spot) -> Sent {
        let sent = socket.sends(&mut top(), &self.post, letter, to);
        goes_back::<SHIPS>(());
        sent
    }
    /// A socket sends nothing and nowhere, but for the error that it may hear of.
    pub fn who_hears(&self) -> Socket<SHIPS> {
        let socket = self.socket();
        socket.wants_to_hear(&mut top(), Hears::OfNobody);
        socket
    }
    pub fn reads(
        &self,
        who: usize,
        socket: &Socket<SHIPS>,
        reads: Reads,
    ) -> Result<Got<SHIPS>, NoMail> {
        let me = self.world.me(who);
        let got = socket.reads(&mut top(), &me, reads, Until::default());
        goes_back::<SHIPS>(());
        got
    }
    /// So many messages has anybody.
    pub fn messages(&self) -> u64 {
        self.sent.many()
    }
}
/// Whether it has a message. That stays there.
pub fn has_mail<const SHIPS: bool>(socket: &Socket<SHIPS>) -> bool {
    socket.next_len(&mut top()).is_some()
}
pub fn reads_at_once<const SHIPS: bool>(
    socket: &Socket<SHIPS>,
    reads: Reads,
) -> Option<Got<SHIPS>> {
    let got = socket.reads_at_once(&mut top(), reads);
    goes_back::<SHIPS>(());
    got.expect("it goes on, and nobody has sent to nobody").ok()
}
pub fn ends<const SHIPS: bool>(socket: &Socket<SHIPS>) {
    socket.ends_waits(&mut top().lend());
    goes_back::<SHIPS>(())
}
/// When nobody tells it anything any more, its face says what its inbox has.
pub fn says_what_is_there<const SHIPS: bool>(socket: &Socket<SHIPS>) {
    assert!(
        socket.says_what_is_there(&mut top()),
        "a face says something else than its inbox"
    )
}
