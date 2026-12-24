#![no_std]
#![no_main]

//! sysinfo(2): how long the machine is up, its memory, and how many processes there are. Nearly all of that is the machine's business.
//! So this asks only what holds on each: how the numbers fit together, how much the kernel writes, and that a wrong address is EFAULT.

mod shared;
use shared::*;

/// `struct sysinfo`, on a machine with 64 bits.
#[repr(C)]
#[derive(Clone, Copy)]
struct Info {
    uptime: i64,
    loads: [u64; 3],
    total: u64,
    free: u64,
    shared: u64,
    buffers: u64,
    total_swap: u64,
    free_swap: u64,
    processes: u16,
    _gap: [u16; 3],
    total_high: u64,
    free_high: u64,
    unit: u32,
    _gap_2: u32,
}
const LEN: usize = size_of::<Info>();

static mut MEMORY: Memory<PAGE> = Memory([0; PAGE]);
/// Behind it there is a hole.
fn memory() -> &'static mut [u8] {
    // SAFETY: this program has one thread, and each caller is done with it before it calls another.
    unsafe { &mut (*(&raw mut MEMORY)).0 }
}
fn sysinfo(to: u64) -> i64 {
    call(SYSINFO, [to])
}
fn get() -> Info {
    let mut info = core::mem::MaybeUninit::<Info>::zeroed();
    must(sysinfo(info.as_mut_ptr() as u64));
    // SAFETY: zeros are numbers too.
    unsafe { info.assume_init() }
}

fn what_it_writes() {
    say(b"its length ", LEN as i64);
    // The last place where it fits. One byte further it doesn't.
    memory().fill(OLD);
    let last = memory()[PAGE - LEN..].as_mut_ptr() as u64;
    say(b"right before a hole ", sysinfo(last));
    let (before, info) = memory().split_at(PAGE - LEN);
    say(b"  changed before it ", changed(before));
    say(b"  something is written ", (changed(info) > 0).into());
    say(b"a byte too far ", sysinfo(last + 1));
    memory().fill(OLD);
    say(
        b"at an odd address ",
        sysinfo(memory()[1..].as_mut_ptr() as u64),
    );
    let changes = changed(&memory()[..1]) + changed(&memory()[1 + LEN..]);
    say(b"  changed beside it ", changes);
}
fn what_it_says() {
    let (first, info) = (get(), get());
    say(
        b"seconds since the start, below 0 ",
        (info.uptime < 0).into(),
    );
    say(b"  fewer than before ", (info.uptime < first.uptime).into());
    say(b"any memory ", (info.total > 0).into());
    say(
        b"  another amount than before ",
        (info.total != first.total).into(),
    );
    say(b"  how many bytes are in one unit ", info.unit.into());
    let bytes = info.total.wrapping_mul(info.unit.into());
    say(b"  bytes beside whole pages ", (bytes % PAGE as u64) as i64);
    say(
        b"  more is free than there is ",
        (info.free > info.total).into(),
    );
    say(b"  more is shared ", (info.shared > info.total).into());
    say(b"  more is in buffers ", (info.buffers > info.total).into());
    let swap = info.free_swap > info.total_swap;
    say(b"  more swap is free than there is ", swap.into());
    say(b"  high memory ", info.total_high as i64);
    say(b"  free high memory ", info.free_high as i64);
    say(b"no process at all ", (info.processes == 0).into());
    // It has one argument.
    let mut other = info;
    let anything = [
        &raw mut other as u64,
        u64::MAX,
        NOWHERE,
        u64::MAX,
        NOWHERE,
        1,
    ];
    say(
        b"with anything in the other registers ",
        call(SYSINFO, anything),
    );
}
fn wrong_places() {
    title(b"a place that is none");
    let hole = memory().as_ptr_range().end as u64;
    for (words, place) in [
        (&b"  address 0 "[..], 0),
        (b"  nothing is there ", NOWHERE),
        (b"  a hole ", hole),
        (b"  the last address ", u64::MAX),
        (b"  the kernel's memory ", KERNELS),
        (b"  one may only read there ", READ_ONLY.as_ptr() as u64),
        (b"  the program's code ", main as *const () as u64),
    ] {
        say(words, sysinfo(place));
    }
    say(
        b"changed where one may only read ",
        changed_where_one_may_only_read(),
    );
}

fn main(_: Start) {
    what_it_writes();
    what_it_says();
    wrong_places();
}
