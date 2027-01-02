//! The rules of Linux's that only a few orders break: a signal beside a fork, a name beside a signal. Each scenario takes all orders of what
//! it lets meet, or those with a few forced switches: its line says which.
//!
//! **It runs the library's own code:** `at_file.rs`, `bell.rs`, `counter.rs`, `news.rs`, `family.rs`, `signal/state.rs` and `descriptors.rs` are compiled in here by their paths, with
//! portions of one, so that others come in between. The kernel is the real one, and its CPUs and scheduler are the model's:
//! [`carrick_kernel::model`]. The core's own rules have their scenarios there.
//!
//! | Meeting | Where |
//! |---|---|
//! | a signal to a group beside a fork (`SLICE2.md` 5, 20), and a kill of a whole group (9) | `groups.rs` |
//! | a thread gets its process's name, beside signals (`SLICE4.md` 4.9) | `names.rs` |
//! | a process stops, beside whatever else its threads do (`SLICE5.md` 5.5) | `stops.rs` |
//! | an alarm that rings, beside whoever sets it, hears it or ends (`SLICE5.md` 5.8) | `timers.rs` |
//! | a table of descriptors, beside a close, a call that has the file, and a fork's copy (`SLICE4.md` 4.14) | `open_files.rs` |
//! | who closes a table of descriptors: the last two threads at once, another process that has it too, and a new thread beside a kill (#5819) | `table_ends.rs` |
//! | who hears of a signal that threads wait for, with the library's table and a process that is a sketch (`SLICE5.md` 5.4) | `signals.rs` |
//! | a pipe's end, beside a close, a kill, a pause and somebody who only watches (#5219) | `pipe.rs` |
//! | a call that sleeps at a number, beside the wall clock's alert, and beside a thread that dies with a lock (`SLICE4.md` 4.5) | `futexes.rs` |
//! | somebody polls an eventfd, beside a reader, a writer and a kill (`SLICE5.md` 5.6) | `counters.rs` |
//! | a timerfd that rings, beside whoever reads it, sets it or closes it (`SLICE5.md` 5.8) | `bells.rs` |
//! | a thread sleeps at a signalfd, beside a signal, a new set and somebody who takes it (`SLICE5.md` 5.9) | `signalfds.rs` |
//! | who writes to a file and who runs it, beside the end of another one (#5819, 6.4) | `at_files.rs` |
//! | a file that is a pipe with a name, beside whoever opens it, closes it or is killed (#5819, 6.7) | `fifos.rs` |
//! | the locks of flock(2), beside a change, a close, a kill and a second thread (#5819, 6.7) | `file_locks.rs` |
//!
//! The lists in `src/mistakes` say what each scenario must notice.
#[path = "../../src/about.rs"]
#[expect(dead_code, reason = "no scenario asks about a process")]
mod about;
#[path = "../../src/at_file.rs"]
#[expect(dead_code, reason = "no scenario has a program's file")]
mod at_file;
mod at_files;
mod bells;
mod counters;
#[expect(dead_code, reason = "the scenarios of an exit use the rest")]
mod family;
#[path = "../../src/fifo.rs"]
#[expect(dead_code, reason = "no scenario looks why there is no memory")]
mod fifo;
mod fifos;
mod file_locks;
mod futexes;
mod groups;
mod instead;
#[path = "../../src/family.rs"]
#[expect(dead_code, reason = "no scenario asks about a process")]
mod linux_family;
mod names;
#[path = "../../src/news.rs"]
#[expect(dead_code, reason = "no scenario polls a signalfd beside other files")]
mod news;
mod open_files;
#[path = "../../src/signal/state.rs"]
#[expect(dead_code, reason = "no scenario writes a handler's frame")]
mod signal;
mod signalfds;
mod signals;
mod stops;
mod table_ends;
mod timers;
#[path = "../../src/signal/told.rs"]
mod told;
use carrick_kernel::model::{machine, platform};
use instead::{fewer_in_the_model, tests_beside, wrong};
use linux_family::{Member, ProcSyscall, Remains};

/// How long a program's first stack is. No order depends on it.
const STACK: usize = 8 << 20;
