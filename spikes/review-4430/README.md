# Probes for the review of #4430

The review started on `367ef9e272`. This sits on `5f95097c7f`, the same patch after a merge of `next`. Nothing here is part of the workspace: each directory is a crate of its own.

| What | Run | Expect |
|---|---|---|
| Can `record!` make what is no record? | `sh records/try.sh` | On this head nine `hole_*` build. With `trial.patch` none does |
| The same, for Miri | `cd records && cargo +nightly miri run --bin hole_shadowed_assert` | Undefined behaviour, from safe code |
| The ELF reader beside a second statement of its rules | `cd elf && cargo run --release --bin fuzz 45 3 7` (seconds, CPUs, seed) | "all agree" |
| The loader of `next` beside this one | `cd elf && cargo run --release --bin loader 45 3 7` | The same bytes in RAM. Only the two differences it asserts |
| The 29 files of #4427's review, with 1.5c's rules on the reader | `cd elf && cargo test --release --test elf_cases` | On Linux 6.12 one row: it refuses 1,170 headers |
| `readelf` | `python3 -I elf/readelf.py elf/target/release/show /usr/bin`, and `notes.py` | 0 differ. `notes.py` lists six Go programs, because it cuts only one of the two zeros after "Go" |
| A note segment aligned to 8 | `cd elf && cargo run --bin align8; readelf -n /tmp/align8.elf` | They don't agree |
| Which accesses through `Racy` Miri still refuses (#4421) | `cd racy && cargo +nightly miri run --bin view_beside_read` | See the review |
| Planted mistakes | `python3 -I mistakes/run.py OUT WORKTREE...` in worktrees that nobody else uses | 69 of 71 caught |

`trial.patch` closes the holes in `record!` and has a doc test for each.
`elf/src/old.rs` is `carrick-machine/src/loader.rs` of `9e41d92185`, with one import changed.
