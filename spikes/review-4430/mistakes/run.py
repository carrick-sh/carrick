"""Plants one mistake at a time in a worktree of its own, and says which test notices.
usage: run.py OUT WORKTREE..."""
import queue, re, subprocess, sys, threading, time
W, E, L = "crates/carrick-wire/src/", "crates/carrick-elf/src/lib.rs", "crates/carrick-machine/src/loader.rs"
B, R, N, O = W + "bytes.rs", W + "racy.rs", W + "num.rs", W + "boot.rs"
wire = "cargo test --locked -q -p carrick-wire --tests --no-fail-fast"
docs = "RUSTC_BOOTSTRAP=1 cargo test --locked -q -p carrick-wire --doc"
elf = "cargo test --locked -q -p carrick-elf --tests --no-fail-fast"
load = "cargo test --locked -q -p carrick-machine --test loader --no-fail-fast"
M = [
 ("record: no check before a field", B, 'assert!(::core::mem::offset_of!($name, $field) == end, "a gap before this field");', 'let _ = ::core::mem::offset_of!($name, $field);', docs),
 ("record: no check of the end", B, 'assert!(::core::mem::size_of::<$name>() == end, "a gap after the last field");', 'let _ = end;', docs),
 ("record: fields needn't be records", B, "const fn len_of<T: $crate::Record>", "const fn len_of<T>", docs),
 ("record: a single field needn't be one", B, "const fn is_a_record<T: $crate::Record>", "const fn is_a_record<T>", docs),
 ("record: bool is one", B, "numbers!(u8 u16 u32 u64);", "numbers!(u8 u16 u32 u64 bool);", docs),
 ("record: offsets not asked, only sizes added", B, '::core::mem::offset_of!($name, $field) == end', 'end == end', docs),
 ("cursor: starting forgets where", B, "Some(Cursor { rest, at })", "Some(Cursor { rest, at: 0 })", wire),
 ("cursor: starting past the end is the end", B, "let rest = all.get(at..)?;", "let rest = all.get(at.min(all.len())..)?;", wire),
 ("cursor: bytes doesn't count", B, "(rest, self.at + n);", "(rest, self.at);", wire),
 ("cursor: what doesn't fit eats the rest", B, "let (piece, rest) = self.rest.split_at_checked(n)?;", "let Some((piece, rest)) = self.rest.split_at_checked(n) else { self.rest = &[]; return None };", wire),
 ("cursor: align always moves", B, "self.at.checked_next_multiple_of(n)? - self.at", "(self.at + 1).checked_next_multiple_of(n)? - self.at", wire),
 ("cursor: align(0) is fine", B, "let skip = self.at.checked_next_multiple_of(n)?", "if n == 0 { return Some(()) }\n        let skip = self.at.checked_next_multiple_of(n)?", wire),
 ("cursor: text leaves the zero", B, "text.to_bytes_with_nul().len()", "text.to_bytes().len()", wire),
 ("cursor: text without a zero", B, "CStr::from_bytes_until_nul(self.rest).ok()?", "{ let Ok(t) = CStr::from_bytes_until_nul(self.rest) else { self.rest = &[]; return None }; t }", wire),
 ("writer: writes what fits", B, "self.into.get_mut(self.at..end)?.copy_from_slice(piece);", "if self.into.len() < end { let n = self.into.len() - self.at; self.into[self.at..].copy_from_slice(&piece[..n]); return None }\n        self.into[self.at..end].copy_from_slice(piece);", wire),
 ("writer: counts what didn't fit", B, "self.into.get_mut(self.at..end)?.copy_from_slice(piece);\n        self.at = end;", "let at = self.at; self.at = end;\n        self.into.get_mut(at..end)?.copy_from_slice(piece);", wire),
 ("writer: text without its zero", B, "self.bytes(text.to_bytes_with_nul())", "self.bytes(text.to_bytes())", wire),
 ("bytes_of: swapped halves in take", B, "to.copy_from_slice(from)", "{ to.copy_from_slice(from); to.reverse() }", wire),
 ("racy: part may pass the end by one", R, "at.checked_add(len)? > self.len", "at.checked_add(len)? > self.len + 1", wire),
 ("racy: part may wrap", R, "at.checked_add(len)? > self.len", "at.wrapping_add(len) > self.len", wire),
 ("racy: part keeps the whole length", R, "Racy::new(self.at.add(at), len) })\n    }\n    /// What lies", "Racy::new(self.at.add(at), self.len) })\n    }\n    /// What lies", wire),
 ("racy: view needn't be aligned", R, "if !there.is_aligned()", "if false", wire),
 ("racy: read in bytes", R, "if let Some(word) = self.view::<AtomicU64>(i) {\n                out", "if let (Some(word), false) = (self.view::<AtomicU64>(i), true) {\n                out", wire),
 ("racy: write in bytes", R, "(self.view::<AtomicU64>(i), src[i..].first_chunk())", "(None::<&AtomicU64>, src[i..].first_chunk())", wire),
 ("racy: copy_to without its length check", R, "assert_eq!(self.len, out.len());", "", wire),
 ("racy: copy_from without its length check", R, "assert_eq!(self.len, src.len());", "", wire),
 ("racy: write says yes when it doesn't fit", R, "self.part(at, size_of::<T>())?.copy_from(bytes_of(record));", "if let Some(p) = self.part(at, size_of::<T>()) { p.copy_from(bytes_of(record)) }", wire),
 ("num: index drops the top half", N, "n as usize", "n as u32 as usize", wire),
 ("num: low_half is signed", N, "    n as u32\n", "    n as u32 & 0x7fff_ffff\n", wire),
 ("num: low_byte has 7 bits", N, "n as u8", "n as u8 & 0x7f", wire),
 ("elf: any magic", E, "(theirs.magic, theirs.class, theirs.order) != (good.magic, good.class, good.order)", "(theirs.class, theirs.order) != (good.class, good.order)", elf),
 ("elf: any class", E, "(theirs.magic, theirs.class, theirs.order) != (good.magic, good.class, good.order)", "(theirs.magic, theirs.order) != (good.magic, good.order)", elf),
 ("elf: any byte order", E, "(theirs.magic, theirs.class, theirs.order) != (good.magic, good.class, good.order)", "(theirs.magic, theirs.class) != (good.magic, good.class)", elf),
 ("elf: any version is refused", E, "(theirs.magic, theirs.class, theirs.order) != (good.magic, good.class, good.order)", "(theirs.magic, theirs.class, theirs.order, theirs.version) != (good.magic, good.class, good.order, 1)", elf),
 ("elf: any machine", E, "if header.machine != ours", "if false && header.machine != ours", elf),
 ("elf: no segments is an error", E, "0 => return Some(Cursor::new(&[])),", "0 => return None,", elf),
 ("elf: 0xffff is a count", E, "COUNT_IS_ELSEWHERE => return None,", "", elf),
 ("elf: any segment length", E, "usize::from(header.segment_len) != size_of::<Segment>()", "false", elf),
 ("elf: a longer segment header is fine", E, "usize::from(header.segment_len) != size_of::<Segment>()", "usize::from(header.segment_len) < size_of::<Segment>()", elf),
 ("elf: an empty segment past the end is refused", E, "if of.file_len == 0 {", "if false {", elf),
 ("elf: owner isn't padded", E, "at.align(4)?;\n        let contents", "let contents", elf),
 ("elf: contents aren't padded", E, "at.align(4).unwrap_or(());", "", elf),
 ("elf: notes padded to eight", E, "at.align(4)?;", "at.align(8)?;", elf),
 ("elf: the last note needs its padding", E, "at.align(4).unwrap_or(());", "at.align(4)?;", elf),
 ("elf: a damaged note is skipped", E, "let owner = at.bytes(index(owner_len.into()))?;", "self.0 = at;\n        let owner = at.bytes(index(owner_len.into()))?;", elf),
 ("elf: has means any", E, "self.0 & other.0 == other.0", "self.0 & other.0 != 0", elf),
 ("elf: kind and flags change places", E, "pub kind: SegmentKind,\n        pub flags: SegmentFlags,", "pub flags: SegmentFlags,\n        pub kind: SegmentKind,", elf),
 ("elf: address and physical change places", E, "pub address: Address,\n        pub physical: Address,", "pub physical: Address,\n        pub address: Address,", elf),
 ("elf: file and memory change places", E, "pub file_len: u64,\n        pub memory_len: u64,", "pub memory_len: u64,\n        pub file_len: u64,", elf),
 ("elf: another number for arm64", E, "Machine(183)", "Machine(182)", elf),
 ("elf: DYNAMIC and INTERPRETER change places", E, "SegmentKind = SegmentKind(2);", "SegmentKind = SegmentKind(3);", elf),
 ("elf: FIXED is 3", E, "FileKind = FileKind(2)", "FileKind = FileKind(3)", elf),
 ("loader: anybody's note", L, 'note.owner == b"carrick\\0"', "!note.owner.is_empty()", load),
 ("loader: only the first segment of notes", L, "let note = notes\n", "let note = notes.take(1)\n", load),
 ("loader: only the first note", L, ".flatten()\n", ".filter_map(|mut n| n.next())\n", load),
 ("loader: the note's machine isn't checked", L, "if note.machine != u32::from(ours.0)", "if false", load),
 ("loader: the file's machine isn't checked", L, "let elf = Elf::parse(file, ours)", "let elf = Elf::parse(file, Cursor::new(file).take::<carrick_elf::FileHeader>().map_or(ours, |h| h.machine))", load),
 ("loader: the same bytes as often as you like", L, "left = left.checked_sub(s.file_len)?;", "left = left.saturating_sub(s.file_len); let _ = left;", load),
 ("loader: more in the file than in memory", L, "(s.memory_len >= s.file_len)", "true", load),
 ("loader: at the virtual address", L, "at: Gpa(s.physical.0)", "at: Gpa(s.address.0)", load),
 ("loader: every segment is loaded", L, "filter(|s| s.kind == SegmentKind::LOAD)", "filter(|s| s.kind != SegmentKind::DYNAMIC)", load),
 ("loader: any protocol", L, "if theirs != PROTOCOL", "if false && theirs != PROTOCOL", load),
 ("loader: a longer note", L, "all.is_empty().then_some(note).ok_or(BadKernel::NoNote)", "Ok(note)", load),
 ("loader: the size before the protocol", L, "let theirs = Cursor::new(note).take().ok_or(BadKernel::NoNote)?;", "let theirs = Cursor::new(note).take::<KernelNote>().ok_or(BadKernel::NoNote)?.protocol;", load),
 ("loader: ours and theirs change places", L, "ours: ours.0.into(),\n            theirs,", "ours: theirs,\n            theirs: ours.0.into(),", load),
 ("loader: zeros after a segment may be outside", L, "ram.bytes(s.at, s.len)?;\n", "", load),
 ("loader: the last segment is the highest", L, "end = end.max(s.at.0 + s.len);", "end = s.at.0 + s.len;", load),
 ("loader: the free part begins at the record", L, "free_base: at.0 + PAGE", "free_base: at.0", load),
 ("loader: unused registers too", L, ".filter(|r| r.register != 0)", "", load),
 ("loader: a segment that isn't all there is left out", L, "let segments = load.map(|s| {", "let segments = load.filter(|s| elf.contents(s).is_some()).map(|s| {", load),
 ("layers: carrick-elf may use nothing", "crates/carrick-ladder/tests/layers.rs", '("carrick-elf", &["carrick-wire"], NONE)', '("carrick-elf", &[], NONE)', "cargo test --locked -q -p carrick-ladder --test layers"),
]
only = [a for a in sys.argv[2:] if a.startswith("only=")]
trees = [a for a in sys.argv[2:] if not a.startswith("only=")]
jobs, out, lock = queue.Queue(), [], threading.Lock()
for m in M:
    if not only or only[0][5:] in m[0]: jobs.put(m)
def work(tree):
    while True:
        try: name, path, old, new, cmd = jobs.get_nowait()
        except queue.Empty: return
        p = f"{tree}/{path}"; before = open(p).read()
        if before.count(old) < 1: res = "NOT PLANTED"
        else:
            open(p, "w").write(before.replace(old, new, 1))
            try:
                r = subprocess.run(cmd, shell=True, cwd=tree, capture_output=True, text=True, timeout=300)
                t = r.stdout + r.stderr
                f = sorted(set(re.findall(r"^    (\S.*)$", t.split("\nfailures:\n")[-1], re.M))) if "failures:" in t else []
                res = "NOBODY NOTICES" if r.returncode == 0 else "caught: " + (", ".join(x[:60] for x in f[:4]) if f else "doesn't build: " + (re.search(r"^error.*", t, re.M) or [""])[0][:90])
            finally: open(p, "w").write(before)
        with lock:
            out.append((name, res)); open(sys.argv[1], "a").write(f"{name:<50} {res}\n")
ts = [threading.Thread(target=work, args=(t,)) for t in trees]
open(sys.argv[1], "w").close(); a = time.time()
[t.start() for t in ts]; [t.join() for t in ts]
print(len(out), "planted in", int(time.time() - a), "s;", sum("caught" in r for _, r in out), "caught")
for n, r in out:
    if "caught" not in r or "doesn't build" in r: print(f"{n:<50} {r}")
