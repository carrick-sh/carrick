//! A trial.
use std::process::{Command, ExitCode};
fn main() -> ExitCode {
    let script = r#"
lscpu | head -24; nproc
exe() { cargo test --locked -p carrick-ladder --test shared --no-run 2>&1 | tee /dev/stderr | sed -n 's/.*(\(.*\))$/\1/p' | tail -1; }
N=$PWD; NEW=$N/$(exe)
git init -q /tmp/old && cd /tmp/old && git fetch -q --depth 1 https://github.com/carrick-sh/carrick 17d0ae1c6792b76d581aef6101ea336e6dcde240 && git checkout -q FETCH_HEAD
sed -i 's/a_fork_gives_back_every_frame", 1_000/a_fork_gives_back_every_frame", 200/' crates/carrick-ladder/tests/shared.rs
sed -i 's/a_right_never_opens_a_shared_page", 5_000/a_right_never_opens_a_shared_page", 1_000/' crates/carrick-ladder/tests/shared.rs
OLD=$PWD/$(exe)
go() { (cd $1/crates/carrick-ladder; b=$(date +%s.%N); TRIAL_LOOKS=$3 timeout 100 $2 --exact $5 --nocapture > /tmp/o 2>&1; r=$?; e=$(date +%s.%N); echo "GO $4 $5 rc=$r $(echo "$e - $b" | bc) $(grep TRIAL /tmp/o | tail -1)"); }
for t in a_fork_gives_back_every_frame a_right_never_opens_a_shared_page a_fork_gives_back_every_frame; do
go /tmp/old $OLD 200 old $t; go $N $NEW 200 new200 $t; go $N $NEW 2000 new2000 $t; go $N $NEW 20000 new20000 $t; go $N $NEW 200000 new200000 $t
done
"#;
    let end = Command::new("bash").args(["-c", script]).status().unwrap();
    if end.success() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
