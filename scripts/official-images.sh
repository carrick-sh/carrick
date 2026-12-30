#!/bin/sh
# Every test about Debian's and Alpine's official images. No other command runs them, because they may ask a registry on the internet:
# an ordinary run of the tests ignores them. The night does this (`night.yml`).
#   official-images.sh
# It asks real Linux in Docker whether the records are right, and then runs the same programs on carrick, also with memory that runs
# out and waits at every place. So it needs Linux with Docker and KVM. It goes on after a failure, and ends with 1 if anything was
# red. An image that can't be had is red too: nobody has asked anything then.
#
# `CARRICK_IMAGES` is the folder that keeps the images, or it's `target/images`. A Mac runs only what is about carrick, and needs no Docker
# for that: carrick pulls the images and puts their layers together itself.
set -u
cd "$(dirname "$0")/.." || exit
# With these, a test could leave out what it is here for.
unset CARRICK_PART CARRICK_ASK CARRICK_CASE CARRICK_ALONE CARRICK_SEED CARRICK_STUMBLES
red=
# One program of tests in each, so that `run-test.sh` says if one of the names is wrong.
its() {
    file=$1
    shift
    cargo test --locked -p carrick-ladder --test "$file" -- --ignored --exact --nocapture "$@" || red="$red $file"
}
if [ "$(uname -s)" = Darwin ]; then
    echo "a Mac doesn't ask real Linux, so nobody looks at the records here" >&2
else
    its native early::the_official_images_say_what_their_records_say linux_puts_the_lines_in_this_order
fi
its slice3 programs_of_an_official_image
# What has to hold before slice 3 closes.
its images closing::debians_line_a_thousand_times closing::alpines_line_a_thousand_times
its images closing::debians_line_on_a_busy_host closing::alpines_line_on_a_busy_host closing::lines_that_need_a_handler
its images closing::debians_sort_with_threads closing::debians_sort_goes_on_without_rseq
# What has to hold before slice 4 closes.
its images closing::four_million_lines_are_sorted closing::four_million_lines_are_sorted_on_a_busy_host
its images closing::a_loop_reads_all_of_a_pipeline closing::a_loop_waits_for_the_embedder
its images closing::a_megabyte_is_sorted closing::a_neighbour_is_killed closing::nothing_is_left_of_two_thousand_starts
its images closing::what_a_start_costs closing::what_a_first_use_asks_of_the_host closing::each_timed_line_runs
# Only a build with planted mistakes has the places where memory runs out. `RUSTFLAGS` replaces what `.cargo/config.toml` says for the
# kernels, so that is here too.
planted="--cfg carrick_planted"
case "$(uname -m)" in
arm64 | aarch64) planted="$planted -C target-feature=+lse" ;;
esac
planted="$planted -C force-unwind-tables=yes"
export RUSTFLAGS="$planted" CARGO_TARGET_DIR="$PWD/target/planted"
its stumble a_program_of_an_official_image_stumbles a_kill_ends_official_image_waits
[ -z "$red" ] || { echo "red:$red" >&2; exit 1; }
