#!/bin/sh
# Every test about Debian's and Alpine's official images. No other command runs them, because they may ask a registry on the internet:
# an ordinary run of the tests ignores them. The night does this (`night.yml`).
#   official-images.sh
# It asks real Linux in Docker whether the records are right, and then runs the same programs on carrick, also with memory that runs
# out and waits at every place. So it needs Linux with Docker and KVM. It goes on after a failure, and ends with 1 if anything was
# red. An image that can't be had is red too: nobody has asked anything then.
#
# `CARRICK_IMAGES` is the folder that keeps the images, or it's `target/images`. A Mac runs only what is about carrick, and without
# Docker it needs that folder from an arm64 Linux where this has run: the ladder lets Docker put
# the layers together.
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
    its native early::the_official_images_say_what_their_records_say early::an_archive_of_an_official_image_is_the_whole_image
fi
its slice3 programs_of_an_official_image
# Only a build with planted mistakes has the places where memory runs out. `RUSTFLAGS` replaces what `.cargo/config.toml` says for the
# arm64 kernel, so that is here too.
planted="--cfg carrick_planted"
case "$(uname -m)" in
arm64 | aarch64) planted="$planted -C target-feature=+lse" ;;
esac
export RUSTFLAGS="$planted" CARGO_TARGET_DIR="$PWD/target/planted"
its stumble a_program_of_an_official_image_stumbles a_kill_ends_official_image_waits
[ -z "$red" ] || { echo "red:$red" >&2; exit 1; }
