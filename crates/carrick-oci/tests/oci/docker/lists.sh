#!/bin/sh
# Makes the lists of what Docker shows of real images again: `lists.sh FOLDER` writes them into that folder. It needs
# Docker, Python and the internet, and it runs nothing from the images.
#
# Docker puts files of its own over some of each container, such as /etc/hostname. So a build first copies the image to
# /image of an empty one, with everything that belongs to a file, and the list is of what is there.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
to=$(cd "$1" && pwd)
docker=$(docker info --format '{{.ServerVersion}} with {{.Driver}}')

one() {
    echo "FROM --platform=linux/$3 $2 AS image
FROM --platform=linux/$3 scratch
COPY --from=image / /image/" | docker build --quiet --platform "linux/$3" --tag "carrick-list:$1-$3" - > /dev/null
    id=$(docker create --platform "linux/$3" "carrick-list:$1-$3" x)
    {
        echo "# $2 for linux/$3, from Docker $docker. \`lists.sh\` says how."
        docker export "$id" | python3 -I "$here/list.py" image
    } > "$to/$1-$3.txt"
    docker rm "$id" > /dev/null
    docker rmi "carrick-list:$1-$3" > /dev/null
}

one alpine-3.22 alpine@sha256:9db2934886712d877c932e07249c75a59e6ca27adfbccc05261987a17bef2d63 amd64
one alpine-3.22 alpine@sha256:e233f2058b0628266762f745a2c17e623b418e0090f47d223909d1f9a7d4367e arm64
one debian-13 debian@sha256:44d3090379a2b9c3035efbb6c4176fcd8f10c4ee8cb929b545126f6dc320b02f amd64
one debian-13 debian@sha256:419b787bd9e8f8f0228a16dfcac9bf92cdeb73516777577dd78d8d2525af146c arm64
