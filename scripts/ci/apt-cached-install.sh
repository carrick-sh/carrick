#!/usr/bin/env bash
# Install Ubuntu packages for a hosted CI job from an actions/cache directory
# (#615). A restored, complete cache installs its exact .deb set offline, so a
# crawling archive mirror cannot fail the job. A miss resumes from whatever a
# partial cache already holds: apt keeps verified .deb files in the archive
# directory and fetches only the rest, so a throttled mirror converges across
# runs. The set is marked complete only after every package downloaded.
#
# Usage: apt-cached-install.sh CACHE_DIR PACKAGE...
set -euo pipefail
dir=$1
shift
want=$(printf '%s\n' "$@")
apt_net=(-o Acquire::Retries=5 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30)

missing_candidates() {
  local package policy
  for package in "$@"; do
    policy=$(LC_ALL=C apt-cache policy -- "$package") || return
    # Unknown packages can produce no output. Known packages can have
    # "Candidate: (none)" due to pinning or missing indexes.
    if ! awk '$1 == "Candidate:" && NF == 2 && $2 != "(none)" { found = 1 }
              END { exit !found }' <<< "$policy"; then
      printf '%s\n' "$package"
    fi
  done
}

mkdir -p "$dir"
# The cache action saves as the runner user, including after a timed-out
# download, so hand the directory back on every exit.
trap 'sudo chown -R "$(id -u):$(id -g)" "$dir"' EXIT
if [[ -f $dir/complete && $(cat "$dir/complete") == "$want" ]]; then
  echo "apt-cached-install: cache hit for $*; installing without the mirror"
else
  echo "apt-cached-install: cache miss for $*; resuming $(find "$dir" -maxdepth 1 -name '*.deb' | wc -l) cached .deb files"
  sudo rm -f "$dir/complete"
  mkdir -p "$dir/partial"
  timeout 600 sudo apt-get "${apt_net[@]}" update
  missing=$(missing_candidates "$@")
  if [[ -n $missing ]]; then
    # shellcheck source=/dev/null
    source /etc/os-release
    if [[ ${ID:-} == ubuntu && ${VERSION_CODENAME:-} =~ ^[a-z][a-z0-9-]*$ ]]; then
      indexes=$(LC_ALL=C apt-cache policy)
      # Use the fetched release metadata so mirrors and both APT source
      # formats are handled alike. An unrelated repository is not enough.
      if ! awk -F, -v suite="$VERSION_CODENAME" '
        $0 ~ /^[[:space:]]+release / {
          sub(/^[[:space:]]+release /, "")
          ubuntu = base = 0
          for (i = 1; i <= NF; i++) {
            if ($i == "o=Ubuntu") ubuntu = 1
            if ($i == "a=" suite) base = 1
          }
          if (ubuntu && base) found = 1
        }
        END { exit !found }
      ' <<< "$indexes"; then
        arch=$(dpkg --print-architecture)
        case $arch in
          amd64|i386) archive=https://archive.ubuntu.com/ubuntu ;;
          *) archive=https://ports.ubuntu.com/ubuntu-ports ;;
        esac
        echo "apt-cached-install: adding the Ubuntu archive for $VERSION_CODENAME ($arch)"
        sudo tee /etc/apt/sources.list.d/carrick-ubuntu.sources > /dev/null <<EOF
Types: deb
URIs: $archive
Suites: $VERSION_CODENAME $VERSION_CODENAME-updates
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
        timeout 600 sudo apt-get "${apt_net[@]}" update
        missing=$(missing_candidates "$@")
      fi
    fi
    if [[ -n $missing ]]; then
      while IFS= read -r package; do
        echo "apt-cached-install: no install candidate for $package" >&2
      done <<< "$missing"
      exit 1
    fi
  fi
  timeout 600 sudo apt-get "${apt_net[@]}" install -y --download-only \
    -o Dir::Cache::archives="$dir" "$@"
  printf '%s\n' "$want" | sudo tee "$dir/complete" > /dev/null
fi
# The cached set is exactly what apt chose to add to this runner image, so one
# dpkg call installs it with dependencies satisfied among its members. apt would
# instead look for the files in its own archive directory and try to fetch them.
shopt -s nullglob
debs=("$dir"/*.deb)
shopt -u nullglob
if ((${#debs[@]})); then
  sudo dpkg -i "${debs[@]}"
fi
