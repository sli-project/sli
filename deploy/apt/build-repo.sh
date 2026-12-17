#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
umask 022

if (( $# != 2 )) || [[ ! -d $1 ]]; then
    echo "Usage: build-repo.sh <deb-dir> <out-dir>" >&2
    exit 2
fi

shopt -s nullglob
debs=("$1"/*.deb)
if (( ! ${#debs[@]} )); then
    echo "No .deb packages found" >&2
    exit 1
fi
for deb in "${debs[@]}"; do
    if [[ ! -f $deb || -L $deb || ! ${deb##*/} =~ ^[a-zA-Z0-9][a-zA-Z0-9.+_~-]*\.deb$ ]]; then
        echo "Invalid Debian package input" >&2
        exit 1
    fi
done

# Never mix new metadata with stale packages or signatures.
mkdir -p -- "$2"
shopt -s dotglob
existing=("$2"/*)
if (( ${#existing[@]} )) || [[ -L $2 ]]; then
    echo "The output directory must be empty" >&2
    exit 1
fi
install -m 0644 -- "${debs[@]}" "$2/"
cd -- "$2"
apt-ftparchive packages . > Packages
if [[ $(grep -c '^Filename: ' Packages) != "${#debs[@]}" ]]; then
    echo "Some packages were not indexed" >&2
    exit 1
fi
gzip -n -c Packages > Packages.gz

now=$(date +%s)
{
    printf 'Origin: SLI\nLabel: SLI\nSuite: trixie\nCodename: trixie\nArchitectures: amd64\n'
    printf 'Date: %s\n' "$(date -Ru -d "@$now")"
    printf 'Valid-Until: %s\n' "$(date -Ru -d "@$((now + 30 * 86400))")"
    echo 'SHA256:'
    for index in Packages Packages.gz; do
        digest=$(sha256sum "$index")
        printf ' %s %16d %s\n' "${digest%% *}" "$(stat -c %s "$index")" "$index"
    done
} > Release
