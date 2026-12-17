#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 2 || ! $1 =~ ^[1-9][0-9]*$ || -z $2 ]]; then
    echo 'Usage: fetch-apt-artifact.sh <run-id> <dir>' >&2
    exit 2
fi
run=$1
out=$2
mkdir -p -- "$out"
shopt -s dotglob nullglob
existing=("$out"/*)
if [[ -L $out || ${#existing[@]} != 0 ]]; then
    echo 'The output directory must be empty' >&2
    exit 1
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

artifact=$(gh api "repos/sli-project/sli/actions/runs/$run/artifacts?per_page=100" \
    --jq '.artifacts[] | select(.name == "apt-repo-unsigned" and .expired == false) | [.archive_download_url, .digest] | @tsv')
IFS=$'\t' read -r archive digest <<< "${artifact%$'\r'}"
[[ $artifact != *$'\n'* && $archive =~ ^https://api\.github\.com/repos/sli-project/sli/actions/artifacts/[0-9]+/zip$ ]]
[[ $digest =~ ^sha256:[0-9a-f]{64}$ ]]

# Only the API request receives credentials. Never forward them to blob storage.
token=$(gh auth token --hostname github.com)
token=${token%$'\r'}
blob=$(printf 'Authorization: Bearer %s\n' "$token" |
    curl -q -fsS -H @- -o /dev/null -w '%{redirect_url}' "$archive")
unset token
[[ $blob == https://* ]]

zip=$work/repo.zip
# A server ignoring Range already returned the entire ZIP in the probe.
status=$(curl -q -sS -D "$work/headers" -r 0-0 -o "$zip" -w '%{http_code}' "$blob")
if [[ $status == 206 ]]; then
    size=$(tr -d '\r' < "$work/headers" | awk 'tolower($1)=="content-range:" && $2=="bytes" && $3~/^0-0\/[0-9]+$/ {print substr($3,5)}')
    [[ $size =~ ^[1-9][0-9]*$ ]]
    pids=()
    for ((i=0; i<8; i++)); do
        first=$((size*i/8))
        last=$((size*(i+1)/8-1))
        (
            code=$(curl -q -fsS -r "$first-$last" -o "$work/part$i" -w '%{http_code}' "$blob")
            [[ $code == 206 ]]
        ) &
        pids+=("$!")
    done
    for pid in "${pids[@]}"; do
        wait "$pid" || status=retry
    done
    if [[ $status == 206 ]]; then
        cat "$work"/part{0..7} > "$zip"
    fi
fi
if [[ $status != 206 && $status != 200 ]]; then
    curl -q -fsS -o "$zip" "$blob"
fi
actual=$(sha256sum < "$zip")
if [[ ${actual%% *} != "${digest#sha256:}" ]]; then
    echo 'Artifact checksum mismatch' >&2
    exit 1
fi
unzip -qn "$zip" -d "$out"
printf '%s\n' "$run" > "$out/.apt-run"
