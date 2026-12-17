#!/usr/bin/env bash
# CI only. This signs and then corrupts a disposable, freshly built repository.
set -euo pipefail
repo=$(realpath -- "${1:?Usage: test-apt.sh <unsigned-repo>}")
[[ -f $repo/Release && ! -e $repo/InRelease && ! -e $repo/Release.gpg ]]
work=$(mktemp -d)
export GNUPGHOME="$work/gnupg"
mkdir -m 0700 "$GNUPGHOME"
cleanup() {
    if [[ -n ${server:-} ]]; then kill "$server" || true; fi
    gpgconf --kill gpg-agent || true
    rm -rf -- "$work"
}
trap cleanup EXIT

uid='SLI APT test <apt@example.test>'
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key "$uid" ed25519 sign 1d
gpg --batch --output "$work/test.gpg" --export "$uid"
chmod 0644 "$work/test.gpg"
gpg --batch --local-user "$uid" --output "$repo/InRelease" --clearsign "$repo/Release"
gpg --batch --local-user "$uid" --output "$repo/Release.gpg" --armor --detach-sign "$repo/Release"
gpgv --keyring "$work/test.gpg" "$repo/InRelease"
gpgv --keyring "$work/test.gpg" "$repo/Release.gpg" "$repo/Release"

# Model GitHub's release URL redirecting to a different asset origin.
python3 - "$repo" <<'PY' &
import functools
import http.server
import sys
import threading
import urllib.parse


class Redirect(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        name = urllib.parse.urlsplit(self.path).path.rsplit("/", 1)[-1]
        self.send_response(302)
        self.send_header("Location", f"http://127.0.0.1:8766/{name}?signature=test")
        self.end_headers()


handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=sys.argv[1])
assets = http.server.ThreadingHTTPServer(("127.0.0.1", 8766), handler)
threading.Thread(target=assets.serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer(("127.0.0.1", 8765), Redirect).serve_forever()
PY
server=$!
url=http://127.0.0.1:8765/sli-project/sli/releases/download/apt
curl --location --fail --silent --show-error --retry 5 --retry-connrefused \
    "$url/InRelease" | cmp - "$repo/InRelease"
echo "deb [signed-by=/usr/share/keyrings/sli-test.gpg] $url ./" > "$work/sli.list"
client=(docker run --rm --network host -e LC_ALL=C
    -v "$work/test.gpg:/usr/share/keyrings/sli-test.gpg:ro"
    -v "$work/sli.list:/etc/apt/sources.list.d/sli.list:ro"
    debian:13)
"${client[@]}" sh -ec '
    apt-get update --error-on=any
    apt-get install --dry-run sli
    apt-get download sli
'

# Keep both lengths unchanged. APT can choose either representation.
# Change a package name in the plain index and the zero mtime in the gzip header.
grep -qx 'Package: sli' "$repo/Packages"
sed -i 's/^Package: sli$/Package: bad/' "$repo/Packages"
printf '\001' | dd of="$repo/Packages.gz" bs=1 seek=4 conv=notrunc status=none

# Start with empty lists. Only query the local repository on the negative path.
if "${client[@]}" apt-get update --error-on=any \
    -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/sli.list \
    -o Dir::Etc::sourceparts=- -o Acquire::CompressionTypes::Order::=uncompressed \
    > "$work/update.log" 2>&1; then
    echo "APT accepted a tampered index" >&2
    exit 1
fi
cat "$work/update.log"
grep -Fiq 'Hash Sum mismatch' "$work/update.log"
echo "Debian 13 resolved sli and rejected the tampered repository"
