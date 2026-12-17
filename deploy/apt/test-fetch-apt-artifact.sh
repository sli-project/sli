#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
# Route both HTTPS hosts to the fixture without changing the production script.
gh() {
    case "$1" in
        api)
            [[ $2 == repos/sli-project/sli/actions/runs/123/artifacts* ]] || return 1
            printf 'https://api.github.com/repos/sli-project/sli/actions/artifacts/42/zip\tsha256:%s\n' "$DIGEST" ;;
        auth) echo dummy ;;
        *) return 1 ;;
    esac
}
curl() {
    local url=${!#}
    case "$url" in
        https://api.github.com/*) url=$LOCAL/archive ;;
        https://blob.example.test/*) url=$LOCAL/blob ;;
        *) return 1 ;;
    esac
    command curl "${@:1:$#-1}" --noproxy '*' "$url"
}
export -f gh curl
export TEST_BASH="$BASH"
if command -v cygpath >/dev/null; then
    TEST_BASH=$(cygpath -w "$BASH")
fi
python - <<'PY'
import hashlib
import io
import os
import subprocess
import tempfile
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as archive:
    archive.writestr("Release", b"fixture")
data = buf.getvalue()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/archive":
            assert self.headers.get("Authorization") == "Bearer dummy"
            self.send_response(302)
            self.send_header("Location", "https://blob.example.test/file?signature=test")
            self.end_headers()
            return
        assert self.path == "/blob" and "Authorization" not in self.headers
        requested = self.headers.get("Range")
        requests.append(requested)
        body = data
        if requested and mode == "ranges":
            start, end = map(int, requested[6:].split("-"))
            body = data[start:end+1]
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{end}/{len(data)}")
        elif requested and mode == "refuse":
            self.send_error(416)
            return
        else:
            self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server, tempfile.TemporaryDirectory() as tmp:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    os.environ["LOCAL"] = f"http://127.0.0.1:{server.server_port}"
    os.environ["DIGEST"] = hashlib.sha256(data).hexdigest()
    for mode in ("ranges", "ignore", "refuse", "corrupt"):
        requests = []
        out = Path(tmp) / mode
        if mode == "corrupt":
            os.environ["DIGEST"] = "0" * 64
        result = subprocess.run([os.environ["TEST_BASH"], "fetch-apt-artifact.sh", "123", str(out)])
        if mode == "corrupt":
            assert result.returncode and not list(out.iterdir())
            continue
        assert result.returncode == 0
        assert (out / "Release").read_bytes() == b"fixture"
        assert (out / ".apt-run").read_text().strip() == "123"
        assert requests[0] == "bytes=0-0"
        if mode == "ranges":
            assert len(requests) == 9 and None not in requests
        else:
            assert requests[1:] == ([None] if mode == "refuse" else [])
    server.shutdown()
print("OK")
PY
