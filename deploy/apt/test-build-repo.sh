#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

# Check the actual repository before signing it.
cd -- "${1:?Usage: test-build-repo.sh <out-dir>}"
gzip -dc Packages.gz | cmp - Packages
for index in Packages Packages.gz; do
    hash=$(sha256sum "$index")
    awk -v name="$index" -v hash="${hash%% *}" -v size="$(stat -c %s "$index")" '
        /^[^[:space:]]/ { sha256 = ($0 == "SHA256:") }
        sha256 && $3 == name {
            if (NF != 3 || $1 != hash || $2 != size) exit 1
            matches++
        }
        END { if (matches != 1) exit 1 }
    ' Release
done
start=$(date -d "$(sed -n 's/^Date: //p' Release)" +%s)
end=$(date -d "$(sed -n 's/^Valid-Until: //p' Release)" +%s)
(( end - start == 30 * 86400 ))
echo "Verified both package indexes and 30-day validity"
