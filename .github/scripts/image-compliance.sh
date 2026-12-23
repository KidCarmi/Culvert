#!/usr/bin/env bash
# Legal Compliance Gate, artifact level, for the proxy container image.
#
#   image-compliance.sh <image> [evidence-dir]
#
# Reads the image WITHOUT running it and refuses it unless:
#   - both binaries in it link only modules compliance/go-modules.yaml declares;
#   - the notices shipped in /app/licenses cover exactly what those binaries
#     link (the notices of this image, not of some other build);
#   - Culvert's licence and the bundled-data attribution are present;
#   - its operating-system packages are exactly compliance/packages/container.txt.
#
# Run from the repository root. Operator guide: compliance/README.md.
set -euo pipefail

IMAGE="${1:?usage: image-compliance.sh <image> [evidence-dir]}"
OUT="${2:-image-compliance}"
mkdir -p "$OUT"

CID="$(docker create "$IMAGE")"
trap 'docker rm "$CID" >/dev/null' EXIT

docker cp "$CID:/app/culvert" "$OUT/culvert"
docker cp "$CID:/app/deploy/bin/culvert-maint" "$OUT/culvert-maint"
docker cp "$CID:/lib/apk/db/installed" "$OUT/apk-installed.txt"
if ! docker cp "$CID:/app/licenses" "$OUT/licenses"; then
  echo "::error::the image has no /app/licenses directory: the third-party notices do not ship with it"
  exit 1
fi

for f in LICENSE DATA-ATTRIBUTION.txt THIRD_PARTY_NOTICES.culvert.txt THIRD_PARTY_NOTICES.culvert-maint.txt; do
  if [ ! -s "$OUT/licenses/$f" ]; then
    echo "::error::the image is missing /app/licenses/$f"
    exit 1
  fi
done

go run ./cmd/compliancecheck binary "$OUT/culvert" "$OUT/culvert-maint"
go run ./cmd/compliancecheck verify-notices -binary "$OUT/culvert" \
  -notices "$OUT/licenses/THIRD_PARTY_NOTICES.culvert.txt"
go run ./cmd/compliancecheck verify-notices -binary "$OUT/culvert-maint" \
  -notices "$OUT/licenses/THIRD_PARTY_NOTICES.culvert-maint.txt"

# The apk database lists one `P:<name>` line per installed package.
sed -n 's/^P://p' "$OUT/apk-installed.txt" | sort -u > "$OUT/packages.txt"
go run ./cmd/compliancecheck packages \
  -declared compliance/packages/container.txt -actual "$OUT/packages.txt"

# The binaries were only needed for the checks; keep the evidence small.
rm -f "$OUT/culvert" "$OUT/culvert-maint"
echo "image compliance: $IMAGE carries its notices and only declared packages"
