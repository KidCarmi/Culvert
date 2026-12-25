#!/usr/bin/env bash
# Legal Compliance Gate, artifact level, for the proxy container image.
#
#   image-compliance.sh <image> [evidence-dir]
#
# Reads the image WITHOUT running it and refuses it unless:
#   - both binaries in it link only modules compliance/go-modules.yaml declares;
#   - the notices shipped in /app/licenses cover exactly what those binaries
#     link (the notices of this image, not of some other build);
#   - Culvert's licence, the bundled-data attribution and the GPL-2.0 text are
#     present, and the record of its Alpine packages (version, licence, source
#     commit) matches the packages actually installed in it;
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

for f in LICENSE DATA-ATTRIBUTION.txt GPL-2.0-only.txt ALPINE-PACKAGES.txt \
  THIRD_PARTY_NOTICES.culvert.txt THIRD_PARTY_NOTICES.culvert-maint.txt; do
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

# The package-and-source record shipped in the image must be the record of
# THIS image: regenerate it from the package database just read and compare.
# A record copied in from elsewhere, or written before `apk upgrade`, differs.
sh scripts/apk-source-inventory.sh "$OUT/apk-installed.txt" "$OUT/alpine-packages.expected.txt"
if ! diff -u "$OUT/alpine-packages.expected.txt" "$OUT/licenses/ALPINE-PACKAGES.txt"; then
  echo "::error::/app/licenses/ALPINE-PACKAGES.txt does not describe the packages installed in this image"
  exit 1
fi

# The binaries were only needed for the checks; keep the evidence small.
rm -f "$OUT/culvert" "$OUT/culvert-maint"
echo "image compliance: $IMAGE carries its notices and only declared packages"
