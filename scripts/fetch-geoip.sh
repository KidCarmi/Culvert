#!/bin/sh
# fetch-geoip.sh — downloads the country database bundled in the container
# image (Dockerfile, geoip stage) and records where it came from.
#
#   fetch-geoip.sh <database-out> <provenance-out>
#
# The data is DB-IP's IP to Country Lite (CC BY 4.0), in the MMDB format. The
# output FILE NAME is historical (GeoLite2-Country.mmdb) and is kept because
# deployed configuration refers to it.
#
# GEOIP_REQUIRED decides what a failed download means:
#   1          the build FAILS. Release images set this: an image whose default
#              command points at an empty database makes every country rule
#              stop matching, and that must not ship unnoticed.
#   anything   the build continues with an EMPTY database file and the
#   else       provenance file says so. Local and CI builds stay usable where
#              db-ip.com refuses the builder's address.
#
# The provenance file is copied into /app/licenses/ so the image itself says
# which monthly edition it carries, or that it carries none.
set -u

out="${1:?usage: fetch-geoip.sh <database-out> <provenance-out>}"
prov="${2:?usage: fetch-geoip.sh <database-out> <provenance-out>}"
month="${GEOIP_MONTH:-$(date +%Y-%m)}"
url="https://download.db-ip.com/free/dbip-country-lite-${month}.mmdb.gz"

rm -f "$out"
if wget -qO- "$url" | gzip -d > "$out" 2>/dev/null && [ -s "$out" ]; then
  {
    echo "Bundled country database: IP to Country Lite by DB-IP (https://db-ip.com), CC BY 4.0"
    echo "edition: ${month}"
    echo "source: ${url}"
    echo "bytes: $(wc -c < "$out" | tr -d ' ')"
    echo "sha256: $(sha256sum "$out" | cut -d' ' -f1)"
  } > "$prov"
  exit 0
fi

if [ "${GEOIP_REQUIRED:-0}" = "1" ]; then
  echo "ERROR: GeoIP download failed (${url}) and GEOIP_REQUIRED=1 — refusing to build an image with an empty country database" >&2
  rm -f "$out"
  exit 1
fi

echo "WARN: GeoIP download failed (${url}) — building WITHOUT a country database; country rules will not match until one is supplied" >&2
rm -f "$out"
: > "$out"
{
  echo "Bundled country database: NONE"
  echo "The download of the ${month} edition failed when this image was built (${url})."
  echo "Country rules do not match until a database is supplied; see docs/operator/geoip-database-freshness.md."
} > "$prov"
exit 0
