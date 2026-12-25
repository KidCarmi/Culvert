#!/usr/bin/env bash
# Isolated tests for the third-party notice collector: constructed fixtures,
# no disk image, no guestfish, no Docker. The disk-reading half
# (notices_stage / notices_install) is three guestfish commands and is
# exercised against a real image, not here.
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
TEST_DIR=$(mktemp -d)
trap 'rm -rf -- "$TEST_DIR"' EXIT
NOTICES=(python3 "$HERE/notices.py")
fail() { echo "FAIL: $*" >&2; exit 1; }
TAB=$'\t'

# ── parsers ─────────────────────────────────────────────────────────────────
# apk database: P/V/A/L/o/c fields, paragraphs split by a blank line, an entry
# without P: ignored, output sorted by package.
apk_db() {
  printf 'C:Q1abc=\nP:musl\nV:1.2.5-r21\nA:x86_64\nS:1\nI:2\nT:the musl c library\nU:https://musl.libc.org/\nL:MIT\no:musl\nm:someone\nt:1\nc:1111111111111111111111111111111111111111\nF:lib\nR:ld-musl-x86_64.so.1\nF:usr/share/licenses/musl\nR:COPYRIGHT\n\n'
  printf 'P:busybox\nV:1.37.0-r30\nA:x86_64\nL:GPL-2.0-only\no:busybox\nc:2222222222222222222222222222222222222222\nF:bin\nR:busybox\n\n'
  printf 'V:9.9\nL:orphan paragraph without a package name\n\n'
  printf 'P:busybox-binsh\nV:1.37.0-r30\nA:x86_64\nL:GPL-2.0-only\no:busybox\nc:2222222222222222222222222222222222222222\n\n'
  printf 'P:tzdata-ish\nV:1-r0\nA:x86_64\nL:Public-Domain\no:tzdata-ish\nc:3333333333333333333333333333333333333333\nF:usr/share/zoneinfo\nR:UTC\n\n'
}
got=$(apk_db | "${NOTICES[@]}" apk-db)
want="busybox${TAB}1.37.0-r30${TAB}x86_64${TAB}GPL-2.0-only${TAB}busybox${TAB}2222222222222222222222222222222222222222
busybox-binsh${TAB}1.37.0-r30${TAB}x86_64${TAB}GPL-2.0-only${TAB}busybox${TAB}2222222222222222222222222222222222222222
musl${TAB}1.2.5-r21${TAB}x86_64${TAB}MIT${TAB}musl${TAB}1111111111111111111111111111111111111111
tzdata-ish${TAB}1-r0${TAB}x86_64${TAB}Public-Domain${TAB}tzdata-ish${TAB}3333333333333333333333333333333333333333"
[[ $got == "$want" ]] || fail "apk-db parse: $got"

# CVD header: colon-separated ASCII padded to 512 bytes; the build time holds
# no colon (HH-MM). Anything else is refused, not guessed at.
cvd_header() { printf '%-512s' "ClamAV-VDB:11 Oct 2026 06-26 +0000:28150:355760:90:X:SIGNATUREBYTES:svc.publisher:1791700000"; }
got=$(cvd_header | "${NOTICES[@]}" cvd-header)
[[ $got == "11 Oct 2026 06-26 +0000${TAB}28150${TAB}355760${TAB}90${TAB}svc.publisher" ]] || fail "cvd-header parse: $got"
if printf 'PK\003\004 not a database' | "${NOTICES[@]}" cvd-header >/dev/null 2>&1; then fail "a non-CVD header was accepted"; fi
if printf 'ClamAV-VDB:too:short' | "${NOTICES[@]}" cvd-header >/dev/null 2>&1; then fail "a truncated CVD header was accepted"; fi
if head -c 512 /dev/urandom | "${NOTICES[@]}" cvd-header >/dev/null 2>&1; then fail "random bytes were accepted as a CVD header"; fi

# dpkg status: only `install ok installed` counts.
got=$(printf 'Package: kept\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\nDescription: x\n continuation: not a field\n\nPackage: removed\nStatus: deinstall ok config-files\nArchitecture: amd64\nVersion: 2.0\n\nPackage: half\nStatus: install ok half-configured\nVersion: 3\n' | "${NOTICES[@]}" dpkg-status)
[[ $got == "kept${TAB}1.0${TAB}amd64" ]] || fail "dpkg-status parse: $got"

# ── fixtures for the whole assembly ─────────────────────────────────────────
set -a
# shellcheck source=appliance/build/manifest.env
. "$HERE/manifest.env"
set +a
# make_image <out.tar.gz> <image name> <kind>: a two-layer OCI archive.
make_image() {
  python3 - "$1" "$2" "$3" <<'PY'
import gzip, hashlib, io, json, sys, tarfile
out, name, kind = sys.argv[1:4]
def layer(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for path, data in entries:
            ti = tarfile.TarInfo(path); ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
    return gzip.compress(buf.getvalue(), mtime=0)
def apk(pkgs):
    return "".join("P:%s\nV:1-r0\nA:x86_64\nL:%s\no:%s\nc:%s\n%s\n" % (
        p, lic, p, "ab" * 20, "".join("F:%s\nR:%s\n" % tuple(f.rsplit("/", 1)) for f in files)) for p, lic, files in pkgs).encode()
cvd = ("ClamAV-VDB:11 Oct 2026 06-26 +0000:28150:355760:90:X:SIG:svc.publisher:1791700000").ljust(512).encode() + b"\0" * 100
if kind == "clamav":
    l1 = [("lib/apk/db/installed", apk([("busybox", "GPL-2.0-only", ["bin/busybox"])])),
          ("bin/busybox", b"elf"),
          ("var/lib/clamav/old.cld", cvd), ("var/lib/clamav/gone/x.cvd", cvd), ("tmp/scratch", b"x")]
    l2 = [("lib/apk/db/installed", apk([("busybox", "GPL-2.0-only", ["bin/busybox"]),
                                        ("musl", "MIT", ["lib/ld-musl.so", "usr/share/licenses/musl/COPYRIGHT"]),
                                        ("zonedata", "Public-Domain", ["usr/share/zoneinfo/UTC"]),
                                        ("dual", "BSD-3-Clause OR GPL-2.0-or-later WITH Classpath-exception-2.0", ["usr/lib/libdual.so"]),
                                        ("nolicence", "", ["usr/lib/libnl.so"])])),
          ("lib/ld-musl.so", b"elf"), ("usr/share/licenses/musl/COPYRIGHT", b"musl notice"),
          ("usr/share/zoneinfo/UTC", b"tz"), ("usr/lib/libdual.so", b"elf"), ("usr/lib/libnl.so", b"elf"),
          ("var/lib/clamav/.wh.old.cld", b""), ("var/lib/clamav/gone/.wh..wh..opq", b""), ("tmp/.wh.scratch", b""),
          ("var/lib/clamav/daily.cvd", cvd), ("var/lib/clamav/broken.cvd", b"not a header"),
          ("usr/sbin/clamd", b"elf")]
elif kind == "clean":
    l1 = [("lib/apk/db/installed", apk([("musl", "MIT", ["lib/ld-musl.so", "usr/share/licenses/musl/COPYRIGHT"])])),
          ("lib/ld-musl.so", b"elf"), ("usr/share/licenses/musl/COPYRIGHT", b"musl notice")]
    l2 = [("lib/apk/db/installed", apk([("musl", "MIT", ["lib/ld-musl.so", "usr/share/licenses/musl/COPYRIGHT"]),
                                        ("zonedata", "CC0-1.0", ["usr/share/zoneinfo/UTC"])])),
          ("usr/share/zoneinfo/UTC", b"tz")]
else:  # no apk database at all
    l1 = [("app/server", b"elf")]; l2 = [("app/LICENSE", b"text")]
blobs = {}
def put(data):
    d = hashlib.sha256(data).hexdigest(); blobs[d] = data
    return {"digest": "sha256:" + d, "size": len(data)}
layers = [dict(put(layer(l)), mediaType="application/vnd.oci.image.layer.v1.tar+gzip") for l in (l1, l2)]
cfg = dict(put(json.dumps({"os": "linux", "architecture": "amd64", "n": name}).encode()), mediaType="application/vnd.oci.image.config.v1+json")
man = dict(put(json.dumps({"schemaVersion": 2, "config": cfg, "layers": layers}).encode()),
           mediaType="application/vnd.oci.image.manifest.v1+json", platform={"os": "linux", "architecture": "amd64"})
# An attestation manifest beside it, as BuildKit writes: must be skipped.
att = dict(put(json.dumps({"schemaVersion": 2, "config": cfg, "layers": []}).encode()),
           mediaType="application/vnd.oci.image.manifest.v1+json", platform={"os": "unknown", "architecture": "unknown"})
idx = dict(put(json.dumps({"schemaVersion": 2, "manifests": [man, att]}).encode()),
           mediaType="application/vnd.oci.image.index.v1+json", annotations={"io.containerd.image.name": name})
with tarfile.open(out, "w:gz") as tf:
    def add(path, data):
        ti = tarfile.TarInfo(path); ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
    add("index.json", json.dumps({"schemaVersion": 2, "manifests": [idx]}).encode())
    add("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
    for d, data in blobs.items():
        add("blobs/sha256/" + d, data)
print(idx["digest"], man["digest"])
PY
}

# make_stage <dir> <kind>: what notices_stage would copy out of a disk.
make_stage() {
  local stage="$1" kind="$2" doc="$1.doc"
  mkdir -p "$stage/common-licenses" "$stage/images" "$doc"
  printf 'APACHE-2.0 FIXTURE TEXT\n' > "$stage/common-licenses/Apache-2.0"
  printf 'GPL-2 FIXTURE TEXT\n' > "$stage/common-licenses/GPL-2"
  printf 'BSD FIXTURE TEXT (must never be used as a stand-in)\n' > "$stage/common-licenses/BSD"
  {
    printf 'Package: base-files\nStatus: install ok installed\nArchitecture: amd64\nVersion: 13\n\n'
    printf 'Package: libfoo1\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.0-1\n\n'
    if [[ $kind == gaps ]]; then
      printf 'Package: docker-ce\nStatus: install ok installed\nArchitecture: amd64\nVersion: %s\n\n' "$DOCKER_CE_VERSION"
      printf 'Package: docker-ce-cli\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5:0.0.1-other\n\n'
      printf 'Package: mystery\nStatus: install ok installed\nArchitecture: all\nVersion: 0.1\n\n'
      printf 'Package: emptycopyright\nStatus: install ok installed\nArchitecture: all\nVersion: 0.2\n\n'
      printf 'Package: dangling\nStatus: install ok installed\nArchitecture: all\nVersion: 0.3\n\n'
      printf 'Package: purged-earlier\nStatus: deinstall ok config-files\nArchitecture: all\nVersion: 9\n\n'
    fi
  } > "$stage/dpkg-status"
  mkdir -p "$doc/usr/share/doc/base-files" "$doc/usr/share/doc/libfoo-common" "$doc/usr/share/doc/docker-ce" \
    "$doc/usr/share/doc/emptycopyright" "$doc/usr/share/doc/dangling"
  echo "base-files copyright" > "$doc/usr/share/doc/base-files/copyright"
  echo "libfoo copyright" > "$doc/usr/share/doc/libfoo-common/copyright"
  ln -s libfoo-common "$doc/usr/share/doc/libfoo1"            # doc dir shared with a dependency
  echo "readme only" > "$doc/usr/share/doc/docker-ce/README.md"
  : > "$doc/usr/share/doc/emptycopyright/copyright"           # present but empty: not a notice
  ln -s /nonexistent/copyright "$doc/usr/share/doc/dangling/copyright"
  # guestfish tar-out archives the directory's CONTENTS (./base-files/…).
  tar -C "$doc/usr/share/doc" -czf "$stage/usr-share-doc.tar.gz" .
}

# ── a build with gaps of every kind, and no source offer ────────────────────
make_stage "$TEST_DIR/stage" gaps
read -r clam_index clam_manifest < <(make_image "$TEST_DIR/stage/images/clamav.tar.gz" "docker.io/culvert/clamav:test" clamav)
make_image "$TEST_DIR/stage/images/bare.tar.gz" "example/bare:1" bare >/dev/null
"$HERE/collect-notices.sh" --staged "$TEST_DIR/stage" --summary "$TEST_DIR/summary.json" \
  --tarball "$TEST_DIR/a.tar.gz" "$TEST_DIR/out" >/dev/null
O="$TEST_DIR/out"

want="package${TAB}version${TAB}architecture${TAB}copyright_file${TAB}covered_by
base-files${TAB}13${TAB}amd64${TAB}present${TAB}-
dangling${TAB}0.3${TAB}all${TAB}absent${TAB}-
docker-ce${TAB}${DOCKER_CE_VERSION}${TAB}amd64${TAB}absent${TAB}packages/docker-ce/
docker-ce-cli${TAB}5:0.0.1-other${TAB}amd64${TAB}absent${TAB}-
emptycopyright${TAB}0.2${TAB}all${TAB}absent${TAB}-
libfoo1${TAB}2.0-1${TAB}amd64${TAB}present${TAB}-
mystery${TAB}0.1${TAB}all${TAB}absent${TAB}-"
[[ $(cat "$O/guest-packages.tsv") == "$want" ]] || fail "guest-packages.tsv: $(cat "$O/guest-packages.tsv")"

# The covered Docker package gets the committed NOTICE and the GUEST's licence
# text, byte for byte; the one whose version does not match gets nothing.
cmp "$HERE/../notices/docker-ce/NOTICE" "$O/packages/docker-ce/NOTICE"
cmp "$TEST_DIR/stage/common-licenses/Apache-2.0" "$O/packages/docker-ce/LICENSE"
[[ ! -e $O/packages/docker-ce-cli ]] || fail "a NOTICE for another version was used"
[[ $(wc -l < "$O/packages/SOURCES.tsv") == 2 ]] || fail "SOURCES.tsv must list only the notices actually used"
grep -q "^docker-ce${TAB}.*${TAB}docker-v29\.9\.0${TAB}" "$O/packages/SOURCES.tsv" || fail "SOURCES.tsv lost the upstream tag"

# Image inventory: the LAST layer's apk database, whiteouts applied.
want="package${TAB}version${TAB}arch${TAB}licence${TAB}origin${TAB}aports_commit${TAB}notice_files_in_image${TAB}licence_texts_included
busybox${TAB}1-r0${TAB}x86_64${TAB}GPL-2.0-only${TAB}busybox${TAB}abababababababababababababababababababab${TAB}0${TAB}licenses/GPL-2
dual${TAB}1-r0${TAB}x86_64${TAB}BSD-3-Clause OR GPL-2.0-or-later WITH Classpath-exception-2.0${TAB}dual${TAB}abababababababababababababababababababab${TAB}0${TAB}licenses/GPL-2
musl${TAB}1-r0${TAB}x86_64${TAB}MIT${TAB}musl${TAB}abababababababababababababababababababab${TAB}1${TAB}-
nolicence${TAB}1-r0${TAB}x86_64${TAB}-${TAB}nolicence${TAB}abababababababababababababababababababab${TAB}0${TAB}-
zonedata${TAB}1-r0${TAB}x86_64${TAB}Public-Domain${TAB}zonedata${TAB}abababababababababababababababababababab${TAB}0${TAB}-"
[[ $(cat "$O/image-clamav-apk.tsv") == "$want" ]] || fail "image-clamav-apk.tsv: $(cat "$O/image-clamav-apk.tsv")"
grep -q "^clamav${TAB}clamav.tar.gz${TAB}[0-9a-f]\{64\}${TAB}docker.io/culvert/clamav:test${TAB}${clam_index}${TAB}${clam_manifest}${TAB}5${TAB}2${TAB}3\$" "$O/images.tsv" \
  || fail "images.tsv: $(cat "$O/images.tsv")"
grep -q "^bare${TAB}.*${TAB}0${TAB}0${TAB}2\$" "$O/images.tsv" || fail "images.tsv (bare): $(cat "$O/images.tsv")"
# Signature databases: the whited-out .cld and the opaque directory's .cvd are
# gone; a file that is not a CVD is listed with its size and no invented fields.
want="image${TAB}path${TAB}size_bytes${TAB}build_time${TAB}version${TAB}signatures${TAB}functionality_level${TAB}builder
clamav${TAB}var/lib/clamav/broken.cvd${TAB}12${TAB}-${TAB}-${TAB}-${TAB}-${TAB}-
clamav${TAB}var/lib/clamav/daily.cvd${TAB}612${TAB}11 Oct 2026 06-26 +0000${TAB}28150${TAB}355760${TAB}90${TAB}svc.publisher"
[[ $(cat "$O/clamav-signatures.tsv") == "$want" ]] || fail "clamav-signatures.tsv: $(cat "$O/clamav-signatures.tsv")"
[[ $(tail -n +2 "$O/image-clamav-unpackaged-files.tsv" | cut -f1 | tr '\n' ' ') == "usr/sbin/clamd var/lib/clamav/broken.cvd var/lib/clamav/daily.cvd " ]] \
  || fail "unpackaged files: $(cat "$O/image-clamav-unpackaged-files.tsv")"
[[ $(tail -n +2 "$O/image-bare-licence-files.tsv") == "app/LICENSE${TAB}4${TAB}-" ]] || fail "licence files (bare)"
cmp "$TEST_DIR/stage/common-licenses/GPL-2" "$O/licenses/GPL-2"
[[ $(find "$O/licenses" -type f -printf '%f\n' | sort | tr '\n' ' ') == "Apache-2.0 GPL-2 " ]] || fail "licenses/ holds texts nothing referred to"

# Gap computation: exactly these, and nothing for the packages that are
# covered (musl carries its notice; zonedata asks for none).
cut -f1,2 "$O/GAPS.txt" > "$TEST_DIR/gaps.got"
cat > "$TEST_DIR/gaps.want" <<EOF
guest-dpkg${TAB}dangling
guest-dpkg${TAB}docker-ce
guest-dpkg${TAB}docker-ce-cli
guest-dpkg${TAB}emptycopyright
guest-dpkg${TAB}mystery
image-bare${TAB}-
image-bare${TAB}unpackaged-content
image-clamav${TAB}busybox
image-clamav${TAB}dual
image-clamav${TAB}nolicence
image-clamav${TAB}signature-databases
image-clamav${TAB}unpackaged-content
source-offer${TAB}-
EOF
diff -u "$TEST_DIR/gaps.want" "$TEST_DIR/gaps.got" || fail "GAPS.txt subjects differ"
grep -q "^guest-dpkg${TAB}docker-ce-cli${TAB}.*committed NOTICE is for ${DOCKER_CE_CLI_VERSION}, the guest has 5:0.0.1-other" "$O/GAPS.txt" || fail "version-mismatch gap reason"
grep -q "^guest-dpkg${TAB}docker-ce${TAB}.*third-party code built into the package's binaries are not established" "$O/GAPS.txt" || fail "covered package still owes its built-in notices"
grep -q "^image-bare${TAB}-${TAB}no apk database" "$O/GAPS.txt" || fail "an image without an apk database must be a gap"
grep -q "^image-bare${TAB}unpackaged-content${TAB}.*licence-like files among them: app/LICENSE" "$O/GAPS.txt" || fail "unpackaged gap must name licence-like files"

# No source offer: said plainly in the README and the summary; never invented.
grep -q 'NO SOURCE OFFER IS INCLUDED' "$O/README" || fail "README does not say that no source offer is included"
grep -q '^  NOT cleared for external distribution\.$' "$O/README" || fail "README does not say the artifact is not cleared"
[[ ! -e $O/SOURCE-OFFER ]] || fail "a source offer appeared without --source-offer"
python3 - "$TEST_DIR/summary.json" <<'PY' || fail "summary.json (no offer)"
import json, sys
s = json.load(open(sys.argv[1]))
assert s["gap_count"] == 13, s
assert s["source_offer"] == {"included": False, "sha256": None}, s
assert s["external_distribution"].startswith("NOT cleared for external distribution: no source offer"), s
assert s["guest_packages"] == 7 and s["guest_packages_without_copyright"] == 5, s
assert s["images"]["clamav"] == {"apk_packages": 5, "signature_databases": 2, "unpackaged_files": 3}, s
PY

# The archive is deterministic and root-owned whatever the build user is.
"$HERE/collect-notices.sh" --staged "$TEST_DIR/stage" --tarball "$TEST_DIR/b.tar.gz" "$TEST_DIR/out2" >/dev/null
cmp "$TEST_DIR/a.tar.gz" "$TEST_DIR/b.tar.gz" || fail "two collections of one input packed different archives"
if tar -tzvf "$TEST_DIR/a.tar.gz" | awk '$2 != "0/0" { bad = 1 } END { exit !bad }'; then fail "archive members are not root-owned"; fi
tar -tzf "$TEST_DIR/a.tar.gz" | grep -qx './GAPS.txt' || fail "archive lacks ./GAPS.txt"
# A non-empty output directory is refused rather than merged into.
if "$HERE/collect-notices.sh" --staged "$TEST_DIR/stage" "$TEST_DIR/out" >/dev/null 2>&1; then fail "a non-empty output directory was accepted"; fi

# ── with a source offer: copied unchanged, its gap closed, still not "cleared" ─
printf 'OWNER-SUPPLIED OFFER FIXTURE\n' > "$TEST_DIR/offer.txt"
"$HERE/collect-notices.sh" --staged "$TEST_DIR/stage" --source-offer "$TEST_DIR/offer.txt" \
  --summary "$TEST_DIR/summary-offer.json" "$TEST_DIR/out-offer" >/dev/null
cmp "$TEST_DIR/offer.txt" "$TEST_DIR/out-offer/SOURCE-OFFER"
if grep -q '^source-offer' "$TEST_DIR/out-offer/GAPS.txt"; then fail "source-offer gap listed although an offer was supplied"; fi
if grep -q 'NO SOURCE OFFER' "$TEST_DIR/out-offer/README"; then fail "README denies an offer that is included"; fi
grep -q 'does not check its wording' "$TEST_DIR/out-offer/README" || fail "README must say the offer is not reviewed"
grep -q '"external_distribution": "NOT cleared for external distribution: a builder-supplied source offer is included .* 12 open item' "$TEST_DIR/summary-offer.json" \
  || fail "open gaps must keep the artifact not cleared: $(cat "$TEST_DIR/summary-offer.json")"
for bad in "$TEST_DIR/absent.txt" "$TEST_DIR"; do
  if "$HERE/collect-notices.sh" --staged "$TEST_DIR/stage" --source-offer "$bad" "$TEST_DIR/out-bad" >/dev/null 2>&1; then fail "--source-offer $bad was accepted"; fi
done
: > "$TEST_DIR/empty.txt"
if "$HERE/collect-notices.sh" --staged "$TEST_DIR/stage" --source-offer "$TEST_DIR/empty.txt" "$TEST_DIR/out-bad" >/dev/null 2>&1; then fail "an empty source offer was accepted"; fi

# ── nothing missing: GAPS.txt is EMPTY, and only then ───────────────────────
make_stage "$TEST_DIR/clean" clean
make_image "$TEST_DIR/clean/images/app.tar.gz" "example/app:1" clean >/dev/null
"$HERE/collect-notices.sh" --staged "$TEST_DIR/clean" --source-offer "$TEST_DIR/offer.txt" \
  --summary "$TEST_DIR/summary-clean.json" "$TEST_DIR/out-clean" >/dev/null
[[ -f $TEST_DIR/out-clean/GAPS.txt && ! -s $TEST_DIR/out-clean/GAPS.txt ]] || fail "GAPS.txt not empty for a fully covered input: $(cat "$TEST_DIR/out-clean/GAPS.txt")"
grep -q '"gap_count": 0' "$TEST_DIR/summary-clean.json" || fail "gap_count for a fully covered input"
if grep -q 'NOT cleared' "$TEST_DIR/summary-clean.json"; then fail "fully covered input reported as not cleared"; fi
grep -q "clearance is the owner's decision" "$TEST_DIR/summary-clean.json" || fail "the build must never declare an artifact cleared"
# The same input without the offer has exactly one gap.
"$HERE/collect-notices.sh" --staged "$TEST_DIR/clean" "$TEST_DIR/out-clean2" >/dev/null
[[ $(cut -f1 "$TEST_DIR/out-clean2/GAPS.txt") == source-offer ]] || fail "missing offer must be the only gap: $(cat "$TEST_DIR/out-clean2/GAPS.txt")"

# A damaged archive stops the collection; it is not skipped into a short list.
make_stage "$TEST_DIR/damaged" clean
printf 'not a tar' | gzip > "$TEST_DIR/damaged/images/app.tar.gz"
if "$HERE/collect-notices.sh" --staged "$TEST_DIR/damaged" "$TEST_DIR/out-damaged" >/dev/null 2>&1; then fail "a damaged image archive was accepted"; fi

# ── committed upstream NOTICE files match the pins and their recorded hashes ─
SOURCES="$HERE/../notices/SOURCES.tsv"
while IFS=$'\t' read -r pkg deb licence repo tag commit url file sha; do
  case "$pkg" in
    docker-ce) pin="$DOCKER_CE_VERSION" ;;
    docker-ce-cli) pin="$DOCKER_CE_CLI_VERSION" ;;
    docker-compose-plugin) pin="$DOCKER_COMPOSE_PLUGIN_VERSION" ;;
    *) fail "SOURCES.tsv names $pkg, which this test has no pin for" ;;
  esac
  [[ $deb == "$pin" ]] || fail "SOURCES.tsv: $pkg NOTICE is for $deb, manifest.env pins $pin — fetch the NOTICE for the new version"
  upstream="${pin#*:}"; upstream="${upstream%%-*}"
  [[ $tag == "v$upstream" || $tag == "docker-v$upstream" ]] || fail "SOURCES.tsv: $pkg tag $tag is not upstream version $upstream"
  [[ $url == "https://raw.githubusercontent.com/${repo#https://github.com/}/$tag/NOTICE" ]] || fail "SOURCES.tsv: $pkg URL does not name its repository and tag"
  [[ $commit =~ ^[0-9a-f]{40}$ && $licence == Apache-2.0 ]] || fail "SOURCES.tsv: $pkg commit/licence"
  [[ $(sha256sum "$HERE/../notices/$file" | cut -d' ' -f1) == "$sha" ]] || fail "SOURCES.tsv: $file does not match its recorded SHA-256"
done < <(grep -v '^#' "$SOURCES" | tail -n +2)
[[ $(grep -vc '^#' "$SOURCES") == 4 ]] || fail "SOURCES.tsv: expected a header and three packages"

# ── the build: notices are added, nothing else about the default path moves ──
B="$HERE/build-ova.sh"
line() { grep -nF -- "$2" "$1" | head -1 | cut -d: -f1; }
prepared=$(line "$B" 'log "prepare-guest.sh completed in the guest at $PREP_DONE"')
collect=$(line "$B" 'notices_collect "$DISK" "$NOTICES_DIR/notices" "$SOURCE_OFFER"')
install=$(line "$B" 'notices_install "$DISK" "$NOTICES_TAR"')
checks=$(line "$B" 'log "verifying guest contents"')
vmdk=$(line "$B" 'qemu-img convert -p -f qcow2 -O vmdk')
[[ -n $prepared && -n $collect && -n $install && -n $checks && -n $vmdk ]] || fail "build-ova.sh lost a notices step"
((prepared < collect && collect < install && install < checks && checks < vmdk)) \
  || fail "notices must be collected after guest preparation and installed before the guest checks and the VMDK"
# The OVA archive still holds exactly the descriptor, the disk and the manifest.
grep -qF -- '"$(basename "$OVF")" "$(basename "$VMDK")" "$(basename "$MF")" )' "$B" || fail "the OVA member list changed"
[[ $(grep -c -- '-cf "\$OVA"' "$B") == 1 ]] || fail "the OVA is packed more than once"
if grep -n 'NOTICES' "$B" | grep -q 'OVADIR'; then fail "notices must not be placed in the OVA directory"; fi
# The source offer is optional and the default is none.
grep -q '^SOURCE_OFFER=""$' "$B" || fail "--source-offer must default to none"
if grep -q 'die .*source offer is required' "$B"; then fail "the default build must not fail for lack of a source offer"; fi
# OVF: one file reference, one disk; only the annotation gained a sentence.
T="$HERE/culvert-appliance.ovf.tmpl"
[[ $(grep -c '<File ' "$T") == 1 && $(grep -c '<Disk ' "$T") == 1 ]] || fail "the OVF references or disks changed"
grep -q 'Third-party licence notices are in the guest at /usr/share/doc/culvert-appliance/third-party/\.</Annotation>' "$T" || fail "the OVF annotation does not point at the notices"
[[ $(grep -o 'NOTICES_GUEST_PATH=[^ ]*' "$HERE/collect-notices.sh" | head -1) == NOTICES_GUEST_PATH=/usr/share/doc/culvert-appliance/third-party ]] || fail "guest notices path"
echo 'PASS: apk/CVD/dpkg parsers, gap computation, source-offer handling, deterministic archive, pinned NOTICE sources, build wiring'
