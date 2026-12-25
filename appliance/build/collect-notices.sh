#!/usr/bin/env bash
# collect-notices.sh — third-party notice inventory of a built appliance disk.
#
#   appliance/build/collect-notices.sh [--source-offer FILE] [--tarball FILE]
#                                      [--summary FILE] <disk-image> <out-dir>
#   appliance/build/collect-notices.sh --staged DIR [same options] <out-dir>
#
# Reads the FINISHED disk (read-only, guestfish) and writes <out-dir>:
#   README                  what this is, source-offer status, how gaps are computed
#   GAPS.txt                every notice that could not be established (empty = none)
#   guest-packages.tsv      each dpkg package and whether its copyright file is present
#   packages/<name>/        LICENSE + upstream NOTICE for packages without one
#   images.tsv              the baked image archives and their digests
#   image-<name>-apk.tsv    the Alpine packages of each baked image (licence, origin, commit)
#   clamav-signatures.tsv   every .cvd/.cld baked into an image archive
#   licenses/               texts copied from the guest's /usr/share/common-licenses
#   SOURCE-OFFER            only with --source-offer: the file, unchanged
#
# The build wires this in after guest preparation (build-ova.sh): the directory
# is installed in the guest at /usr/share/doc/culvert-appliance/third-party/
# and published beside the OVA as third-party-notices.tar.gz.
#
# --source-offer is the ONLY way an offer gets in: its wording is a commitment
# of whoever distributes the image, so nothing here writes one. Without it the
# README and the summary say that the artifact is not cleared for distribution.
# --staged DIR skips the disk and assembles from an already extracted staging
# directory (see notices.py); the unit tests use it.
#
# Also sourced by build-ova.sh for notices_collect / notices_pack /
# notices_install. Requires: guestfish, python3, tar, gzip.
set -euo pipefail

NOTICES_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NOTICES_GUEST_PATH=/usr/share/doc/culvert-appliance/third-party

# notices_stage <disk-image> <stage-dir>
#   One read-only guestfish session: the dpkg status, the package doc tree, the
#   common licence texts and the baked image archives, copied out of the disk.
notices_stage() {
  local disk="$1" stage="$2"
  mkdir -p "$stage"
  LIBGUESTFS_BACKEND="${LIBGUESTFS_BACKEND:-direct}" guestfish --ro -a "$disk" -i <<GF
download /var/lib/dpkg/status "$stage/dpkg-status"
tar-out /usr/share/doc "$stage/usr-share-doc.tar.gz" compress:gzip
copy-out /usr/share/common-licenses "$stage"
copy-out /var/lib/culvert-appliance/images "$stage"
GF
}

# notices_collect <disk-image> <out-dir> [source-offer-file] [summary-json]
#   The staging copy (the image archives, ~200 MB) goes under
#   NOTICES_STAGE_PARENT when set, else TMPDIR, and is removed afterwards.
notices_collect() {
  local disk="$1" out="$2" offer="${3:-}" summary="${4:-}" stage rc=0
  stage="$(mktemp -d "${NOTICES_STAGE_PARENT:-${TMPDIR:-/tmp}}/culvert-notices.XXXXXX")"
  notices_stage "$disk" "$stage" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    notices_assemble "$stage" "$out" "$offer" "$summary" || rc=$?
  fi
  rm -rf -- "$stage"
  return "$rc"
}

# notices_assemble <stage-dir> <out-dir> [source-offer-file] [summary-json]
notices_assemble() {
  local stage="$1" out="$2" offer="${3:-}" summary="${4:-}"
  python3 "$NOTICES_HERE/notices.py" assemble --stage "$stage" --out "$out" \
    --sources "$NOTICES_HERE/../notices/SOURCES.tsv" \
    ${offer:+--source-offer "$offer"} ${summary:+--summary "$summary"}
}

# notices_pack <notices-dir> <out.tar.gz>
#   Deterministic for identical content: sorted names, root-owned, fixed mtime
#   (SOURCE_DATE_EPOCH, default 0), files 0644 and directories 0755.
notices_pack() {
  local dir="$1" out="$2"
  tar --sort=name --format=ustar --owner=0 --group=0 --numeric-owner \
    --mtime="@${SOURCE_DATE_EPOCH:-0}" --mode='u=rwX,go=rX' -C "$dir" -cf - . | gzip -n > "$out"
}

# notices_install <disk-image> <notices.tar.gz>
#   Unpacks the archive at NOTICES_GUEST_PATH in the disk and reads GAPS.txt
#   and README back to prove the guest carries the same bytes.
notices_install() {
  local disk="$1" tarball="$2" check f
  LIBGUESTFS_BACKEND="${LIBGUESTFS_BACKEND:-direct}" guestfish -a "$disk" -i <<GF || return 1
mkdir-p $NOTICES_GUEST_PATH
tar-in "$tarball" $NOTICES_GUEST_PATH compress:gzip
GF
  check="$(mktemp -d "${TMPDIR:-/tmp}/culvert-notices-check.XXXXXX")"
  LIBGUESTFS_BACKEND="${LIBGUESTFS_BACKEND:-direct}" guestfish --ro -a "$disk" -i <<GF || { rm -rf -- "$check"; return 1; }
download $NOTICES_GUEST_PATH/GAPS.txt "$check/GAPS.txt"
download $NOTICES_GUEST_PATH/README "$check/README"
GF
  for f in GAPS.txt README; do
    if ! tar -xzOf "$tarball" "./$f" | cmp -s - "$check/$f"; then
      echo "notices_install: $NOTICES_GUEST_PATH/$f in the guest differs from the archive" >&2
      rm -rf -- "$check"
      return 1
    fi
  done
  rm -rf -- "$check"
}

notices_main() {
  local offer="" tarball="" summary="" staged=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --source-offer) offer="$2"; shift 2 ;;
      --tarball) tarball="$2"; shift 2 ;;
      --summary) summary="$2"; shift 2 ;;
      --staged) staged="$2"; shift 2 ;;
      -h|--help) sed -n '2,31p' "${BASH_SOURCE[0]}"; return 0 ;;
      --) shift; break ;;
      -*) echo "unknown argument: $1" >&2; return 2 ;;
      *) break ;;
    esac
  done
  if [[ -n "$offer" && ! ( -f "$offer" && -s "$offer" ) ]]; then
    echo "--source-offer: $offer is not a non-empty regular file" >&2; return 2
  fi
  if [[ -n "$staged" ]]; then
    [[ $# -eq 1 ]] || { echo "usage: collect-notices.sh --staged DIR [options] <out-dir>" >&2; return 2; }
    notices_assemble "$staged" "$1" "$offer" "$summary"
    set -- "" "$1"
  else
    [[ $# -eq 2 ]] || { echo "usage: collect-notices.sh [options] <disk-image> <out-dir>" >&2; return 2; }
    [[ -f "$1" ]] || { echo "no disk image: $1" >&2; return 2; }
    notices_collect "$1" "$2" "$offer" "$summary"
  fi
  if [[ -n "$tarball" ]]; then notices_pack "$2" "$tarball"; fi
  printf 'notices: %s (%s open item(s) in GAPS.txt)\n' "$2" "$(wc -l < "$2/GAPS.txt" | tr -d ' ')"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  notices_main "$@"
fi
