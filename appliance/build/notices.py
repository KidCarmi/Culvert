#!/usr/bin/env python3
"""notices.py — third-party notice inventory for the appliance (host side).

Driven by collect-notices.sh, which reads the inputs out of the built disk
with guestfish (read-only) into a staging directory:

    <stage>/dpkg-status             the guest's /var/lib/dpkg/status
    <stage>/usr-share-doc.tar.gz    the guest's /usr/share/doc
    <stage>/common-licenses/        the guest's /usr/share/common-licenses
    <stage>/images/*.tar.gz         the baked `docker save` archives

`assemble` turns that into the notices directory. Nothing here invents text:
licence texts are copied byte for byte from the guest's common-licenses, and
upstream NOTICE files come from appliance/notices (committed, with their
source URL, tag and SHA-256). Whatever cannot be established is written to
GAPS.txt; an empty GAPS.txt means every rule below found what it looked for.

The single-purpose subcommands (apk-db, cvd-header, dpkg-status) expose the
parsers for the unit tests in collect-notices_test.sh.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tarfile

GUEST_NOTICES_PATH = "/usr/share/doc/culvert-appliance/third-party"

# SPDX identifier -> file name under the guest's /usr/share/common-licenses.
# Only identifiers whose canonical text is exactly that file; "BSD" there is a
# specific 3-clause text with its own copyright holder and is NOT a stand-in
# for the BSD family, and MIT/ISC/BSD texts are per-package (they carry the
# package's copyright line), so none of those map.
COMMON_LICENSES = {
    "Apache-2.0": "Apache-2.0",
    "GPL-1.0-only": "GPL-1", "GPL-1.0-or-later": "GPL-1",
    "GPL-2.0-only": "GPL-2", "GPL-2.0-or-later": "GPL-2",
    "GPL-3.0-only": "GPL-3", "GPL-3.0-or-later": "GPL-3",
    "LGPL-2.0-only": "LGPL-2", "LGPL-2.0-or-later": "LGPL-2",
    "LGPL-2.1-only": "LGPL-2.1", "LGPL-2.1-or-later": "LGPL-2.1",
    "LGPL-3.0-only": "LGPL-3", "LGPL-3.0-or-later": "LGPL-3",
    "MPL-1.1": "MPL-1.1", "MPL-2.0": "MPL-2.0",
    "CC0-1.0": "CC0-1.0",
}

# Licence identifiers that ask for no notice to accompany a copy. A package
# whose whole expression is made of these is not reported as a gap when the
# image carries no notice file for it. Everything else is.
NO_NOTICE_NEEDED = {"CC0-1.0", "0BSD", "Unlicense", "Public-Domain", "public-domain", "blessing"}

# Identifiers under which source must be offered or accompany the binary.
COPYLEFT = re.compile(r"^(A?GPL|LGPL|MPL|EPL|CDDL|EUPL)-")

LICENCE_FILE = re.compile(
    r"^(LICEN[SC]E|COPYING|COPYRIGHT|NOTICE|PATENTS|THIRD[-_ ]?PARTY)([-._ ].*)?$", re.I)

INDEX_TYPES = {"application/vnd.oci.image.index.v1+json",
               "application/vnd.docker.distribution.manifest.list.v2+json"}

APK_DB_PATHS = ("lib/apk/db/installed", "usr/lib/apk/db/installed")
# apk's own bookkeeping and files every container runtime or image build
# rewrites; not "content somebody licensed".
UNPACKAGED_IGNORE = re.compile(r"^(usr/)?lib/apk/db/|^etc/apk/world$|^var/cache/apk/")


def die(msg):
    sys.exit("notices: " + msg)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def licence_ids(expr):
    """The licence identifiers in an SPDX-ish expression (operators dropped)."""
    out = []
    skip_next = False
    for tok in re.split(r"[\s()]+", expr or ""):
        if not tok:
            continue
        if skip_next:  # the exception name after WITH is not a licence
            skip_next = False
            continue
        if tok.upper() in ("AND", "OR"):
            continue
        if tok.upper() == "WITH":
            skip_next = True
            continue
        out.append(tok)
    return out


# ── dpkg ────────────────────────────────────────────────────────────────────
def parse_dpkg_status(text):
    """[(package, version, architecture)] for packages in state `installed`."""
    out = []
    for para in re.split(r"\n\s*\n", text):
        f = {}
        for line in para.split("\n"):
            if line[:1] in (" ", "\t") or ":" not in line:
                continue
            k, v = line.split(":", 1)
            f[k] = v.strip()
        if "Package" not in f:
            continue
        if f.get("Status", "").split()[-1:] != ["installed"]:
            continue
        out.append((f["Package"], f.get("Version", ""), f.get("Architecture", "")))
    return sorted(set(out))


def doc_tree_copyrights(doc_tar):
    """Package names whose /usr/share/doc/<pkg>/copyright resolves to a
    non-empty regular file, following symlinks that stay inside the tree."""
    entries = {}
    with tarfile.open(doc_tar, "r:*") as tf:
        for m in tf:
            name = m.name
            while name.startswith("./"):
                name = name[2:]
            name = name.strip("/")
            if name in ("", "."):
                continue
            if m.issym():
                entries[name] = ("l", m.linkname)
            elif m.isdir():
                entries[name] = ("d", None)
            elif m.isreg() or m.islnk():
                entries[name] = ("f", m.size)

    root = "usr/share/doc"

    def resolve(path, depth=0):
        """path is relative to /usr/share/doc; returns the entry or None."""
        if depth > 16:
            return None
        parts = [p for p in path.split("/") if p]
        cur = []
        for i, part in enumerate(parts):
            if part == ".":
                continue
            if part == "..":
                if not cur:
                    return None  # leaves the tree
                cur.pop()
                continue
            cur.append(part)
            e = entries.get("/".join(cur))
            if e is None:
                return None
            if e[0] == "l":
                target = e[1]
                if target.startswith("/"):
                    if not target.startswith("/" + root + "/"):
                        return None
                    base = target[len(root) + 2:]
                else:
                    base = "/".join(cur[:-1] + [target])
                rest = "/".join(parts[i + 1:])
                return resolve(base + ("/" + rest if rest else ""), depth + 1)
        return entries.get("/".join(cur))

    have = set()
    for name in entries:
        if "/" in name:
            continue
        e = resolve(name + "/copyright")
        if e and e[0] == "f" and e[1] > 0:
            have.add(name)
    return have


# ── apk ─────────────────────────────────────────────────────────────────────
def parse_apk_db(text):
    """Parse lib/apk/db/installed. Returns a list of dicts with the keys
    package, version, arch, licence, origin, commit, url and files (the paths
    the package owns, relative to /)."""
    out = []
    for para in text.split("\n\n"):
        f = {}
        files = []
        cur_dir = ""
        for line in para.split("\n"):
            if len(line) < 2 or line[1] != ":":
                continue
            k, v = line[0], line[2:]
            if k == "F":
                cur_dir = v
            elif k == "R":
                files.append((cur_dir + "/" + v) if cur_dir else v)
            else:
                f.setdefault(k, v)
        if "P" not in f:
            continue
        out.append({"package": f["P"], "version": f.get("V", ""), "arch": f.get("A", ""),
                    "licence": f.get("L", ""), "origin": f.get("o", ""),
                    "commit": f.get("c", ""), "url": f.get("U", ""), "files": files})
    return sorted(out, key=lambda p: p["package"])


# ── ClamAV signature databases ──────────────────────────────────────────────
def parse_cvd_header(head):
    """The colon-separated ASCII header in the first 512 bytes of a .cvd/.cld:
    ClamAV-VDB:<build time>:<version>:<signatures>:<functionality level>:
    <md5>:<digital signature>:<builder>:<stime>. Returns None when the bytes
    are not such a header."""
    try:
        s = head[:512].decode("ascii")
    except UnicodeDecodeError:
        return None
    parts = s.rstrip(" \0\n").split(":")
    if len(parts) < 8 or parts[0] != "ClamAV-VDB":
        return None
    return {"build_time": parts[1], "version": parts[2], "signatures": parts[3],
            "functionality_level": parts[4], "builder": parts[7]}


SIGNATURE_DB = re.compile(r"\.(cvd|cld|cud)$")


# ── OCI archive ─────────────────────────────────────────────────────────────
def unpack_oci(archive, dest):
    """index.json and the blobs of a `docker save` (OCI layout) archive."""
    os.makedirs(os.path.join(dest, "blobs", "sha256"), exist_ok=True)
    with tarfile.open(archive, "r|*") as tf:
        for m in tf:
            name = m.name[2:] if m.name.startswith("./") else m.name
            if not m.isreg():
                continue
            if name == "index.json" or re.fullmatch(r"blobs/sha256/[0-9a-f]{64}", name):
                with open(os.path.join(dest, name), "wb") as out:
                    shutil.copyfileobj(tf.extractfile(m), out)


def image_layers(layout, want=("linux", "amd64")):
    """(image name, top digest, platform manifest digest, [layer blob paths])
    for the one linux/amd64 image the archive's index.json leads to."""
    def blob(digest):
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest or ""):
            die("unusable digest %r in %s" % (digest, layout))
        p = os.path.join(layout, "blobs", "sha256", digest[7:])
        if not os.path.isfile(p):
            die("archive lacks blob %s" % digest)
        return p

    try:
        with open(os.path.join(layout, "index.json")) as f:
            top = json.load(f)
    except (OSError, ValueError):
        die("archive has no readable OCI index.json: %s" % layout)
    found = []

    def walk(descs, depth, name, root):
        if depth > 3:
            die("index nesting too deep")
        for desc in descs:
            ann = desc.get("annotations") or {}
            n = name or ann.get("io.containerd.image.name") or ann.get("org.opencontainers.image.ref.name") or ""
            r = root or desc.get("digest", "")
            p = desc.get("platform") or {}
            if p and (p.get("os"), p.get("architecture")) != want:
                continue
            with open(blob(desc.get("digest")), "rb") as f:
                doc = json.load(f)
            if desc.get("mediaType", "") in INDEX_TYPES or "manifests" in doc:
                walk(doc.get("manifests", []), depth + 1, n, r)
                continue
            if "config" not in doc:
                continue
            with open(blob(doc["config"].get("digest")), "rb") as f:
                cfg = json.load(f)
            if (cfg.get("os"), cfg.get("architecture")) != want:
                continue
            found.append((n, r, desc["digest"], [blob(layer.get("digest")) for layer in doc.get("layers", [])]))

    walk(top.get("manifests", []), 0, "", "")
    if len(found) != 1:
        die("want exactly one %s/%s image in %s, found %d" % (want[0], want[1], layout, len(found)))
    return found[0]


def read_rootfs(layers):
    """Apply the layers in order (whiteouts included). Returns
    (files {path: size}, kept {path: bytes}) where `kept` holds the apk
    database in full and the first 512 bytes of every signature database."""
    files, origin, kept = {}, {}, {}

    def drop(prefix, before_layer=None):
        for p in [p for p in files if p == prefix or p.startswith(prefix + "/")]:
            if before_layer is not None and origin[p] >= before_layer:
                continue
            del files[p]
            del origin[p]
            kept.pop(p, None)

    for idx, layer in enumerate(layers):
        try:
            tf = tarfile.open(layer, "r|*")
        except tarfile.ReadError:
            die("layer %s is not a tar this Python can read (zstd layers need Python 3.14+)" % os.path.basename(layer))
        with tf:
            for m in tf:
                name = m.name
                while name.startswith("./"):
                    name = name[2:]
                name = name.strip("/")
                if not name:
                    continue
                d, _, base = name.rpartition("/")
                if base == ".wh..wh..opq":
                    if d:
                        for p in [p for p in files if p.startswith(d + "/") and origin[p] < idx]:
                            del files[p]
                            del origin[p]
                            kept.pop(p, None)
                    continue
                if base.startswith(".wh."):
                    drop((d + "/" if d else "") + base[4:])
                    continue
                if not (m.isreg() or m.islnk()):
                    if not m.isdir():
                        drop(name)  # a symlink/device replacing an earlier file
                    continue
                files[name] = m.size
                origin[name] = idx
                kept.pop(name, None)
                if m.isreg() and name in APK_DB_PATHS:
                    kept[name] = tf.extractfile(m).read()
                elif m.isreg() and SIGNATURE_DB.search(name):
                    kept[name] = tf.extractfile(m).read(512)
    return files, kept


def is_licence_file(path):
    return path.startswith("usr/share/licenses/") or bool(LICENCE_FILE.match(path.rsplit("/", 1)[-1]))


def inventory_image(archive, workdir):
    """Everything assemble needs to know about one baked image archive."""
    name = os.path.basename(archive)
    for suffix in (".tar.gz", ".tgz", ".tar"):
        if name.endswith(suffix):
            name = name[:-len(suffix)]
            break
    layout = os.path.join(workdir, "oci-" + name)
    unpack_oci(archive, layout)
    ref, top, manifest, layers = image_layers(layout)
    files, kept = read_rootfs(layers)
    shutil.rmtree(layout)
    db = next((kept[p] for p in APK_DB_PATHS if p in kept), None)
    packages = parse_apk_db(db.decode("utf-8", "replace")) if db is not None else None
    owned = {}
    for p in packages or []:
        for f in p["files"]:
            owned[f] = p["package"]
    licence_files = sorted((p, files[p], owned.get(p, "-")) for p in files if is_licence_file(p))
    unpackaged = sorted((p, files[p]) for p in files if p not in owned and not UNPACKAGED_IGNORE.search(p))
    sigs = []
    for p in sorted(files):
        if SIGNATURE_DB.search(p):
            sigs.append((p, files[p], parse_cvd_header(kept.get(p, b""))))
    return {"name": name, "archive": os.path.basename(archive), "archive_sha256": sha256_file(archive),
            "ref": ref, "index_digest": top, "manifest_digest": manifest,
            "packages": packages, "licence_files": licence_files, "unpackaged": unpackaged, "signatures": sigs}


# ── committed upstream NOTICE files ─────────────────────────────────────────
def read_notice_sources(path):
    """appliance/notices/SOURCES.tsv -> {package: row dict}."""
    rows = {}
    if not path or not os.path.isfile(path):
        return rows
    with open(path) as f:
        lines = [ln.rstrip("\n") for ln in f if ln.strip() and not ln.startswith("#")]
    if not lines:
        return rows
    cols = lines[0].split("\t")
    for ln in lines[1:]:
        vals = ln.split("\t")
        if len(vals) != len(cols):
            die("%s: malformed row %r" % (path, ln))
        row = dict(zip(cols, vals))
        rows[row["package"]] = row
    return rows


def write_tsv(path, header, rows):
    with open(path, "w") as f:
        f.write("\t".join(header) + "\n")
        for r in rows:
            f.write("\t".join(str(c) for c in r) + "\n")


def assemble(stage, out, sources_tsv, source_offer):
    os.makedirs(out, exist_ok=True)
    if os.listdir(out):
        die("output directory %s is not empty" % out)
    gaps = []  # (scope, subject, reason)
    common = os.path.join(stage, "common-licenses")
    used_texts = set()

    def licence_text(spdx):
        """Copy the guest's common-licenses text for an identifier; '' if none."""
        fn = COMMON_LICENSES.get(spdx)
        if not fn or not os.path.isfile(os.path.join(common, fn)):
            return ""
        if fn not in used_texts:
            os.makedirs(os.path.join(out, "licenses"), exist_ok=True)
            shutil.copyfile(os.path.join(common, fn), os.path.join(out, "licenses", fn))
            used_texts.add(fn)
        return "licenses/" + fn

    # Guest dpkg packages.
    with open(os.path.join(stage, "dpkg-status"), encoding="utf-8", errors="replace") as f:
        pkgs = parse_dpkg_status(f.read())
    if not pkgs:
        die("no installed packages in the guest's dpkg status")
    have = doc_tree_copyrights(os.path.join(stage, "usr-share-doc.tar.gz"))
    sources = read_notice_sources(sources_tsv)
    src_dir = os.path.dirname(sources_tsv) if sources_tsv else ""
    rows, used_sources = [], []
    seen_names = set()
    for name, ver, arch in pkgs:
        if name in have:
            rows.append((name, ver, arch, "present", "-"))
            continue
        covered = "-"
        src = sources.get(name)
        if name in seen_names:
            pass  # another architecture of a package already handled
        elif src is None:
            gaps.append(("guest-dpkg", name, "no /usr/share/doc/%s/copyright in the guest and no notice committed under appliance/notices" % name))
        elif src["deb_version"] != ver:
            gaps.append(("guest-dpkg", name, "no copyright file in the guest; the committed NOTICE is for %s, the guest has %s" % (src["deb_version"], ver)))
        else:
            notice = os.path.join(src_dir, src["notice_file"])
            text = licence_text(src["licence"])
            if not os.path.isfile(notice) or sha256_file(notice) != src["notice_sha256"]:
                gaps.append(("guest-dpkg", name, "no copyright file in the guest; committed %s is missing or does not match its recorded SHA-256" % src["notice_file"]))
            elif not text:
                gaps.append(("guest-dpkg", name, "no copyright file in the guest; no %s text in the guest's /usr/share/common-licenses" % src["licence"]))
            else:
                d = os.path.join(out, "packages", name)
                os.makedirs(d)
                shutil.copyfile(notice, os.path.join(d, "NOTICE"))
                shutil.copyfile(os.path.join(out, text), os.path.join(d, "LICENSE"))
                covered = "packages/%s/" % name
                used_sources.append(src)
                # The package's own notice is now carried; what its binaries
                # were built from is not something this build can see.
                gaps.append(("guest-dpkg", name, "%s text and the upstream NOTICE (%s %s) are included, but notices for third-party code built into the package's binaries are not established" % (src["licence"], src["upstream_repo"], src["tag"])))
        seen_names.add(name)
        rows.append((name, ver, arch, "absent", covered))
    write_tsv(os.path.join(out, "guest-packages.tsv"), ("package", "version", "architecture", "copyright_file", "covered_by"), rows)
    if used_sources:
        cols = ("package", "deb_version", "licence", "upstream_repo", "tag", "commit", "notice_url", "notice_sha256")
        write_tsv(os.path.join(out, "packages", "SOURCES.tsv"), cols, [[s[c] for c in cols] for s in used_sources])

    # Baked image archives.
    img_dir = os.path.join(stage, "images")
    archives = sorted(os.path.join(img_dir, n) for n in os.listdir(img_dir) if n.endswith(".tar.gz")) if os.path.isdir(img_dir) else []
    if not archives:
        gaps.append(("images", "-", "no baked image archive found in the guest; nothing was inventoried"))
    img_rows, sig_rows = [], []
    copyleft_apk = 0
    for archive in archives:
        inv = inventory_image(archive, stage)
        n = inv["name"]
        scope = "image-" + n
        if inv["packages"] is None:
            gaps.append((scope, "-", "no apk database in the image; its packages could not be inventoried"))
        apk_rows = []
        for p in inv["packages"] or []:
            ids = licence_ids(p["licence"])
            texts = sorted({t for t in (licence_text(i) for i in ids) if t})
            carried = [f for f in p["files"] if is_licence_file(f) and any(f == lf[0] for lf in inv["licence_files"])]
            if any(COPYLEFT.match(i) for i in ids):
                copyleft_apk += 1
            apk_rows.append((p["package"], p["version"], p["arch"], p["licence"] or "-", p["origin"] or "-",
                             p["commit"] or "-", len(carried), ",".join(texts) or "-"))
            if carried:
                continue
            if not ids:
                gaps.append((scope, p["package"], "no licence field in the apk database and no notice file for it in the image"))
            elif not all(i in NO_NOTICE_NEEDED for i in ids):
                gaps.append((scope, p["package"], "licence %s; the image carries no licence or copyright notice file for this package%s" % (
                    p["licence"], (" (licence text included: %s; the package's own copyright notices are not)" % ", ".join(texts)) if texts else "")))
        write_tsv(os.path.join(out, "image-%s-apk.tsv" % n),
                  ("package", "version", "arch", "licence", "origin", "aports_commit", "notice_files_in_image", "licence_texts_included"), apk_rows)
        write_tsv(os.path.join(out, "image-%s-licence-files.tsv" % n), ("path", "size_bytes", "apk_package"), inv["licence_files"])
        write_tsv(os.path.join(out, "image-%s-unpackaged-files.tsv" % n), ("path", "size_bytes"), inv["unpackaged"])
        if inv["unpackaged"]:
            lf = [p for p, _, owner in inv["licence_files"] if owner == "-"]
            gaps.append((scope, "unpackaged-content", "%d files belong to no apk package (image-%s-unpackaged-files.tsv); licences and notices for that content are not established (licence-like files among them: %s)" % (
                len(inv["unpackaged"]), n, ", ".join(lf) if lf else "none")))
        for path, size, hdr in inv["signatures"]:
            h = hdr or {}
            sig_rows.append((n, path, size, h.get("build_time", "-"), h.get("version", "-"), h.get("signatures", "-"),
                             h.get("functionality_level", "-"), h.get("builder", "-")))
        if inv["signatures"]:
            gaps.append((scope, "signature-databases", "%d signature database(s) are redistributed in the archive (clamav-signatures.tsv); no licence or redistribution terms for them are in the archive" % len(inv["signatures"])))
        img_rows.append((n, inv["archive"], inv["archive_sha256"], inv["ref"] or "-", inv["index_digest"], inv["manifest_digest"],
                         len(inv["packages"] or []), len(inv["signatures"]), len(inv["unpackaged"])))
    write_tsv(os.path.join(out, "images.tsv"),
              ("image", "archive", "archive_sha256", "image_name", "index_digest", "linux_amd64_manifest_digest",
               "apk_packages", "signature_databases", "unpackaged_files"), img_rows)
    write_tsv(os.path.join(out, "clamav-signatures.tsv"),
              ("image", "path", "size_bytes", "build_time", "version", "signatures", "functionality_level", "builder"), sig_rows)

    # Source offer: supplied by whoever builds, never written here.
    offer_sha = ""
    if source_offer:
        shutil.copyfile(source_offer, os.path.join(out, "SOURCE-OFFER"))
        offer_sha = sha256_file(source_offer)
    else:
        gaps.append(("source-offer", "-", "no written source offer or accompanying source is included (the build ran without --source-offer); copyleft-licensed software is conveyed (%d apk packages in the baked images carry a GPL/LGPL/MPL-family licence field; the guest's dpkg packages are not classified here)" % copyleft_apk))

    gaps.sort()
    with open(os.path.join(out, "GAPS.txt"), "w") as f:
        for g in gaps:
            f.write("\t".join(g) + "\n")
    absent = sum(1 for r in rows if r[3] == "absent")
    with open(os.path.join(out, "README"), "w") as f:
        f.write(readme(len(rows), absent, img_rows, len(sig_rows), len(gaps), offer_sha, sorted(used_texts)))
    summary = {"guest_path": GUEST_NOTICES_PATH, "guest_packages": len(rows), "guest_packages_without_copyright": absent,
               "images": {r[0]: {"apk_packages": r[6], "signature_databases": r[7], "unpackaged_files": r[8]} for r in img_rows},
               "gap_count": len(gaps),
               "source_offer": {"included": bool(source_offer), "sha256": offer_sha or None},
               "external_distribution": distribution_statement(bool(source_offer), len(gaps))}
    return summary


def distribution_statement(has_offer, gap_count):
    if not has_offer:
        return "NOT cleared for external distribution: no source offer is included (the build ran without --source-offer)"
    if gap_count:
        return "NOT cleared for external distribution: a builder-supplied source offer is included (its wording is not checked by the build), but GAPS.txt lists %d open item(s)" % gap_count
    return "a builder-supplied source offer is included and GAPS.txt is empty; the build checks neither the offer's wording nor that the rules behind GAPS.txt are sufficient — clearance is the owner's decision"


def readme(n_pkgs, n_absent, img_rows, n_sigs, n_gaps, offer_sha, texts):
    lines = [
        "Third-party software notices for this appliance",
        "================================================",
        "",
        "This directory is generated by the appliance build (appliance/build/",
        "collect-notices.sh) from the finished disk image. In the appliance it is",
        "  " + GUEST_NOTICES_PATH + "/",
        "and the same content is published next to the OVA as",
        "third-party-notices.tar.gz.",
        "",
        "It is an inventory plus the notices the operating system packages do not",
        "already carry. It is not the complete set of notices: for the %d operating" % n_pkgs,
        "system packages the notices are the files /usr/share/doc/<package>/copyright",
        "in the appliance, with the licence texts they refer to in",
        "/usr/share/common-licenses/.",
        "",
        "SOURCE OFFER",
    ]
    if offer_sha:
        lines += [
            "  SOURCE-OFFER in this directory was supplied by whoever built this image",
            "  (sha256 %s)." % offer_sha,
            "  The build copies it unchanged and does not check its wording.",
        ]
    else:
        lines += [
            "  NO SOURCE OFFER IS INCLUDED. This image contains software under licences",
            "  that require source code to accompany the binaries or a written offer of",
            "  it. The build ran without one (--source-offer), so this artifact is",
            "  NOT cleared for external distribution.",
        ]
    lines += [
        "",
        "OPEN ITEMS",
        "  GAPS.txt lists %d item(s) for which a notice could not be established." % n_gaps,
        "  One line each: scope, subject, reason (tab separated). An empty GAPS.txt",
        "  means every check below found what it looked for; it is not a legal review.",
        "",
        "FILES",
        "  guest-packages.tsv   every installed operating system package (%d), and" % n_pkgs,
        "                       whether its copyright file is present (%d are absent)." % n_absent,
        "  packages/<name>/     LICENSE and upstream NOTICE for packages that ship no",
        "                       copyright file; SOURCES.tsv records the upstream",
        "                       repository, tag, commit, URL and SHA-256 of each NOTICE.",
        "  images.tsv           the container image archives baked into the appliance",
        "                       (/var/lib/culvert-appliance/images/), with their digests.",
    ]
    for r in img_rows:
        lines += ["  image-%s-apk.tsv" % r[0],
                  "                       the %d Alpine packages in that image: version," % r[6],
                  "                       licence, origin package and aports commit, as",
                  "                       recorded in the image's lib/apk/db/installed.",
                  "  image-%s-licence-files.tsv, image-%s-unpackaged-files.tsv" % (r[0], r[0]),
                  "                       licence-like files found in the image, and files",
                  "                       that belong to no Alpine package (%d)." % r[8]]
    lines += [
        "  clamav-signatures.tsv  the %d ClamAV signature database(s) baked into the" % n_sigs,
        "                       image archives, with size and header fields.",
        "  licenses/            licence texts copied unchanged from this appliance's",
        "                       /usr/share/common-licenses/:",
        "                       %s." % (", ".join(texts) if texts else "none"),
        "",
        "HOW THE GAPS ARE COMPUTED",
        "  - An operating system package without a copyright file is a gap unless a",
        "    NOTICE for exactly its installed version is committed with the build.",
        "    Where one is, the notices for third-party code compiled into that",
        "    package's binaries are still listed as a gap: the build cannot see them.",
        "  - An Alpine package is a gap when the image carries no licence or notice",
        "    file belonging to it, unless its licence field names only licences that",
        "    ask for no notice:",
        "    %s." % ", ".join(sorted(NO_NOTICE_NEEDED)),
        "  - Files in an image that belong to no Alpine package are a gap.",
        "  - Signature databases redistributed without their terms are a gap.",
        "  - A missing source offer is a gap.",
        "  The presence of a copyright file is recorded, not its completeness.",
        "",
    ]
    return "\n".join(lines)


def main(argv):
    ap = argparse.ArgumentParser(prog="notices.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("assemble", help="build the notices directory from a staging directory")
    a.add_argument("--stage", required=True)
    a.add_argument("--out", required=True)
    a.add_argument("--sources", default="")
    a.add_argument("--source-offer", default="")
    a.add_argument("--summary", default="", help="write a JSON summary here")
    sub.add_parser("apk-db", help="parse lib/apk/db/installed on stdin -> TSV")
    sub.add_parser("cvd-header", help="parse a .cvd/.cld header on stdin -> TSV")
    sub.add_parser("dpkg-status", help="parse a dpkg status file on stdin -> TSV")
    args = ap.parse_args(argv)
    if args.cmd == "apk-db":
        for p in parse_apk_db(sys.stdin.read()):
            print("\t".join([p["package"], p["version"], p["arch"], p["licence"] or "-", p["origin"] or "-", p["commit"] or "-"]))
    elif args.cmd == "cvd-header":
        h = parse_cvd_header(sys.stdin.buffer.read(512))
        if h is None:
            sys.exit("not a ClamAV-VDB header")
        print("\t".join([h["build_time"], h["version"], h["signatures"], h["functionality_level"], h["builder"]]))
    elif args.cmd == "dpkg-status":
        for p in parse_dpkg_status(sys.stdin.read()):
            print("\t".join(p))
    else:
        if args.source_offer and not (os.path.isfile(args.source_offer) and os.path.getsize(args.source_offer) > 0):
            die("--source-offer %s is not a non-empty regular file" % args.source_offer)
        summary = assemble(args.stage, args.out, args.sources, args.source_offer)
        if args.summary:
            with open(args.summary, "w") as f:
                json.dump(summary, f, indent=2, sort_keys=True)
                f.write("\n")


if __name__ == "__main__":
    main(sys.argv[1:])
