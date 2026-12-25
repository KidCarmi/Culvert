# Upstream NOTICE files used by the appliance build

Some packages installed in the appliance guest ship no
`/usr/share/doc/<package>/copyright`. For those, `appliance/build/collect-notices.sh`
puts the licence text (from the guest's own `/usr/share/common-licenses/`) and
the upstream `NOTICE` file into the third-party notices directory of the image.

The `NOTICE` files here are unmodified copies fetched from the upstream
repositories at the tag that matches the package version pinned in
[`appliance/build/manifest.env`](../build/manifest.env). [`SOURCES.tsv`](SOURCES.tsv)
records, for each: the pinned package version, the upstream repository, tag
and commit, the URL it was fetched from and its SHA-256.

The collector uses a row only when its `deb_version` equals the version
installed in the guest and the file still matches `notice_sha256`; otherwise
the package is listed in the image's `GAPS.txt`. When a Docker pin in
`manifest.env` moves, fetch the `NOTICE` from the new tag and update the row —
`appliance/build/collect-notices_test.sh` fails until the two agree. Do not
edit these files and do not write notice text by hand.

The mapping from a package version to an upstream tag follows the upstream
release convention (`docker-ce 5:29.9.0-…` → `moby/moby` tag `docker-v29.9.0`);
the packages do not record the commit they were built from.
