> Evidence for `compliance/qualification.yaml`. Written by a research agent on 2026-12-23 and kept as written.
> Paths under `/tmp/` and `.claude/worktrees/` were on the machine that did the work; that raw data is not in this repository.
> Nothing here is an adoption decision: the register holds the state each item reached.

# Container base-image PoC — report

Date: 2026-12-23 (UTC). Host: one Firecracker VM, 4 vCPU, 15 GiB, Docker 29.10.1
(containerd image store, overlayfs), cgroup v1. Platform built and tested:
**linux/amd64 only**.

Branch `claude/exp-container-base-poc`, commit
`a3afc21dc2d9318bf0523fb86a099da0fbd3e535` (local, not pushed), based on main
`bb577f8ba`. Files: `experiments/base-image/` in the worktree
`/home/user/Culvert/.claude/worktrees/agent-a5a861230a22877af`.
Raw data: `/tmp/claude-0/s/993130733558/scratchpad/campaign2/base-image-poc/raw/`.

## Verdicts

| Candidate | Recommendation | State reached |
|---|---|---|
| Incumbent (Alpine 3.24 + ca-certificates + tzdata + BusyBox) | **KEEP** | BUILT, TESTED |
| Minimal Alpine (BusyBox + musl + CA bundle + tzdata, no apk/OpenSSL/zlib) | **QUALIFY_ALTERNATIVE** | BUILT, TESTED (amd64, smoke level) |
| Distroless static (Debian 13) | **HOLD** | BUILT, TESTED — fails 7 operational checks |
| scratch | **REJECT** | BUILT, TESTED — fails the same 7, and gives up more |

None is QUALIFIED. Reasons are in "Recommendations" at the end.

## Three things to know before reading the numbers

1. **`culvert:compliance-test` is not a clean production image.** It was built
   from a proxy-adapted copy of the Dockerfile and carries
   `ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`, which the production
   recipe does not set. I used it only as the source of the compiled `/app`
   tree and rebuilt the production runtime stage line for line as
   `culvert-exp:incumbent-control`. That control is "the incumbent" below.
   Its binaries were built at 11:28 UTC, a few commits before the branch point
   (`VERSION` = `v0.0.0-compliance`); all four images share them.
2. **The Docker daemon was not running when I started.** The VM had rebooted
   at 12:24 UTC (uptime 36 min; stale `/run/docker.pid`, no `dockerd`
   process). The task said not to stop or restart it; with nothing running
   there was nothing to disrupt, so I started it once, the same way as before
   (`HTTPS_PROXY=$DOCKER_HTTPS_PROXY dockerd`, log in
   `dockerd-started-by-base-image-poc.log`). It is still running. Images from
   the earlier session survived.
3. **The production CMD does trigger external fetches** (threat feeds
   `urlhaus.abuse.ch`, `openphish.com`; release catalog
   `catalog.culvertlabs.com`). I did not remove the flags. Instead every test
   container ran on an `--internal` Docker bridge with no route out, so the
   fetches failed at DNS inside the bridge
   (`lookup urlhaus.abuse.ch on 127.0.0.11:53: server misbehaving`) and the
   command line stayed identical to production. No third-party host was
   contacted by any test. Registry pulls (`docker.io`, `gcr.io`) all succeeded;
   no host was blocked.

## 1. What the runtime image actually needs

| Question | Finding | Evidence |
|---|---|---|
| Static binary? | Yes, both. `CGO_ENABLED=0`, "statically linked", `ldd`: not a dynamic executable | `file`, `ldd`, `go version -m` on binaries copied out of the image |
| Files copied | `/app/culvert` (45.0 MB), `VERSION`, `GeoLite2-Country.mmdb` (8.4 MB), `licenses/` (4 files, 756 KB), `config.example.yaml`, `yara/sample_rules.yar`, `deploy/` (2 compose files, `packaging/`, `bin/culvert-maint` 8.8 MB) | image listing |
| ENTRYPOINT / CMD | Exec form `["./culvert"]` + flag list. No shell, no entrypoint script, no env expansion. The binary exits 2 if handed `sh -c …` as argv | Dockerfile; `cli.refuses_shell_argv` passes on all four |
| HEALTHCHECK | `/bin/sh -c "wget -qO- http://localhost:8080/health || exit 1"`. Needs a shell and wget. The binary has **no** health subcommand | Dockerfile; flag list from `culvert -h` |
| Compose healthchecks | `["CMD","wget","-qO-","http://localhost:8080/health"]` in `docker-compose.yml`, `.ha.yml` (×2), `.ci.yml`. These override the image HEALTHCHECK | compose files |
| User / volumes | `USER proxy` = uid 101, gid 102 in the built image (assigned by `adduser -S`, not pinned; one doc says "e.g. 100"). `/data` and `/backup` pre-created and chowned so fresh named volumes inherit ownership | image; `data.volume_root_owner`, `cli.backup_volume_owner` |
| Timezone | `time/tzdata` is **not** embedded. `time.LoadLocation` is used for policy schedule timezones (`policy.go:2279`) and UI validation (`ui_helpers.go:407,441`); compose sets `TZ=UTC`. The image must carry zoneinfo | grep; probe |
| CA trust | `x509.SystemCertPool()` for upstream verification on inspected tunnels (`proxy_tunnel.go:839`) and TLS diagnostics (`diagnose.go:491`). Fail-closed to an empty pool if missing. No product feature, flag or doc for adding a private upstream CA; nothing tells operators to run `update-ca-certificates` in the container | grep of code and docs |
| DNS | Pure-Go resolver (no cgo). Reads `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf` if present | build info; probe |
| `exec.Command` in the proxy binary | **None.** `os/exec` appears only in dev/CI tools, test drivers and `culvert-maint` (which runs on the host, not in the container, and uses no shell) | grep of non-test code |
| Things run inside the container by scripts | `scripts/install.sh:2733` `docker compose exec -T proxy id -u`; `:2848` `… test -S <socket>`; `:2262` `docker compose up --wait` (needs a passing healthcheck); CI `install-lifecycle-e2e.yml` `docker exec culvert sh -c …` / `cat` | grep |
| Things docs tell operators to run inside | `docs/operator/release-management-agent.md` `docker compose exec proxy id -u`, `… ls -l /run/culvert-maint/…`; `docs/operator/category-store-recovery.md:106-107` `docker compose exec proxy sh -c 'ls -d …' / 'rm -rf …'`; `docs/OPERATIONS.md:583` `docker compose exec proxy cp …`; Dockerfile comment `docker run --rm --entrypoint cat <image> /app/licenses/…` | grep |
| Backup / restore | Runs the binary itself through the profile-gated `cli` service (`docker compose run --rm cli --backup …`); the maintenance agent uses the same. No shell needed. `docker compose exec` is explicitly *not* the supported path (roadmap D1.5) | compose, `templates_d16b.go` |
| HA compose | `entrypoint: ["/bin/sh", "-c"]` then `exec ./culvert $ARGS`. Needs a shell in the image | `docker-compose.ha.yml:116,243` |

## 2. What was built

All four with `experiments/base-image/build.sh`, linux/amd64, same `/app` tree.

| Image | Base | Image ID (sha256, first 12) |
|---|---|---|
| `culvert-exp:incumbent-control` | `alpine:3.24` (3.24.4) + `apk upgrade` + `apk add ca-certificates tzdata` + adduser | `657a36c6a17c` |
| `culvert-exp:alpine-minimal` | root filesystem assembled with `apk --root`: `alpine-baselayout alpine-release busybox ca-certificates-bundle tzdata` → `FROM scratch` | `ee86a6be7bc9` |
| `culvert-exp:distroless` | `gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87…79b5`, run as 101:102 | `7d8c75dadbe1` |
| `culvert-exp:scratch` | `scratch` + CA bundle + zoneinfo + passwd/group + nsswitch.conf + `/tmp` | `615721135360` |

Distroless tag: both `static-debian12:nonroot` and `static-debian13:nonroot`
pulled. Debian 13 is the current stable, so the candidate uses debian13.

The two shell-less images also carry `/app/healthcheck`, a 2.0 MB static
helper written for this experiment so their image-level HEALTHCHECK can work.
It is not a product artifact.

## 3. Size, layers, inventory

| | incumbent | alpine-minimal | distroless | scratch |
|---|---|---|---|---|
| Compressed (`docker save \| wc -c`) | 34,710,016 | 28,433,408 | 28,961,280 | 28,345,856 |
| Compressed again (`\| gzip -6`) | 34,413,429 | 28,154,380 | 28,663,998 | 28,066,254 |
| Uncompressed root filesystem (`docker export`) | 73,225,728 | 66,025,472 | 68,513,792 | 66,220,032 |
| `docker image inspect .Size` | 117,370,799 | 95,529,991 | 99,985,623 | 95,355,061 |
| Base only (file bytes outside `/app`) | 9,158,935 | 2,194,024 | 2,370,521 | 631,108 |
| `/app` payload | 63,121,540 | 63,121,540 | 65,136,932 | 65,136,932 |
| Layers | 4 | 3 | 17 | 4 |
| Files in rootfs | 1,542 | 1,148 | 1,431 | 674 |
| Saving vs incumbent, compressed | — | 6.28 MB (18.1 %) | 5.75 MB (16.6 %) | 6.36 MB (18.3 %) |

Notes on these numbers:
- `docker save` on the containerd image store writes compressed layer blobs,
  so it is close to the registry transfer size. `.Size` from `inspect` counts
  compressed content plus unpacked snapshots and is not a filesystem size.
- The production image itself has 13 layers (separate COPY steps); the control
  has 4 because it copies `/app` in one step. Layer count of the control is
  therefore not the production number.
- `/app` is 63 MB of the 66–73 MB. The base is at most 12 % of the image. The
  largest single lever on image size is the 8.8 MB `culvert-maint` copy and the
  8.4 MB GeoIP database, not the base.
- Part of the incumbent's extra size is layering, not content: the
  `apk upgrade` layer (10.4 MB unpacked) rewrites eight packages whose older
  copies also remain in the `alpine:3.24` base layer (9.09 MB unpacked)
  underneath. I did not measure how much of the 6.3 MB that accounts for.
- distroless and scratch `/app` are 2.0 MB larger because of the stand-in
  health helper. Without it they would be about 0.9 MB smaller compressed.

### Package inventory and licences

Incumbent, 18 apk packages (`raw/incumbent-control.packages.txt`):

| Package | Version | Licence | Used by Culvert at run time? |
|---|---|---|---|
| alpine-baselayout, -data | 3.7.2-r1 | GPL-2.0-only | passwd/group/dirs |
| alpine-keys | 2.6-r0 | MIT | no (apk) |
| alpine-release | 3.24.4-r0 | MIT | os-release only |
| apk-tools, libapk | 3.0.15-r0 | GPL-2.0-only | no |
| busybox, busybox-binsh, ssl_client | 1.37.0-r35 | GPL-2.0-only | shell + wget for healthcheck; ssl_client no |
| ca-certificates | 20261020-r0 | MPL-2.0 AND MIT | no (`update-ca-certificates` script) |
| ca-certificates-bundle | 20261020-r0 | MPL-2.0 AND MIT | **yes** (trust store, 118 roots) |
| libcrypto3, libssl3 | 3.5.10-r0 | Apache-2.0 | no (only apk and ssl_client link them) |
| musl | 1.2.6-r3 | MIT | only BusyBox links it |
| musl-utils | 1.2.6-r3 | MIT AND BSD-2-Clause AND GPL-2.0-or-later | no |
| scanelf | 1.3.9-r1 | GPL-2.0-only | no |
| tzdata | 2026f-r0 | Public-Domain | **yes** |
| zlib | 1.4-r0 | Zlib | no |

alpine-minimal, 9 packages: alpine-baselayout, alpine-baselayout-data,
alpine-keys, alpine-release, busybox, busybox-binsh, ca-certificates-bundle,
musl, tzdata — same versions. Removed: apk-tools, libapk, libcrypto3, libssl3,
zlib, scanelf, musl-utils, ssl_client, ca-certificates (the script package;
the bundle stays). GPL-2.0 BusyBox and baselayout remain, so the GPL
source-offer obligation is unchanged; the OpenSSL (Apache-2.0) and zlib notice
obligations go away. The apk database is kept so scanners can still read the
inventory.

distroless, 6 Debian packages recorded in `/var/lib/dpkg/status.d`:
base-files 13.8+deb13u8, ca-certificates 20250419+deb13u1, media-types 13.0.0,
netbase 6.5, tzdata 2026f-0+deb13u1, tzdata-legacy 2026f-0+deb13u1. Each ships
`/usr/share/doc/<pkg>/copyright`. The two that matter at run time are the same
upstream data as in Alpine: the Mozilla CA list (MPL-2.0) and tzdata (public
domain). No executable code in the base at all. I confirmed the package list
and that the six copyright files exist; I did not review their text, so the
licences of base-files, netbase and media-types are not established here.

scratch: no package database. Contains two things copied from Alpine packages
at build time: the Mozilla CA bundle (MPL-2.0) and zoneinfo (public domain).
The MPL-2.0 notice still has to travel with the image, and with no package
database a scanner cannot tell which CA-bundle or tzdata version is inside —
the image would need its own SBOM entry for both.

**Trust-store difference (not cosmetic).** Go loaded **118** roots in the three
Alpine-derived images and **148** in distroless. Debian 13's `ca-certificates`
is the April 2025 Mozilla set; Alpine 3.24's is October 2026. Moving to
distroless changes which upstream certificates an inspecting proxy accepts. I
did not diff the two sets.

| | incumbent | alpine-minimal | distroless | scratch |
|---|---|---|---|---|
| Shell | BusyBox ash | BusyBox ash | none | none |
| Package manager | apk | none | none | none |
| wget | BusyBox (HTTP + HTTPS via ssl_client) | BusyBox (HTTP only; HTTPS fails: `can't execute 'ssl_client'`) | none | none |
| Runs as | `proxy` 101:102 | `proxy` 101:102 | 101:102 (`proxy` entry added) | 101:102 |
| `ENV` beyond PATH | none | none | `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt` (set by the base) | none |

## 4. Functional smoke

`experiments/base-image/smoke.sh`, production CMD, `TZ=Asia/Jerusalem`, fresh
named volume, local origins. Logs: `raw/smoke-<image>.log`. 52 graded checks
per image (the logs show 53 PASS lines for the Alpine images because one check,
`start.user`, compared a value with itself; I demoted it to informational
after the run and do not count it).

| Check group | incumbent | alpine-minimal | distroless | scratch |
|---|---|---|---|---|
| Starts, stays up, `/health` and `/ready` 200 | pass | pass | pass | pass |
| Admin UI `https://:9090/` 200, `/api/setup/status` 200 | pass | pass | pass | pass |
| Proxied HTTP to local origin by DNS name | pass | pass | pass | pass |
| Proxied HTTP to a name from `/etc/hosts` (`--add-host`) | pass | pass | pass | pass |
| CONNECT tunnel to local TLS origin, client verifies origin cert | pass | pass | pass | pass |
| Unresolvable name → 502 | pass | pass | pass | pass |
| `TZ=Asia/Jerusalem`: log stamped 15:xx at 13:xx UTC | pass | pass | pass | pass |
| `/data` files written, all 101:102, volume root 101:102 | pass | pass | pass | pass |
| Image HEALTHCHECK reaches `healthy` | pass (sh+wget) | pass (sh+wget) | pass (stand-in helper) | pass (stand-in helper) |
| SIGTERM: exit 0, not killed | pass (151 ms) | pass (102 ms) | pass (138 ms) | pass (164 ms) |
| Hardened run `--read-only --cap-drop=ALL --tmpfs /tmp` | pass | pass | pass | pass |
| Probe: uid/gid, user name, `LoadLocation` ×3, local time, no-TZ → UTC | pass | pass | pass | pass |
| Probe: DNS name and `/etc/hosts` name resolve | pass | pass | pass | pass |
| Probe: TLS to origin with untrusted CA is **rejected** | pass | pass | pass | pass |
| Probe: trusted after `SSL_CERT_FILE` → custom bundle | pass | pass | pass | pass |
| Probe: trusted after bind-mounting a bundle over `/etc/ssl/certs/ca-certificates.crt` | pass | pass | pass | pass |
| Product, SSL inspection: untrusted upstream → 502 + `x509: certificate signed by unknown authority` | pass | pass | pass | pass |
| Product, SSL inspection: same upstream accepted after bundle mount; leaf issued by Culvert Root CA | pass | pass | pass | pass |
| `-h` exit 0; `-help` (installer); `--print-data-epoch` | pass | pass | pass | pass |
| `--backup` to fresh `/backup` volume (owner 101:102), `--list-backups`, `--restore` dry run | pass | pass | pass | pass |
| `docker create` + `docker cp /app/deploy/.`; bundled `culvert-maint --version` | pass | pass | pass | pass |
| Compose healthcheck argv `wget -qO- …` via `docker exec` | pass | pass | **FAIL** 127 | **FAIL** 127 |
| Installer `docker exec … id -u` → 101 | pass | pass | **FAIL** | **FAIL** |
| Installer `docker exec … test -S` | pass | pass | **FAIL** 127 | **FAIL** 127 |
| `docker exec … sh -c` | pass | pass | **FAIL** 127 | **FAIL** 127 |
| `docker exec … ls /data` | pass | pass | **FAIL** 127 | **FAIL** 127 |
| `--entrypoint cat … /app/licenses/LICENSE` (documented) | pass | pass | **FAIL** | **FAIL** |
| HA compose form `--entrypoint /bin/sh -c 'exec ./culvert …'` | pass | pass | **FAIL** 127 | **FAIL** 127 |
| **Graded total** | **52 / 52** | **52 / 52** | **46 / 53** | **46 / 53** |

Separate tests outside the harness:

- **`docker compose up -d --wait`** with a one-service file carrying the exact
  healthcheck argv from `docker-compose.yml` (interval shortened 30 s → 2 s):
  incumbent rc 0 `healthy` in 5 s; alpine-minimal rc 0 `healthy` in 5 s;
  distroless **rc 1 `unhealthy`** in 10 s; scratch **rc 1 `unhealthy`** in 9 s
  (`exec: "wget": executable file not found in $PATH`). This is the call the
  installer makes (`scripts/install.sh:2267`), so on those two images a fresh
  install reports failure although the proxy is serving.
  (`raw/compose-healthcheck.log`)
- **Stock distroless identity (uid 65532) on an existing volume**: a `/data`
  volume created by the incumbent, then `culvert-exp:distroless --user
  65532:65532` → exits 1, `Logger setup failed: open /data/proxy.log:
  permission denied`. Adopting the `nonroot` user would break every upgrade
  in place; the candidate therefore keeps 101:102.

What the smoke does not cover: authentication, real policy sets, ClamAV, YARA
matches, CDR, HA/cluster, SOCKS5, load. It shows the base does not break
start-up, proxying, trust, time zones, DNS, persistence or the one-shot CLI.

## 5. Startup and memory

`bench.sh`, one container at a time, image order rotated every round,
production CMD, `TZ=UTC`. Raw: `raw/startup.csv` (80 rows), `raw/rss.csv`
(20 rows).

Startup to ready, milliseconds, n = 10 each: median (min–max, IQR).

| Phase | Image | `docker run` → first `/health` 200 | container start → first 200 | binary's own "node READY" |
|---|---|---|---|---|
| cold (fresh `/data`) | incumbent | 318 (291–339, 14) | 252 (239–272, 14) | 90 (85–105, 7) |
| cold | alpine-minimal | 313 (287–347, 26) | 248 (229–268, 24) | 88 (78–103, 12) |
| cold | distroless | 332 (306–357, 26) | 246 (234–283, 14) | 89 (83–112, 6) |
| cold | scratch | 314 (304–380, 24) | 245 (240–297, 19) | 92 (84–122, 10) |
| warm (existing `/data`) | incumbent | 300 (281–377, 52) | 236 (219–291, 30) | 88 (82–108, 10) |
| warm | alpine-minimal | 296 (282–352, 50) | 232 (223–265, 27) | 84 (80–95, 11) |
| warm | distroless | 322 (296–381, 67) | 246 (222–279, 36) | 88 (85–104, 14) |
| warm | scratch | 300 (277–417, 57) | 233 (223–303, 49) | 86 (79–109, 15) |

Idle memory after 30 s, kB, n = 5 each: median (min–max).

| Image | VmRSS of PID 1 | RssAnon | RssFile | cgroup memory usage |
|---|---|---|---|---|
| incumbent | 48,352 (47,860–48,568) | 16,556 | 31,784 | 17,692 (17,516–18,064) |
| alpine-minimal | 48,496 (48,220–48,816) | 16,384 | 32,048 | 17,636 (17,332–17,992) |
| distroless | 48,656 (48,200–48,968) | 16,420 | 31,976 | 17,612 (17,372–18,136) |
| scratch | 48,396 (48,356–48,640) | 16,592 | 31,792 | 17,736 (17,572–17,908) |

**No difference.** Every pairwise gap in the medians is smaller than the
spread within a single image (startup medians within 26 ms of each other
against ranges of 48–140 ms; RSS medians within 304 kB against ranges of
280–770 kB). distroless is 14–22 ms slower on `docker run → ready` and not
slower on the binary's own clock, which would fit Docker mounting 17 layers
rather than anything in the process; with n = 10 I would not claim even that. The base image is not
a performance lever for this product.

## 6. Operational capabilities lost

| Capability | alpine-minimal | distroless | scratch | Supported alternative in the product today? |
|---|---|---|---|---|
| Shell for troubleshooting (`docker exec … sh`) | kept | lost | lost | No. ADR-0030 rejects a support shell as a product feature, but docs still use `exec … sh -c` for category-store recovery and `exec … cp` in OPERATIONS.md §categories. Workaround only: a throwaway helper container on the same volume (`docker run --rm -v proxy-data:/data alpine …`) |
| `wget` healthcheck (image and all compose files) | kept | lost | lost | No. The binary has no health subcommand. All four compose files and the e2e recipe test (`e2e_image_recipe_test.go` requires the string `wget`) assume it |
| Installer `id -u` / `test -S` inside the container | kept | lost | lost | No. `scripts/install.sh` would need to read the uid from `docker inspect`/image config and check the socket from the host |
| HA compose `entrypoint: ["/bin/sh","-c"]` | kept | lost | lost | No. Pinned by `TestDockerComposeHA_ShellCommandRunsAsShell`; would need the flag list built without a shell |
| Reading licence texts with `--entrypoint cat` | kept | lost | lost | Partly: `docker create` + `docker cp` works on all four (tested for `/app/deploy`) |
| Package manager for in-place security updates | lost | lost | lost | Yes, and it is the intended path: rebuild and ship a new image. Nothing in the product runs `apk` at run time. What is lost is the build-time `apk upgrade` step for distroless/scratch — their base content only changes when the pinned digest / source packages are bumped |
| Installing debug tools ad hoc (`apk add curl`) | lost | lost | lost | No, and arguably not wanted on an appliance |
| HTTPS from BusyBox wget inside the container | lost (no ssl_client) | n/a | n/a | Not used by any healthcheck or script in the repo (all are `http://localhost`) |
| Custom upstream CA | kept | kept | kept | There is no documented workflow today. Both mechanisms work identically on all four: `SSL_CERT_FILE` or a bind mount over `/etc/ssl/certs/ca-certificates.crt`. `update-ca-certificates` exists only in the incumbent and nothing uses it |
| Entrypoint scripts | n/a | n/a | n/a | None exist; ENTRYPOINT is the binary |
| Backup / restore | kept | kept | kept | Yes: the `cli` service runs the binary; tested on all four |
| Deploy-bundle extraction by the installer | kept | kept | kept | Yes: `docker create` + `docker cp`; tested on all four |
| Timezones, DNS, trust store, non-root, read-only rootfs | kept | kept | kept | — |
| Scanner-readable OS identity and package list | kept (apk db + os-release) | kept (dpkg status.d + os-release) | **lost** | No |

## 7. Repository tests that pin the Dockerfile

`grep -ln Dockerfile *_test.go` → 14 files. Ran the Dockerfile- and
compose-shape tests among them with the experiment files present:

```
go test -count=1 -run 'TestDockerfile|TestProxyImageShipsDeployBundle|…|TestToolchain|TestE2EImage|TestChaos121|TestDockerComposeHA_ShellCommandRunsAsShell|…' .
ok  github.com/KidCarmi/Culvert  2.320s     (32 tests passed, 0 failed)
```

(`raw/dockerfile-tests.log`.) `python3 docs/agent-context/check.py` also
exits 0. The new files do not disturb any existing gate, and the nested
`tools/go.mod` is invisible to the root module (`go list ./...` shows nothing
under `experiments/`).

What those tests assume about the runtime stage, i.e. what a base change would
have to amend:
- `deploy_bundle_contract_test.go`: the literal lines
  `COPY --chown=proxy:proxy …` — a user **named** `proxy` in the image.
- `e2e_image_recipe_test.go`: the e2e recipe must contain `USER proxy`,
  `VOLUME ["/data"]`, `wget`, `ENTRYPOINT ["./culvert"]`, and mirror production.
- `docker_compose_ha_entrypoint_shell_test.go`: the HA file must run its
  script through `/bin/sh -c`.
- `toolchain_consistency_test.go`: builder images `golang:X.Y.Z-alpine@sha256`
  (build stage only; the runtime `FROM alpine:3.24` is **not** digest-pinned).
- `data_epoch_test.go`, `dockerfile_cmd_roster_persistence_test.go`,
  `dockerfile_crossbuild_test.go`: labels, CMD and build stages — independent
  of the base.

I did not run the full root test suite, lint, or CI.

## Recommendations

**Incumbent — KEEP.** It passes everything, and every script, compose file,
doc and test in the repository is written against it. Its measurable costs are
6.3 MB compressed and nine packages the product never executes (apk-tools,
libapk, OpenSSL ×2, zlib, scanelf, musl-utils, ssl_client, the
ca-certificates script package). Two things worth fixing in place regardless
of any migration: the runtime `FROM alpine:3.24` is a floating tag while the
builder is digest-pinned, and the uid/gid 101:102 is whatever `adduser -S`
hands out rather than a pinned number.

**Minimal Alpine — QUALIFY_ALTERNATIVE.** The only candidate that changes
nothing an operator, the installer, the compose files or the tests can
observe (52/52, `compose up --wait` healthy) while removing the package
manager and the unused libraries: 18 → 9 packages, 9.2 MB → 2.2 MB of base
files, −18 % compressed. Same start-up and memory. The benefit is modest and
is mostly about attack surface and scanner noise (no OpenSSL or apk CVEs to
triage for code that never runs), not size. Before it could be called
qualified it still needs: an arm64 build, the real compose stacks and the
installer / maintenance-agent upgrade and rollback e2e, an actual scanner
comparison (none was run here), a decision on pinning Alpine package versions
for reproducibility, and a check that losing HTTPS in BusyBox wget matters to
nobody. It also needs the production Dockerfile's `adduser` replaced by pinned
ids, which is a change to the incumbent recipe.

**Distroless static — HOLD.** Technically sound as a runtime (all proxy,
trust, timezone, DNS, persistence and CLI checks pass) but it is not a drop-in:
it fails seven checks and `docker compose up --wait`, which breaks a fresh
install. Adopting it requires product work first — a health subcommand in the
binary, compose healthchecks rewritten to use it, the installer's `id -u` /
`test -S` moved to the host, the HA entrypoint rebuilt without a shell, three
operator docs rewritten — plus a deliberate decision about the trust-store
change (148 vs 118 roots, older Mozilla set) and about staying on 101:102
rather than the stock `nonroot` user, which is proven to break existing
volumes. Against alpine-minimal it saves nothing in size (it is 0.5 MB larger)
and nothing in speed or memory; its real advantage is removing BusyBox, i.e.
the last GPL-2.0 executable and the last shell. Whether that is worth the
product work is an owner decision, not an engineering result of this PoC. Hold
until that work is wanted for its own sake.

**scratch — REJECT.** Same seven failures and the same prerequisite product
work as distroless, 0.6 MB smaller, and additionally: no OS identity or package
database (scanners cannot inventory or version the CA bundle and tzdata), the
CA bundle and zoneinfo become files the project curates and updates itself,
and the MPL-2.0 notice for the CA list has to be added to the image's own
notices. Distroless gives the same runtime properties with a maintained,
attributable base. Nothing measured here favours scratch over it.

## Open items and one incidental observation

- Not done: arm64; full compose stacks; installer and maintenance-agent e2e;
  vulnerability scans (no scanner installed); diff of the two CA root sets;
  images from current-`main` binaries.
- The smoke first ran on a 172.31.x bridge. There, a **plain-HTTP** proxied
  request to the origin at a private address succeeded
  (`ORIGIN-OK … 200`) while **CONNECT** to the same host was refused
  (`CONNECT SSRF block … resolves to private address`). I did not investigate
  whether the plain-HTTP behaviour is intended; `proxy.go` contains no
  `isPrivateHost` call. Worth a look by whoever owns the SSRF contract. It is
  independent of the base image.
- Left on the host: images `culvert-exp:{incumbent-control,alpine-minimal,distroless,scratch,testorigin}`,
  the pulled `gcr.io/distroless/static-debian12:nonroot` and
  `static-debian13:{nonroot,latest}`, and the running `dockerd`. All test
  containers, volumes and the `cbx-net` network were removed.
