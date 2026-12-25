# ── Build stage ───────────────────────────────────────────────────────────────
# Both Go stages run on the BUILD platform and CROSS-compile for the target
# (CI-REDESIGN §11, stage 3). Without `--platform=$BUILDPLATFORM` a
# multi-platform build pulls the TARGET-arch golang image and runs the whole
# compiler under QEMU for linux/arm64. With it, the compiler runs natively and
# GOOS/GOARCH select the output — the pure-Go (CGO_ENABLED=0) binary is the
# same one a native build would produce. The RUNTIME stage below deliberately
# stays on the target platform: an arm64 image must carry an arm64 userland.
#
# INVARIANT (pinned by dockerfile_crossbuild_test.go): every `go build` in a
# $BUILDPLATFORM stage takes GOOS/GOARCH from TARGETOS/TARGETARCH, and those
# ARGs are declared INSIDE the stage before the RUN. An undeclared ARG expands
# to EMPTY, and an empty GOARCH silently builds for the HOST — an amd64 binary
# inside the arm64 image that fails only when an arm64 host executes it.
#
# Requires BuildKit — the default builder since Docker Engine 23.0 and the only
# one Compose v2 uses. The deprecated legacy builder (DOCKER_BUILDKIT=0) never
# sets $BUILDPLATFORM, so it stops HERE with `failed to parse platform : ""`.
# There is no default that would keep it working: the legacy builder does not
# expose the host platform at all, and hardcoding one breaks the other arch.
# COMPILER (CI-REDESIGN §20): the image is pinned by DIGEST, so a rebuild
# cannot silently pick up a different Go. The version comes from the root
# go.mod `toolchain` line, which also drives CI; toolchain_consistency_test.go
# fails a Dockerfile whose tag disagrees with it. GOTOOLCHAIN=local (the image
# default, stated here so it cannot be lost) forbids the go command from
# downloading or switching to another toolchain, and the RUN below refuses to
# build with any compiler other than the one go.mod names.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder
ENV GOTOOLCHAIN=local

WORKDIR /app
RUN apk add --no-cache git
COPY go.mod go.sum ./
# go.mod replaces github.com/crewjam/saml with the patched in-repo fork
# (third_party/saml, GO-2026-6909). `go mod download` reads a directory
# replacement's go.mod to build the module graph, so it must be present
# before the download; the fork's sources arrive with `COPY . .` below.
COPY third_party/saml/go.mod third_party/saml/go.sum ./third_party/saml/
RUN want="$(sed -n 's/^toolchain //p' go.mod)" && have="$(go env GOVERSION)" && \
    echo "compiler: ${have} (go.mod toolchain: ${want})" && \
    [ -n "${want}" ] && [ "${have}" = "${want}" ]
RUN go mod download

COPY . .
# Version is embedded via ldflags. Priority:
#   1. Explicit VERSION build-arg (set by CI: --build-arg VERSION=x.y.z)
#   2. Git tag (auto-detected from .git — works for local docker compose builds)
#   3. Falls back to "dev"
ARG VERSION=
# Declared AFTER `go mod download` / `COPY . .` on purpose: a build ARG joins
# the cache key of every later RUN, so declaring the target here keeps the
# arch-independent module-download layer shared by all target platforms.
ARG TARGETOS
ARG TARGETARCH
RUN if [ -z "$VERSION" ] && [ -d .git ]; then \
      VERSION=$(git describe --tags --abbrev=0 2>/dev/null || echo "dev"); \
    fi && \
    : "${VERSION:=dev}" && \
    COMMIT=$(git rev-parse --short=12 HEAD 2>/dev/null || echo "") && \
    echo "$VERSION" > /app/VERSION && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false -ldflags="-s -w -X main.version=${VERSION} -X main.buildCommit=${COMMIT}" -o culvert .
# The binary records the compiler that built it; prove it is the PINNED one.
# Compared with the go.mod toolchain line, not `go env GOVERSION`: the active
# compiler is what a later GOTOOLCHAIN switch would change, so checking against
# it could only prove the binary matches whatever ran, not what was pinned.
RUN want="$(sed -n 's/^toolchain //p' go.mod)" && go version culvert && \
    [ -n "${want}" ] && [ "$(go version culvert | cut -d' ' -f2)" = "${want}" ]
# No `go mod tidy` here — the image must build from the EXACT reviewed module
# graph (go.mod/go.sum COPYed + `go mod download`ed above), not re-resolve deps
# at build time (a divergent-recipe supply-chain smell). Tidiness is enforced in
# CI (Fast Gate `go mod tidy -diff`). `-trimpath` strips build-path prefixes and
# `-buildvcs=false` drops the VCS stamp — together they make the image binary
# byte-reproducible. -buildvcs=false is REQUIRED, not cosmetic: `.git` is in the
# build context (the `git describe` above needs it) while `.dockerignore` strips
# tracked files (*_test.go, *.md, …), so the in-container `git status` sees those
# as deleted → the default `auto` would stamp vcs.modified=true and make the
# binary depend on which files the build context happened to include. VERSION is
# still stamped explicitly via the -X ldflag above (independent of buildvcs), so
# the git-describe/--build-arg version path is unaffected.

# ── Maintenance-agent stage ───────────────────────────────────────────────────
# Builds the host-side culvert-maint agent (a SEPARATE Go module, Linux-only by
# design) so the runtime image can carry it in the /app/deploy bundle below.
# CGO_ENABLED=0 → static binary that runs on any distro the operator installs
# it on (pure-Go os/user: allow_peers must be numeric UIDs or /etc/passwd
# names — NSS/LDAP usernames won't resolve; scripts/install.sh already
# authorizes the proxy by NUMERIC UID). Version is stamped through the agent's
# OWN symbol path (culvert-maint/internal/server.Version) and normalized to the
# release-asset convention (vX.Y.Z) so the quick-start installer's
# upgrade/idempotence check (`culvert-maint --version` vs target) works for
# image-bundled installs exactly like signed-release downloads.
# Cross-compiled on the build platform like `builder` above — an arm64 image
# must bundle an arm64 agent, and a proxy-only check would not catch this one.
# Same pinned image and compiler as `builder`. The agent's own go.mod carries
# no `toolchain` line on purpose (the installer's offline build fallback must
# not be sent to download one), so the assertion reads the ROOT go.mod, copied
# here under a separate name.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS maintbuilder
ENV GOTOOLCHAIN=local

WORKDIR /src
COPY cmd/culvert-maint/go.mod cmd/culvert-maint/go.sum ./
COPY go.mod /tmp/culvert-root.go.mod
RUN want="$(sed -n 's/^toolchain //p' /tmp/culvert-root.go.mod)" && have="$(go env GOVERSION)" && \
    echo "compiler: ${have} (go.mod toolchain: ${want})" && \
    [ -n "${want}" ] && [ "${have}" = "${want}" ]
RUN go mod download

COPY cmd/culvert-maint/ ./
ARG VERSION=
ARG TARGETOS
ARG TARGETARCH
RUN VER="${VERSION:-}" && \
    case "$VER" in "") VER=dev ;; v*) : ;; *) VER="v$VER" ;; esac && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false \
      -ldflags="-s -w -X culvert-maint/internal/server.Version=${VER}" \
      -o /culvert-maint .
RUN want="$(sed -n 's/^toolchain //p' /tmp/culvert-root.go.mod)" && go version /culvert-maint && \
    [ -n "${want}" ] && [ "$(go version /culvert-maint | cut -d' ' -f2)" = "${want}" ]

# ── Stage 1c: third-party notices ───────────────────────────────────────────
# The licences of the code linked into the two binaries require their notices
# to travel with every copy. This stage generates them from the binaries
# THEMSELVES (the module list the Go linker embedded), not from a manifest, and
# refuses to finish if a binary links a module compliance/go-modules.yaml does
# not declare, if a linked module ships no licence text, or if the generated
# notices do not cover exactly what was linked. Operator guide:
# compliance/README.md (the *.md files are not in the build context).
#
# `go run`, not `go build`: compliancecheck is a build-HOST tool, so it must
# not take the image's target GOOS/GOARCH (dockerfile_crossbuild_test.go).
# The maintenance agent is a separate module with its own module cache, hence
# the second -modcache.
FROM builder AS notices
COPY --from=maintbuilder /culvert-maint /tmp/culvert-maint
COPY --from=maintbuilder /go/pkg/mod /tmp/maint-modcache
RUN mkdir /licenses && \
    go run ./cmd/compliancecheck binary culvert /tmp/culvert-maint && \
    go run ./cmd/compliancecheck notices -binary culvert -name culvert \
      -o /licenses/THIRD_PARTY_NOTICES.culvert.txt && \
    go run ./cmd/compliancecheck notices -binary /tmp/culvert-maint -name culvert-maint \
      -modcache /tmp/maint-modcache -o /licenses/THIRD_PARTY_NOTICES.culvert-maint.txt && \
    go run ./cmd/compliancecheck verify-notices -binary culvert \
      -notices /licenses/THIRD_PARTY_NOTICES.culvert.txt && \
    go run ./cmd/compliancecheck verify-notices -binary /tmp/culvert-maint \
      -notices /licenses/THIRD_PARTY_NOTICES.culvert-maint.txt && \
    cp LICENSE /licenses/LICENSE && \
    cp compliance/notices/DATA-ATTRIBUTION.txt /licenses/DATA-ATTRIBUTION.txt && \
    cp compliance/notices/GPL-2.0-only.txt /licenses/GPL-2.0-only.txt

# ── GeoIP stage ───────────────────────────────────────────────────────────────
# Downloads the DB-IP free country database (CC BY 4.0, ~6 MB) at image build
# time so no runtime network access or manual download is required.
# Attribution: https://db-ip.com
#
# If the download fails (db-ip.com blocks some cloud/CI IPs):
#   GEOIP_REQUIRED=1  the build fails. The release workflow sets this, so a
#                     published image never carries an empty database.
#   otherwise         the build continues with an empty file, the image's
#                     /app/licenses/GEOIP-DATABASE.txt says no database is
#                     bundled, and at runtime Diagnostics names the country
#                     rules that cannot match.
# The logic lives in scripts/fetch-geoip.sh so it can be tested without Docker.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS geoip
ARG GEOIP_REQUIRED=0
COPY scripts/fetch-geoip.sh /fetch-geoip.sh
RUN apk add --no-cache wget && \
    GEOIP_REQUIRED="${GEOIP_REQUIRED}" sh /fetch-geoip.sh /GeoLite2-Country.mmdb /GEOIP-DATABASE.txt

# ── Runtime stage ─────────────────────────────────────────────────────────────
# Security hardening (shift-left):
#   • Non-root user (proxy:proxy) — no elevated privileges at runtime
#   • Read-only root FS: run with --read-only + tmpfs mounts
#       docker run --read-only --tmpfs /tmp --tmpfs /data culvert
#   • Recommended seccomp profile: --security-opt seccomp=seccomp.json
#       (see deploy/seccomp.json)
#   • Drop all Linux capabilities: --cap-drop=ALL
#   • No new privileges: --security-opt no-new-privileges
# The base is pinned by digest, like the builder: the tag alone can be repointed,
# and then nothing records which Alpine an image was built from. Dependabot
# (docker ecosystem) raises the digest. `apk upgrade` below still moves package
# versions between builds, which is why the image records them itself
# (licenses/ALPINE-PACKAGES.txt, written further down).
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS runtime

# /data and /backup are pre-created + chowned to proxy so that a FRESH named
# volume mounted over them (proxy-data:/data, culvert-backups:/backup) inherits
# proxy ownership — otherwise Docker creates the volume mountpoint root-owned and
# the non-root `cli` user (same image) gets "permission denied" writing the first
# backup to /backup. /backup is only used by the profile-gated `cli` service.
RUN apk upgrade --no-cache && \
    apk add --no-cache ca-certificates tzdata && \
    addgroup -S proxy && adduser -S proxy -G proxy && \
    mkdir -p /data /backup && chown proxy:proxy /data /backup

# Switch to non-root user before COPY so all assets are owned by proxy from
# the start — no extra chown layer needed after the binary is written.
USER proxy
WORKDIR /app
COPY --from=builder --chown=proxy:proxy /app/culvert .
COPY --from=builder --chown=proxy:proxy /app/VERSION ./VERSION
COPY --from=geoip   --chown=proxy:proxy /GeoLite2-Country.mmdb ./GeoLite2-Country.mmdb

# Licence texts and attributions that must accompany the image: Culvert's own
# licence, the notices of every module linked into the two binaries, and the
# attribution for the bundled GeoIP data. Readable offline:
#   docker run --rm --entrypoint cat <image> /app/licenses/THIRD_PARTY_NOTICES.culvert.txt
COPY --from=notices --chown=proxy:proxy /licenses/ ./licenses/
# Which monthly edition of the country database this image carries, or that it
# carries none (see the geoip stage).
COPY --from=geoip   --chown=proxy:proxy /GEOIP-DATABASE.txt ./licenses/GEOIP-DATABASE.txt
# The Alpine packages actually in THIS image: exact version, licence, and the
# aports commit each was built from. Read from the package database of this
# stage, after `apk upgrade`, so it describes what is conveyed and not what a
# list in the repository expected. The build fails if any package lacks one of
# those fields (scripts/apk-source-inventory.sh).
RUN --mount=type=bind,source=scripts/apk-source-inventory.sh,target=/tmp/apk-source-inventory.sh \
    sh /tmp/apk-source-inventory.sh /lib/apk/db/installed /app/licenses/ALPINE-PACKAGES.txt

# Default config (mount your own at /app/config.yaml)
COPY --chown=proxy:proxy config.example.yaml ./config.example.yaml

# Starter YARA rules — bundled at build time so scanning works out of the box.
# Mount a volume over /app/yara to supply your own rule set, then call
#   POST /api/security-scan/yara/reload  to load the new rules at runtime.
COPY --chown=proxy:proxy yara/ ./yara/

# ── Deploy bundle (/app/deploy) ──────────────────────────────────────────────
# Everything a host needs to DEPLOY the stack, shipped inside the (public)
# image itself so the quick-start installer never clones the source repo:
# compose files, the maintenance-agent packaging (installer + config example +
# systemd unit + sudoers template), and the agent binary for this image's
# architecture. scripts/install.sh extracts this directory with
# `docker create` + `docker cp` after seeding culvert/proxy:pinned — the image
# registry (TLS pull of the same artifact that runs the proxy) is the trust
# channel. Never read at container runtime; the proxy process ignores it.
COPY --chown=proxy:proxy docker-compose.yml docker-compose.maint-agent.yml ./deploy/
COPY --chown=proxy:proxy packaging/ ./deploy/packaging/
COPY --from=maintbuilder --chown=proxy:proxy /culvert-maint ./deploy/bin/culvert-maint

# Data epochs this image reads (ADR-0062 slice 6a, contract UPG-003,
# internal/dataepoch). The maintenance agent puts an earlier image back only
# onto data whose epoch lies in [min, max]; an image without these labels is
# never put back. Kept equal to dataepoch.OldestReadable / dataepoch.Current
# by TestDockerfile_DataEpochLabelsMatchTheBuild.
LABEL io.culvert.data-epoch.min="1" \
      io.culvert.data-epoch.max="1"

# /data is the persistent volume for the Root CA bundle, policy rules, and
# other state that must survive container restarts.
# Mount with: docker run -v culvert_data:/data ...
VOLUME ["/data"]

EXPOSE 8080 9090

# Liveness probe: /health (always 200 while the process is alive). This
# HEALTHCHECK is liveness only: Docker's "healthy" never reflects readiness.
# Readiness probe: /ready answers 503 only when a CRITICAL row fails; degraded
# and advisory rows are reported in the body, each with its class, and still
# answer 200 (/ready?strict=1 answers 503 on any failing row). See
# docs/OPERATIONS.md, "/ready checks map".
# Kubernetes: use /health for livenessProbe, /ready for readinessProbe
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s \
  CMD ["/bin/sh", "-c", "wget -qO- http://localhost:8080/health || exit 1"]

# Exec-form entrypoint: Docker APPENDS a container's `command:` to it, it does
# NOT replace it. So a service that writes `command: sh -c '...'` produces the
# argv `./culvert sh -c '...'`, and Go's flag package stops at the first token
# that does not begin with "-". Every flag after it used to be discarded
# silently, leaving a gateway with no persisted Root CA, no policy and no audit
# log that still reported healthy (CHAOS-121a). The binary now REFUSES such an
# argv with exit 2 (CHAOS-122), so this misconfiguration is a crash loop with a
# diagnostic rather than a silently unpoliced proxy. A service that genuinely
# needs a shell must put it in `entrypoint:` and `exec ./culvert` from there, so
# culvert is still PID 1 and still receives SIGTERM — see docker-compose.ha.yml.
ENTRYPOINT ["./culvert"]
# All persistent state lives in /data (mount as a Docker volume):
#   -ca-path        → Root CA bundle (ssl inspection)
#   -policy         → Policy rules (CRITICAL: without this, rules are lost on restart)
#   -geoip-db       → Bundled at build time from db-ip.com (CC BY 4.0)
#   -yara-rules-dir → Starter rules bundled in /app/yara (mount to override)
#   -threat-feed-db → Persisted threat feed DB in /data (populated on first run)
#   -ui-users-file  → Admin roster (CRITICAL: without this, the setup-wizard
#                     admin is in memory only and every restart reopens the
#                     unauthenticated first-run window)
#   -revocations-file → Session revocations (without this, a logout or an
#                     account deletion is undone by a restart whenever the
#                     session signing key is stable: CULVERT_SESSION_SECRET,
#                     or a key rotated in the admin UI)
#   -idp-profiles-file → Identity provider profiles (CRITICAL: enabling a
#                     provider records, under /data, that proxy authentication
#                     is required from then on. Without this flag the provider
#                     itself is in memory only, so a restart keeps the
#                     requirement, loses the provider, and every proxy request
#                     is refused with 407 until it is configured again)
#   -clamav-addr    → Injected by docker-compose via the clamav sidecar
CMD ["-port", "8080", "-ui-port", "9090", \
     "-ca-path",        "/data/ca.bundle", \
     "-policy",         "/data/policy.json", \
     "-logfile",        "/data/proxy.log", \
     "-audit-log",      "/data/audit.jsonl", \
     "-geoip-db",       "/app/GeoLite2-Country.mmdb", \
     "-yara-rules-dir", "/app/yara", \
     "-threat-feed-db", "/data/threatfeeds.json", \
     "-ui-users-file",  "/data/ui_users.json", \
     "-revocations-file", "/data/revocations.json", \
     "-idp-profiles-file", "/data/idp_profiles.json"]
