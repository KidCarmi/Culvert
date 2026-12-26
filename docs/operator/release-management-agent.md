# Wiring Release Management to the maintenance agent (without the Docker socket)

The admin UI's **Release Management** panel drives catalog dispatch through the
host-side `culvert-maint` agent. On a normal quick-start install,
`scripts/install.sh` wires the local agent automatically after validating the
Docker and host posture. This page explains the model, what the installer
checks, and the manual path for custom deployments.

For the long-term trusted catalog roadmap, see
[`enterprise-release-catalog-plan.md`](enterprise-release-catalog-plan.md).

> **The maintenance-agent socket is not the Docker socket.** This wiring mounts
> the agent's own `/v1` API socket — never `/var/run/docker.sock`. The agent is
> the privilege boundary; mounting it does not grant the proxy raw Docker.

## Deployment model

```
Admin UI / API ──► Release Management API ──► culvert-maint agent /v1 ──► docker compose
  (browser)         (in the proxy container)    (host systemd service)      (sudoers-allowlisted)
```

- The Release Management API (`release_api.go`) runs **inside the proxy
  container** and calls the agent over HTTP on a Unix-domain socket.
- The agent authenticates every caller with `SO_PEERCRED` against `allow_peers`
  and performs Docker actions **only** through the path-locked sudoers allowlist
  (`/etc/sudoers.d/culvert-maint`). Backup, restore and cleanup, and the
  upgrade's running-container inspect, pinned image pull and retag, all have
  arguments that vary per call. They go through the root-owned wrapper that
  allowlist grants (`/usr/local/libexec/culvert-maint/compose-cli`). The
  wrapper validates the arguments and runs the fixed docker command. Pulls and
  retags are bound to the configured `proxy_repo` at an exact sha256 digest.
  The wrapper replaced sudoers argument wildcards, which sudo-rs on Ubuntu
  26.04 rejects, and digest patterns that sudo-rs can never match.
- So reaching the agent grants the proxy the agent's **narrow allowlisted
  surface**, not the Docker daemon. A compromised proxy cannot exceed it.

## Automatic local wiring

The quick-start installer attempts local Release Management wiring by default.
It deploys the stack to `/srv/culvert` (all users; `CULVERT_DIR` overrides) and
installs the agent binary from the proxy image's `/app/deploy` bundle — no
source checkout or GitHub release download needed. The system path matters:
the unprivileged `culvert-maint` user must be able to traverse into the stack
directory, which a `0700`/`0750` home directory (EC2 `ec2-user`, modern
Ubuntu) forbids — a stack placed there makes the installer skip the agent
fail-closed and leaves the panel at **"Agent unreachable"**.

Wiring succeeds only when all safety checks pass:

- Docker is rootful and `userns-remap` is not enabled.
- The proxy container is running and has a non-root numeric UID.
- The proxy container does **not** mount any Docker socket.
- The `culvert-maint` group, config, sudoers file, default socket path, and
  compose project path all match the install.
- The maintenance-agent `proxy_repo` matches the release dispatch repository.
- The installer can authorize exactly the proxy UID in `allow_peers`, start the
  agent, verify `/v1/health`, and mount only `/run/culvert-maint` into the proxy
  with `docker-compose.maint-agent.yml`.

If any check fails, the installer leaves Release Management unwired and prints a
warning. Culvert still runs; the Release Management panel may show
**"Agent unreachable"** until an operator completes the custom wiring below.

The separate "No catalog loaded (available: false)" state is expected until a
trusted release catalog is published into `/data/release_catalog`. The installer
does not download or seed unsigned catalogs.

To opt out of automatic wiring:

```bash
CULVERT_SKIP_RELEASE_AGENT_WIRING=1 bash scripts/install.sh
```

## Manual/custom wiring

Use this section for rootless Docker, `userns-remap`, non-standard compose
layouts, remote agents, or hardened hosts where the installer correctly refused
to infer the peer UID. This is host-local and opens **no network port**.

### 1. Find the `culvert-maint` group GID

```bash
export CULVERT_MAINT_GID=$(getent group culvert-maint | cut -d: -f3)
echo "$CULVERT_MAINT_GID"
```

The proxy must be in this group to connect to the `0660 culvert-maint:culvert-maint`
socket. The override adds it via `group_add`.

### 2. Authorize the proxy UID in the agent

The agent's `allow_peers` is **UID-based**. Find the proxy container's host UID
and add it:

```bash
docker compose exec proxy id -u          # e.g. 100
sudoedit /etc/culvert-maint/config.toml  # allow_peers = ["100", ...]
sudo systemctl restart culvert-maint
```

> With the default Docker setup (no user-namespace remap) the in-container UID
> equals the host UID the agent sees over `SO_PEERCRED`. If you run with
> `userns-remap`, use the remapped host UID instead. Prefer **numeric** UIDs —
> the agent's static build cannot resolve NSS/LDAP usernames.
> Do not add `root`, groups, or wildcard-style entries for the proxy.

### 3. Bring the stack up with the override

```bash
docker compose -f docker-compose.yml -f docker-compose.maint-agent.yml up -d
```

The override (`docker-compose.maint-agent.yml`) mounts
`/run/culvert-maint` read-only into the proxy, adds the `culvert-maint` group,
and sets `CULVERT_MAINT_AGENT_URL=unix:///run/culvert-maint/culvert-maint.sock`.

### 4. Verify

Reload Release Management in the admin UI — **Current Release** should now resolve
instead of "Agent unreachable".

To confirm the agent socket is mounted and visible inside the proxy container:

```bash
docker compose exec proxy ls -l /run/culvert-maint/culvert-maint.sock
# srw-rw---- 1 ... culvert-maint ... /run/culvert-maint/culvert-maint.sock
```

> The stock proxy image is Alpine, whose busybox `wget` has no `--unix-socket`
> option, so the in-container HTTP probe is `ls` of the mounted socket; the admin
> UI is the functional check. To hit `/v1/health` directly from the host, the
> caller must **both** be able to open the `0660 culvert-maint:culvert-maint`
> socket (the kernel checks this on `connect()`, before `allow_peers`) **and**
> have its UID in `allow_peers`. Use the same numeric proxy UID and the
> `culvert-maint` group; do not add `root` just for probing:
> ```bash
> PROXY_UID=$(docker compose exec -T proxy id -u)
> MAINT_GID=$(getent group culvert-maint | cut -d: -f3)
> sudo -u "#${PROXY_UID}" -g "#${MAINT_GID}" \
>   curl --unix-socket /run/culvert-maint/culvert-maint.sock http://unix/v1/health
> ```
> If sudo answers `unknown user #<uid>` (the container UID has no host passwd
> entry — default sudo rejects unknown numeric run-as users), use setpriv,
> which switches to raw numeric IDs: 
> ```bash
> sudo setpriv --reuid "${PROXY_UID}" --regid "${MAINT_GID}" --clear-groups \
>   curl --unix-socket /run/culvert-maint/culvert-maint.sock http://unix/v1/health
> ```

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `up` fails: `CULVERT_MAINT_GID` not set | step 1 skipped | export the GID, re-run |
| Still "Agent unreachable", `connection refused` | socket not mounted / agent down | check the agent: `systemctl status culvert-maint` |
| `403` / unauthorized from `/v1` | proxy UID not in `allow_peers` | step 2 |
| `permission denied` connecting | proxy not in `culvert-maint` group | confirm `group_add` GID is correct |
| `connect: no such file` for the socket | legacy socket path | agent on the old layout uses `/run/culvert-maint.sock`; set `CULVERT_MAINT_AGENT_URL` to match |
| upgrade `failed` with `failure_reason: checkpoint_unwritable`, and the previous image is running again | the agent could not write to its state directory (usually a full disk) just before checking the new image's health, so it did not check it and rolled back instead. **The new image may have been healthy**: this is not a health failure | free space under `state_dir` (`df`, then the agent's own logs under `state_dir/operations`), then submit the upgrade again |

## What the health gate requires (`/ready`)

Every step of the agent that asks whether the proxy is healthy (the upgrade
health gate, an image rollback's gate, the health gate after a restore or a
data rollback, the startup reconcile, a resumed gate, and the runtime health
observer) polls the proxy's `/ready` for up to 30 seconds and reads each row's
class from the body ([readiness classes](../OPERATIONS.md#ready-checks-map)):

- a **critical** row failing (the proxy answers `503`) fails the step; an
  upgrade then rolls back, and the runtime observer counts the sample as
  `not_ready` — **unless every failing critical row is scoped `environment`**
  (see below);
- a **degraded** row failing (the proxy still answers `200`) lets the step
  complete, and the step's output says `WARNING degraded: <rows>` (for the
  startup reconcile and a resumed health gate, the record's `warnings` say
  `readiness degraded: <rows>`, in the operation result and `GET /v1/status`); for the
  runtime observer the sample is healthy, so a degraded row never triggers a
  runtime recovery;
- an **advisory** row failing changes nothing.

The agent never uses `/ready?strict=1`, and Docker's own `HEALTHCHECK`
(`/health`) is liveness only: a container Docker calls healthy may still be
not ready. A proxy image older than the classes reports rows without one; the
agent then treats each failing row of a `200` answer as a warning.

### When the fault is outside the image

A critical row also says where its fault lives
([fault scope](../OPERATIONS.md#fault-scope-chaos-132)): `image`, or
`environment` for a fault outside the image. Today `clamav` is the only
`environment` row — the daemon is a separate container, so its restart, its OOM
and its signature load are neither caused nor cured by the proxy image.

**Every step you asked for behaves exactly as above**: an upgrade, an image
rollback and the health check after a restore or a data rollback still fail on
a failing critical row of either scope, and the proxy still answers `503`, so
the node stays out of rotation and never serves unscanned traffic. The scope
only changes the two things the agent does **by itself**:

- the **runtime health observer** records such a reading as `unhealthy` with
  the reason `not_ready_environment`. The state, the log line, `GET /v1/status`
  and the `maint_agent_runtime_unhealthy` webhook are unchanged — you are still
  told the node is unhealthy — but it counts toward no recovery streak, so a
  ClamAV outage no longer makes the agent put back the previous proxy image
  (which could not have started the daemon anyway);
- a **resumed health gate** keeps its record and reports
  `recovery_required` / `resumed_gate_environment_not_ready` instead of rolling
  back. It does **not** accept the image either: the gate did not pass. Submit
  the upgrade again, or run the rollback yourself, once the dependency is back
  — `GET /v1/status` lists the record until you do. This matters most after a
  host reboot, because Docker's restart policy does not honour the compose
  file's `depends_on: clamav: condition: service_healthy` (only `compose up`
  does), so the proxy answers while `clamd` is still loading its signatures.

Anything the agent cannot attribute to the environment behaves exactly as it
always has: a proxy that does not answer at all, a body that is not the
readiness report, a critical row with no scope (an older proxy image), and any
`image`-scoped failing critical row.

## After the agent stops during an upgrade or rollback

If the agent process dies while an upgrade or rollback is running (crash, OOM
kill, host power loss), the next start reports the operation and, by default
(`reconcile_on_startup = "converge"`), brings Docker back to a safe state
where the journal and Docker together prove what that is: the image that was
serving before, a rollback the journal proves was armed, or an upgrade that had
already passed its health gate and digest check. It never pulls and never
starts an image that has not passed the health gate; whatever it cannot prove
safe is reported as `recovery_required` for you to resolve (see below and
[ADR-0062](../adr/0062-maintenance-agent-durable-lifecycle-execution.md)).

Until the ADR-0062 closure the default was `"off"`. An install whose
`config.toml` never set the key now converges. To keep the old behaviour, set
`reconcile_on_startup = "off"`: the next start then only reports and **changes
nothing in Docker**
([ADR-0061](../adr/0061-maintenance-agent-crash-journal-lifecycle.md)).

Where to look:

- `GET /v1/status` → `interrupted_operations`. One entry per interrupted
  operation, present on every request and across restarts until a later
  upgrade or image rollback succeeds (an interrupted restore is also cleared
  by a later successful restore; see below).
- `GET /v1/operations/{op_id}` → `state: failed`,
  `failure_reason: agent_restart_interrupted`, with the same detail under
  `result.interrupted`.
- The audit log has one `failed` / `agent_restart_interrupted` entry per
  interrupted operation.

What an entry tells you. The **health gate** is the agent's check that the
restarted proxy is healthy, which an image must pass before the agent treats it
as serving; `gate` in the field and reason names below is the same term:

| Field | Meaning |
|---|---|
| `journal_phase` | the last step the operation recorded |
| `docker_state: unchanged` | it stopped before moving the image tag; submit it again if still wanted |
| `docker_state: indeterminate` | it may have moved `culvert/proxy:pinned`, or started an image that was never health-gated |
| `died_in_command` | `compose up` or `compose down`: the agent process died **inside** that command of this operation (killed, out of memory, power loss, or stopped while the command was still running: a `systemctl stop` waits for a running operation only up to its drain deadline). Shown by the agent process that found it, until that agent restarts; a restarted agent no longer shows it, because the state of the stack can no longer be put down to that command. Absent when the command had returned before the agent stopped, when the operation is known to have ended (its final audit entry exists), when the agent could not write to its state directory when the command began (unless an earlier command of the same operation is still recorded, see next), and when an older agent version was started in between. One case is reported although the command had returned: the state directory could not be written from the moment the command returned until the agent process ended; if the same operation was by then inside a later command, the name shown is the earlier command's. Only in `GET /v1/status`. With `reconcile_on_startup = "off"` it is information only; with `"converge"` (the default) see below |
| `gate_checkpoint` | the operation's last health gate: `step` is `gate:target` (the new image) or `gate:prior` (the automatic rollback's check of the previous image), `image_id` the image it checked, `attempts` how often it was begun, `result` `passed`, `failed:<detail>`, or absent when the agent stopped during the check. A value this agent version does not recognise is shown as `unrecognised`. Information only: the agent does not act on it |
| `docker_state: data_indeterminate` | a restore or a data rollback: no image tag was involved; see [After the agent stops during a restore](#after-the-agent-stops-during-a-restore) |
| `running_image` | what the proxy runs now: `target`, `prior`, `other`, or `unknown` if Docker could not be read |
| `pinned_tag.matches_running` | `false` means the next `docker compose up` would start a different image than the one running. Reported on every status, with or without an interrupted operation. It is also `false` for a moment during a normal upgrade or rollback, between the tag move and the recreate: read it together with the lock holder / running operation |
| `prior_ref` | the image reference to give a rollback |
| `operator_action` | the same guidance as below, for this entry |

With `reconcile_on_startup = "converge"` (the default), an entry whose `died_in_command` is
`compose up` and whose proxy is **down** is brought back without you: the next
start puts `culvert/proxy:pinned` back on the image that was serving before the
upgrade, starts it, requires `/ready`, checks container and tag by image id,
and only then clears the entry (reconcile decision `restore_prior`). It does so
only for an upgrade that had not passed its verification, only when that image
is still local and identical to the one recorded, and only when the tag is on
that image or on the upgrade's target. It never starts the upgrade's target.

It also requires Docker to confirm the crash: `docker compose ps -a` must list a
proxy service container in state `created`, the never-started container Compose
leaves when the process running its recreate dies. A `docker compose run`
container (a one-off) never counts, even one left `created` by a run whose start
failed, because `compose down` does not remove those. The journal alone is not enough: if
the state directory could not be written (disk full, read-only) when a
`compose up` finished, the entry still says the agent died inside it. Because a
`compose down` removes that container, **a stack you took down on purpose is not
started again**, whatever the entry says. The read uses its own sudoers rule
(`docker compose -f <compose file> ps -a --format json`, read-only), installed
with this version. If the rule is missing, or the listing cannot be read,
nothing is restored and the entry is reported (reason `up_evidence_unreadable`).
Without the container it is reported as `stack_down_no_up_evidence`. On an
install without the rule, sudo logs a denied command each time this happens. The
check also needs a Docker Compose whose `ps --format json` reports each
container's labels (verified with Compose v5.7.1); with one that does not,
nothing is restored and the entry is reported as `up_evidence_unreadable`.

What is still restored: a stack left as the crash left it, or whose containers
were only stopped; and one where, after the crash, you ran `docker compose
create`, `docker compose up --no-start`, or a `docker compose up` that failed to
start the proxy. Each of these leaves the same `created` container. If you do
not want the agent to bring the stack back, take it down with `docker compose
down` before the agent starts, or set `reconcile_on_startup = "off"`.

If any of that does not hold, or the restored proxy does not answer `/ready`,
the entry stays with `recovery_required`. A restore that fails is tried at most
once more, by the next start, and only if the agent died inside that restore's
own `compose up`. A start that cannot wait out its settle window, or that dies
before the restore's own `compose up`, forfeits the restore: the entry is then
only reported. With `"off"` nothing is started.

How often the agent tries. Each record gets at most two attempts that change
Docker (realign, finish a rollback, restore), after which it reports
`reconcile_exhausted`. An attempt cut by the agent dying before it changed
anything is not counted against those two: at the next start, after the settle
window, every container of the Compose project and the fixed tag must be
exactly as that attempt found them, and `docker compose ps -a` must show
nothing new. Such an attempt is "credited" (logged, and audited as
`credited_no_effect`). That proves nothing lasting changed, not that nothing
happened, so credits are capped at three: at most five attempts per record, ever.
An attempt that failed while the agent was alive, or after which anything in
the project changed, always counts.

If Docker does not answer when the agent starts (dockerd still coming up), the
reconcile waits up to 60 seconds, then defers each entry it could not read
Docker for (`deferred`, reason `docker_unavailable`): nothing is changed and no
attempt is used. It does not wait for the next agent start: the same agent
checks Docker again after 30 seconds, then at doubling intervals up to every
5 minutes, and once Docker answers it reconciles those entries exactly as a
start would, as its own `reconcile.startup` operation. An operation you
submit first keeps the maintenance lock; the retry waits for it. An entry
your operation cleared in the meantime is not touched.

### Is an operator needed? (`--recovery-status`)

The agent reports by itself whether an interrupted or failed operation needs
you, without the main application or Docker. This matters: the main
application runs in the proxy container whose image may be the one that was
not health-checked.

- `sudo -u culvert-maint culvert-maint --config /etc/culvert-maint/config.toml --recovery-status`
  prints the state and every record that needs you, and exits like a
  monitoring plugin: `0` clear, `1` pending (a reconcile or an operation is
  still deciding), `2` recovery required, `3` unknown. It reads only
  `state_dir` (and checks whether the agent's socket accepts a connection), so
  it works with the agent stopped. A journal record its last summary does not
  cover is `1` while the agent runs (an operation began since; the agent
  republishes every 15 seconds while one runs). With no agent running, any
  record left in the journal is `2`: nobody will decide it until the agent
  starts again. If the agent runs but has not rewritten the file for six
  minutes (a full or read-only disk), a record left in the journal is `3`: the
  old answer is not trusted. Check the agent's log.
- `state_dir/recovery_status.json` is the same summary, rewritten at every
  start, after every reconcile, every 5 minutes and every 15 seconds while an
  operation runs.
- While recovery is required the agent logs a `WARNING recovery_status=recovery_required`
  line (and one per record) every 5 minutes, so journald/syslog forwarding
  carries it off the appliance. Under systemd these lines are stored at
  warning priority, so `journalctl -u culvert-maint -p warning` and a
  forwarder that keeps only warnings and above both include them.
- `GET /v1/status` `recovery` is the same summary; with a kept record and the
  proxy running, `observed_readiness` (`ready`, `ready_degraded`, `not_ready`,
  or `not_probed` when the probe could not run) and `observed_at` say whether
  the image that keeps serving answered ready, and when. That observation is
  information only: nothing is decided on it.

A record whose recorded target image id contradicts the image that runs is
reported as `recorded_target_id_contradicts_docker` (for example after the
Docker image store was migrated between the crash and the restart). Nothing is
done to it; inspect `pinned_tag` and `running_image` before acting.

### Resuming an interrupted health gate (`resume_interrupted_gate`)

On by default with `reconcile_on_startup = "converge"` (set or by default).
An upgrade whose agent died **after** starting the new image and **before** its
health gate finished is then not only reported.
`resume_interrupted_gate = false` is the override that keeps such an upgrade
reported (`recovery_required`, `target_live_ungated`); with
`reconcile_on_startup = "off"` it is off, and an explicit `true` together with
`"off"` makes the agent refuse to start. Until the release that made it the
default it was off, so an install that never set the key now resumes such a
check. The next start runs that
check again, on what it reads from Docker now:

- only for an upgrade the record shows as restarting or restarted, with the
  container, `culvert/proxy:pinned` and the upgrade's pinned reference all on
  one image now, that image carrying the pinned digest (the check the restart
  itself makes), and, if the restart got as far as recording the new image's
  id, that same id; and no armed rollback. An image without the pinned digest
  is not checked at all: the entry is reported;
- if the agent died inside that upgrade's own `compose up` (`died_in_command`),
  only when the proxy is running and `docker compose ps -a` shows Compose
  finished: no never-started proxy container left (with the proxy down, that
  case is `restore_prior` above). If the listing cannot be read, for example
  because the sudoers rule for `compose ps -a` is missing, nothing is checked
  and the entry is reported;
- only when no other agent start has seen the entry since that check began,
  and at most two checks begun per upgrade: a resumed check that is itself
  interrupted is not run again (one that never began before the crash gets
  one more), and the entry is then only reported;
- it records the check before running it; if it cannot write the state
  directory nothing runs (`resume_checkpoint_unwritable`);
- then `/ready`, then container, tag and running digest against the record.

| Reconcile decision / reason | Meaning |
|---|---|
| `resume_gate/target_gate_interrupted` | the agent died during the health gate; it is run again |
| `resume_gate/target_gate_not_begun` | the agent died after the restart (recorded or not), before the check began; it is run |
| `resume_gate/resumed_not_retired` | a previous start passed the resumed check and audited it, then died before clearing the entry; only the entry is cleared |
| `resumed_gate_failed_unhealthy`, `resumed_gate_failed_verify` | the check failed; the rollback is recorded and, in the same start, the previous image is restored as for an armed rollback |
| `docker_changed_before_gate`, `docker_changed_before_verify` | Docker changed under the check; nothing more is done, the entry is reported |
| `resume_failed_unarmed` | the check failed but the rollback could not be recorded; nothing is changed, the entry is reported |

Passed: the new image is accepted with no change to Docker and one
`upgrades.apply:resumed` audit entry. The upgrade itself stays
`failed`/`agent_restart_interrupted`; it is never replayed and never rewritten
as succeeded. With the setting off, every one of these cases is reported as
before (`target_live_ungated`).

For `indeterminate`:

- **`running_image: prior`** — the proxy still runs the previous image. If
  `pinned_tag.matches_running` is `false`, the tag is ahead of it. Either submit
  the upgrade again, or roll back with
  `POST /v1/rollbacks {"mode":"image","image_ref":"<prior_ref>"}`. Both re-pin
  the tag and run the health gate.
- **`running_image: target`** — the new image is running but the agent never
  health-gated it. Submitting the same upgrade again is reported as already
  current and does **not** check it. Verify the proxy yourself, or roll back to
  `prior_ref`.
  By default (`resume_interrupted_gate` on) the next start does this check for
  you when the conditions above hold; you see this entry only when they do not,
  or with the override `resume_interrupted_gate = false`.
- Until one of these succeeds, do not run `docker compose up` by hand: it
  starts whatever image the tag is on.
- An upgrade, rollback, restore or data rollback may wait up to
  `interrupted_settle` (75s by default) after an agent start before it changes
  anything (an upgrade before its first capture, an image rollback in its
  `restart` step, a restore or data rollback before it stops the stack). A
  restore that waits has stopped nothing yet: if its deadline ends first it
  fails with the stack untouched. That is deliberate: Docker may
  still be stopping a container for a `compose up` / `compose down` that an
  earlier agent process did not see finish. It applies when such a command was
  left unfinished (a marker under `<state_dir>/mutation`), when an interrupted
  operation is on record, and, after installing or upgrading to an agent that
  tracks this, at every agent start until one upgrade, rollback or restore has
  completed. The same wait starts again, inside a running
  agent, after a `compose up` / `compose down` of its own ended in an error,
  and the startup reconcile observes it too. The operation log says `settle:
  waited …`.
  - When the unfinished command was a `compose up` and Docker shows no proxy
    container running on two reads a couple of seconds apart, the wait ends
    there (`settle: no proxy container is running …`): the proxy is already
    down and nothing is left to wait for.
    After an unfinished `compose down`, and on that first start, the whole
    window is waited.
  - The marker stays until an upgrade, rollback or restore completes its
    compose command with nothing in doubt. An agent restart with no marker and
    no interrupted operation on record does not wait.
- If you downgrade the agent to a version older than this mechanism and later
  upgrade again, remove `<state_dir>/mutation` before starting the newer
  agent, so that it waits once as on a first start.

### Runtime health (`runtime_health_interval`)

Off by default. With `runtime_health_interval = "5m"` (any value from `1m` to
`24h`), the agent checks the running proxy on that interval, without changing
anything:

1. It skips the round while an operation holds the maintenance lock, or while
   the `interrupted_settle` window is open.
2. It reads the proxy container and `culvert/proxy:pinned`, runs the same
   `/ready` check an upgrade runs, and reads both again.
3. If the container, its image, its running state or the tag changed in
   between, the reading is dropped: it would describe a container that is no
   longer there.

It writes two files under `<state_dir>/health/` and nothing else (no
operation, no journal record, no audit entry):

| File | Written when | Never |
|---|---|---|
| `latest.json` | every reading kept: `gated`, `unhealthy` (no proxy container, not running, `/ready` failed) or `unknown` (Docker, `culvert/proxy:pinned` or the check could not be read; with the tag unreadable no check runs) | |
| `last_good.json` | the check passed with nothing changing around it, on an image with a `<proxy_repo>@sha256:…` reference that `image_allowlist` admits | removed or overwritten by a failed, unknown or dropped reading |

`GET /v1/status` gains `runtime_health` (absent when off):

| `state` | Meaning |
|---|---|
| `gated` | the image running now passed the check at the last reading |
| `ungated` | the image running now has not passed the check yet: no reading so far, or the last one was of another image (an upgrade or a hand retag since) |
| `unhealthy` | the last reading found no proxy, a stopped one, or a failed `/ready` |
| `unknown` | Docker or the check could not be read, or the evidence files could not |
| `stale` | no reading for three intervals |

`last_good` names the image id, its reference and digest, and when it passed.
The observer itself never restores anything; only the opt-in runtime recovery
below acts, and only on an image this agent installed. Container ids are not
reported.

The admin console shows the same state and the last-known-good image in the
Support view's maintenance-agent panel, read through `GET
/api/maintenance-agent` (`runtime_health`, absent when the agent's observer is
off). To be paged, subscribe a webhook to `maint_agent_runtime_unhealthy` (see
"Runtime alerts" below).

### Runtime recovery (`runtime_recovery`)

Off by default, and accepted only with `runtime_health_interval` on. With
`runtime_recovery = "restore_last_gated"`, when the image an upgrade of this
agent installed fails the check 3 readings in a row (same container, same
image), the agent puts back the image that upgrade replaced, as its own
operation `runtime.recover` (other state-changing requests get 409 while it
runs). It does so only when every condition holds on fresh reads:

- the fixed tag is on the running image, and this agent installed it (its last
  verified upgrade, or a kept upgrade record of its own);
- the image it replaced passed the check before, is local, has a
  `<proxy_repo>@sha256:…` reference `image_allowlist` admits, and declares a
  data-epoch range that includes the data's (an unlabelled image is never
  restored);
- fewer than 2 recoveries were begun for that install.

It then retags, recreates, checks `/ready` and verifies by image id, exactly as
the startup reconcile finishes an interrupted rollback; a crash in between is
finished by the next start with `reconcile_on_startup = "converge"`. Anything
else is reported and changes nothing. A hand retag or a hand `compose up` is
never acted on. See `packaging/culvert-maint/config.example.toml` and contract
AGT-010.

`GET /v1/status` gains `runtime_recovery` (absent when off): the policy, the
`threshold` and how many failed readings in a row have been seen
(`not_ready_streak`), whether a recovery is `running`, and the `last` attempt:
`outcome` (`refused` (nothing begun), `recovered` or `failed`), its `reason`,
when, the image ids and, when an operation was begun, its `op_id`. The admin
console shows it in the same Support panel, read through `GET
/api/maintenance-agent` (`runtime_recovery`; a policy or outcome the console
does not know is shown as `unknown`). To be paged, subscribe a webhook to
`maint_agent_runtime_recovery` (see "Runtime alerts" below).

### Seeing the recovery policy in effect

The four keys above that decide what the agent does by itself
(`reconcile_on_startup`, `resume_interrupted_gate`, `runtime_health_interval`,
`runtime_recovery`) are read once, when the agent starts. To see the values
the running agent actually uses, without reading `config.toml` and working out
the defaults yourself:

- **Admin console**: Support view, Maintenance Agent panel, **Recovery
  policy**. Any role that can open the Support view can see it; admins can
  also change it (next section).
- **Admin API**: `GET /api/maintenance-agent` → `policy`.
- **On the host**: `GET /v1/status` on the agent socket → `policy`.

For each key it shows:

| Field | Meaning |
|---|---|
| `effective` | the value the agent runs with now. `runtime_health_interval` is a duration such as `5m0s`, or `off` |
| `source` | `config` when `config.toml` sets the key; `overlay` ("console" in the panel) when an admin set it from the console; `default` when neither does and the value is the default of the agent version shown (`agent_version`). A default can change with an agent upgrade, as `reconcile_on_startup` and `resume_interrupted_gate` did |
| `configured` | the value `config.toml` sets; absent ("not set" in the panel) when it does not |
| `pending` | the value the NEXT agent start runs with, present only when a console change made since this start makes it differ ("Next start" in the panel) |

Agents with the console write path also report `policy_lock` (the host's
lock, below) and `overlay`: `state` (`none`, `pending`: changed since this
start; `applied`: in effect; `invalid`: ignored at this start; `locked`:
ignored under `policy_lock`), `revision`, `written_at`, and for an invalid
overlay a fixed `reason` code.

`config_digest` is the SHA-256 of the `config.toml` the agent loaded when it
last started. The values only change when the agent restarts: if you edited
`config.toml` since, compare `sha256sum /etc/culvert-maint/config.toml` with
the digest. If they differ, the panel still shows the old values; restart the
agent (`sudo systemctl restart culvert-maint`) to apply the edit.

The console shows a value it does not recognise (from a newer agent) as
`unknown`. An agent older than this view reports no `policy`, and the panel
says so instead of guessing. Host settings such as `allow_peers`, the socket,
`state_dir`, the compose files, the health endpoint and `interrupted_settle`
are deliberately not shown.

### Changing the recovery policy from the console

An admin can change the same four keys from the console (Support view,
Maintenance Agent panel, **Change the recovery policy**), or with `PUT
/api/maintenance-agent/policy` (admin role, `confirm: true`; see the API
reference). Viewers and operators cannot. Only these values are offered:

| Key | Values |
|---|---|
| `reconcile_on_startup` | `converge`, `off` |
| `resume_interrupted_gate` | `true`, `false` (`true` only with `converge`) |
| `runtime_health_interval` | `off`, `1m`, `5m`, `15m`, `1h`, `6h`, `24h` |
| `runtime_recovery` | `off`, `restore_last_gated` (only with the observer on) |

"Remove the console value" puts a key back to what `config.toml` or the agent
default says. Nothing else can be changed remotely: no host setting, no
`interrupted_settle`, no threshold or attempt cap, and not the lock itself.

**It takes effect when the agent next starts.** The agent writes the change to
`/var/lib/culvert-maint/policy/overlay.json` and changes nothing in the
running process; the panel shows the new value under "Next start" until then.
The console never restarts the agent: the change applies at the next host
restart, agent upgrade, or `sudo systemctl restart culvert-maint`.

**The host stays in charge** through the root-owned `config.toml`:

- a key set there (uncommented) is pinned: the console shows it as "set on
  the host" and the agent refuses a change to it (`key_pinned_by_host`);
- `policy_lock = true` refuses every console change (`policy_locked`) and
  makes the agent ignore the overlay at start. It can only be set in
  `config.toml`.

The shipped example leaves all four keys and the lock commented out, so a
default install lets admins manage all four.

**Before you confirm**, read what the dialog says:

- Turning on `runtime_recovery` or turning `reconcile_on_startup` off asks you
  to type the key's name.
- Turning `reconcile_on_startup` or `resume_interrupted_gate` off while the
  agent reports interrupted operations: the next start with it off
  permanently ends those operations' resume chain, so that start and every
  later one will not resume or finish them; resolve them first (see
  [above](#after-the-agent-stops-during-an-upgrade-or-rollback)). The API
  answers a `resume_chain_break` warning, also when the agent could not read
  its journal and the answer is unknown.
- Turning `runtime_health_interval` off turns the agent's health store off:
  the next start records no image provenance for runtime recovery
  (`provenance_off` warning), so a later runtime recovery may have nothing it
  is allowed to restore.

Every attempt, refused or not, is in the console's audit log
(`maint_agent.policy.update`). The agent records each change in its own
`audit.jsonl` before writing it (`policy.update`, with the verified peer UID
and the console user marked unverified), and at the next start records
`policy.applied` (or `policy.overlay_invalid`). A change is not a
configuration version: a configuration rollback does not undo it. The agent
accepts one change per 10 seconds, and a change made from another tab since
you loaded the panel is refused (`revision_conflict`); reload and retry.

If the overlay file cannot be used at start (corrupt, unknown key, a value
that is no longer valid, written by a newer agent), the agent ignores it as a
whole, runs on `config.toml` and the defaults, reports `overlay.state =
invalid` with the reason, audits it once and keeps serving; the
`maint_agent_policy_invalid` alert fires. Save a new change (or delete the
file on the host) to clear it.

Downgrading the agent below this version: the older agent ignores the overlay
and runs on `config.toml`; remove `policy_lock` from `config.toml` first (an
older agent refuses to start with a key it does not know). The console then
reports that the agent cannot apply console changes. Wiping `state_dir`
removes the overlay.

### Runtime alerts

Webhook events (Alerts panel, or `POST /api/alerts/webhooks`) report the two
features above, the startup recovery verdict and the recovery policy. Except
for `maint_agent_policy_changed`, which the console sends when an admin saves
a change, nothing is read from the agent unless a webhook subscribes to one of
them; then the admin console reads
`GET /v1/status` at the agent's own `runtime_health_interval` (never more often
than once a minute; every 5 minutes when the observer is off), on the node
where the agent runs.

| Event | Fires | Again |
|---|---|---|
| `maint_agent_runtime_unhealthy` | when the agent reports the running proxy image `unhealthy` (no proxy, stopped, `/ready` failing) or `stale` (no reading for three intervals) | only after the agent has reported the image `gated`, or another image, in between |
| `maint_agent_runtime_recovery` | for each runtime recovery that `recovered` or `failed`, and for a refusal (nothing was changed) | a refusal: only for a different reason or image, or after another outcome |
| `maint_agent_recovery_required` | when the agent reports `recovery_required`: an interrupted or failed upgrade, rollback or restore that it could not prove safe and that needs you (see [above](#after-the-agent-stops-during-an-upgrade-or-rollback)). The page names up to three of the operations | only after the agent has reported `recovery_required` false, or stopped reporting it, in between. A restart of the console while it is still true reports it once more. With `reconcile_on_startup = "off"` the agent does not report `recovery_required`, so this event does not fire; the panel still lists the interrupted operations |
| `maint_agent_policy_changed` | when an admin saves a recovery-policy change from this console (keys, who, revision; it takes effect at the next agent start) | for every saved change |
| `maint_agent_policy_invalid` | when the agent reports its overlay `invalid` (ignored at start; `config.toml` and the defaults apply). The page carries the fixed reason code | only after the agent has reported another overlay state in between |

A page is used up only when it reaches a webhook: a condition that began
before anything subscribed is reported once a webhook subscribes.

A recovery restarts the proxy, and with it the console that sends these
alerts. The restarted console therefore reports an attempt it sees for the
first time when the attempt is less than an hour old, so a restart of the
console within the hour after an attempt reports it once more. An attempt
made while the console is running is reported whatever its age when it is
read: the console reads the agent at the agent's `runtime_health_interval`,
which can be up to 24 hours. A console image that predates these alerts sends
neither.

`maint_agent_recovery_required` is the main application's channel only. The
agent reports the same thing without the main application: its log
(`WARNING recovery_status=recovery_required`), `state_dir/recovery_status.json`
and `culvert-maint --recovery-status` (ADR-0068 Phase 1). Monitor that too: the
main application runs in the proxy container whose image may be the one at
fault. With an agent that reports its recovery summary, the event also fires
under `reconcile_on_startup = "off"`, and an agent restart does not page a
standing episode again.

### After the agent stops during a restore

A restore (`POST /v1/restores/commit`) and a data rollback (`POST /v1/rollbacks`
with `mode=data`) run the same steps: a read-only preflight, `docker compose
down`, the restore's commit command, `docker compose up -d`, a health gate. An
agent that dies between them leaves the proxy **down**. The next start reports
the operation in the same three places as above — `interrupted_operations`, the
operation itself (`failed` / `agent_restart_interrupted`, no longer `404`), one
audit entry — and, as for an upgrade, **changes nothing**: it does not start
the stack, repeat the restore or undo it. That holds with
`reconcile_on_startup = "converge"` too (`recovery_required`, reason
`restore_window_manual` or, for a data rollback, `data_window_manual`).

Such an entry has `docker_state: data_indeterminate` (no image tag was
involved) and these fields, all derived from what the agent recorded before
each step:

| `restore_stage` | The operation stopped… | `stack_touched` | `data_changed` | `previous_state` |
|---|---|---|---|---|
| `admitted`, `preflight` | before it asked Docker to stop anything | `false` | `no` | `in_place` |
| `stopping` | after asking Docker to stop the stack, before the commit command | `true` | `no` | `in_place` |
| `committing` | after starting the commit command; its result was never recorded | `true` | `unknown` | `recoverable_at_next_proxy_start_or_manual` |
| `commit_failed` | after the commit command returned an error, before the stack was started again | `true` | `unknown` | `recoverable_at_next_proxy_start_or_manual` |
| `committed`, `starting`, `started` | after the commit command returned success, before the health gate passed | `true` | `yes` | `kept_in_backup_dir` |
| `unrecorded` | at a point the record does not give (written by, or passed through, an agent version that did not record it) | absent | `unknown` | `unknown` |

`stack_touched` is what the operation did, not what Docker says now: read
`compose_stack_up` for that. `restart_safe` says, in a sentence, what happens
if you start the proxy now, and `operator_action` what to do. In short:

- **`data_changed: no`** — the data directory is as it was. If the proxy is
  down, submit the restore again (it stops, restores, starts and health-gates
  the stack) or start the stack yourself.
- **`data_changed: unknown`** — the agent cannot tell whether the data
  directory holds its previous content, the restored content or an unfinished
  swap. `commit_failed` is in this group on purpose: the command normally puts
  the previous content back itself, but the agent sees the same error when the
  command was cut off by the stage timeout (its container keeps running and may
  still commit) or could not put the content back. First make sure no `cli`
  container of the compose project is still running (`docker ps -a`). On the
  shipped Docker Compose deployment, starting the proxy — or submitting the
  restore again — then settles it: an unfinished in-place restore is undone
  before the data directory is read, or the proxy refuses to start and its log
  says why; `/data/.restore/last-outcome.json` says `committed` or
  `rolled_back`. With a proxy image that predates the in-place restore, or a
  data directory that is not a volume mount point, follow
  [Recovering from an interrupted restore](docker-compose-backup-restore.md#8b-recovering-from-an-interrupted-restore-risk-005)
  **before** starting anything.
- **`data_changed: yes`** — the restore committed; the previous content is kept
  in the restore's backup directory (`--list-restore-leftovers`). Nobody has
  health-gated the proxy on the restored data. If it is down, start the stack
  and check it. Do not submit the restore again only to start the stack: it
  would restore the same backup a second time.

Before starting the stack by hand in any of these cases, check
`GET /v1/status`: if an interrupted upgrade or image rollback is listed too, or
`pinned_tag.image_id` is not the image you expect to run, deal with that first.
`docker compose up -d` starts whatever image the fixed tag is on, with no health
check, and with the proxy down there is no running image for
`pinned_tag.matches_running` to compare it with.

The entry stays until a later restore or data rollback commits **and** passes
its health gate (that operation's result lists it under
`superseded_interrupted_ops`, and the audit log gets a
`<kind>:interrupted_superseded` entry), or until a later upgrade or image
rollback succeeds. A restore never clears the entry of an interrupted upgrade
or image rollback: it does not re-pin the image tag.

A restore whose commit succeeded but could not be recorded in the agent's
journal ends `failed` with `failure_reason: command_error`, a
`run_cli_restore_commit` stage output that says the data directory was
replaced, and `result.restore_committed: true`. The stack is still started and
health-gated. Do not repeat that restore because it "failed".

If the agent will not start and its log says `another culvert-maint process
holds the instance lock on state_dir …`, a second agent is configured with the
same `state_dir` (for example a manual run beside the systemd unit). Only one
agent may own a state directory, in every mode (ADR-0062): stop the other
process; the lock is released the moment it exits.

If the agent will not start and its log says
`journal: refusing to serve — journal: corrupt record <op_id>.json`, a journal
file under `<state_dir>/reconcile/` is unreadable. The agent stops rather than
ignore an operation it cannot classify. Move that file aside, start the agent,
and check `culvert/proxy:pinned` against the running container before the next
upgrade.

If the agent will not start and its log has a line that begins
`journal: refusing to serve — op <op_id> holds an open command intent
("compose up")` (or `("compose down")`) and says `that cannot be recorded in
its journal record`, the agent was killed in the middle of a `docker compose`
command and now cannot write to `<state_dir>/reconcile/` (disk full, read-only
file system, wrong ownership). It stops rather than report an interruption it
cannot mark as seen. Each attempt to start first removes the agent's own
expired operation logs, which may be enough on a full disk; if not, free space
or fix the directory by hand. The agent then starts by itself (systemd retries
it) and reports the operation. Check `culvert/proxy:pinned` and the running
container yourself in the meantime.

If that line instead contains `was written by a newer agent version`, the
directory is not the problem: the agent was downgraded while an operation of
the newer version was inside a `docker compose` command. Start the newer
version again; it resolves the record.

If the file named is `00000000000000000000000001.json`, it is not corrupt
either: it is the **intent fence**. It stands in the journal while an
upgrade, rollback or restore is inside a `docker compose` command, and, if the
agent dies in that command, until an agent of this version or later has started
once. An older agent version refuses to start on it, because it would report
the interrupted operation without recording that it had looked. So after an
agent died in the middle of an operation, **start the current version once
before downgrading the agent**; it removes the file by itself. Do not delete
it by hand. If the journal also holds a corrupt record (see above), fix or
move that record first; the intent fence then clears at the next start.

If the file named is `00000000000000000000000000.json`, it is not corrupt: it
is the **downgrade fence** (ADR-0062). A newer agent writes it while the
journal holds a record that only an agent of that version or later can read
safely, so an older agent refuses to start instead of acting on a record it
would misread. Do not delete it. Start the newer agent again (or upgrade);
it removes the fence by itself once those records are resolved. A record a
newer agent wrote is also never rewritten or retired by an agent that knows
the fence: it is shown in status with `recovery_required` and reason
`record_from_newer_agent` until an agent of the right version handles it.

## Retrying a request after the agent restarts (`idempotency_key`)

A request that carries an `idempotency_key` is recorded under
`<state_dir>/idempotency/` before the agent starts it, and its outcome is
recorded when it finishes. The record is scoped to the calling peer and the
operation kind, and kept for the idempotency window (24h, or
`operation_timeout` if that is longer). Sending the same request again with the
same key, before or after an agent restart:

| The first request … | The retry gets |
| --- | --- |
| is still running (same agent process) | `200`, the same `op_id`, `deduped: true` |
| finished (succeeded or failed) | `200`, the same `op_id` and its recorded state. `GET /v1/operations/{op_id}` returns the recorded result. Nothing is run. |
| was admitted, then the agent stopped before recording an outcome | `200`, the same `op_id`, `state: failed`, `failure_reason: agent_restart_interrupted`, `outcome: unknown`. **Nothing is run again.** |
| used the same key for the same kind with a different body | `422 idempotency_key_reused`, naming the original `op_id`. Nothing is run. |

`outcome: unknown` means what it says: the operation may have run partly, fully
or not at all. Check the state it was meant to change (for a backup, whether the
archive exists; for a restore, the stack and its data), then submit the request
with a **new** `idempotency_key` to run it. For an interrupted upgrade or
rollback the section above still applies, and the retry returns that same
interrupted operation.

This is not exactly-once execution. An agent that dies after an operation's
last step and before its outcome is written reports the operation as unknown
even though it completed. It is never reported as succeeded, and never run
again under the same key.

Limits:

- A request **without** an `idempotency_key` is never recorded or deduplicated;
  after a restart `GET /v1/operations/{op_id}` for it returns 404, as before.
- At most 1024 records are kept; beyond that the oldest finished one is dropped
  early, and a retry of its key is then treated as a new request.
- If the record directory cannot be read or written, requests with a key are
  refused (`503 idempotency_store_unavailable`) and run nothing; requests
  without a key are served. One unreadable record refuses only its own key
  (`409 idempotency_record_unreadable`) until the window passes.

## What this does **not** do

- It does **not** mount `/var/run/docker.sock` into any container.
- It does **not** open a network port on the agent.
- It does **not** widen the agent's authz, and adds to the sudoers allowlist
  only fixed, path-bound commands (for `restore_prior`, one read-only
  `compose ps -a` listing).

## Remote / multi-host Maintenance Agents

This UDS path is for the **CP-local** agent. Reaching an agent on another host
needs an authenticated network endpoint (`CULVERT_MAINT_AGENT_URL=https://…`),
which requires the agent to grow a TLS listener with mTLS/token auth — tracked
in `roadmap/release-management-https-agent-spec.md`.
