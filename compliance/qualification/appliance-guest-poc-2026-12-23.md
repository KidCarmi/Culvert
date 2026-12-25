# Ubuntu vs Debian appliance guest — PoC report

Date: 2026-12-23. Baseline: PR #1528 head `4524311ba9743abcf9df05e9955e2842eb48168c`.
PoC branch (local only): `claude/exp-debian-ova-poc`, head `479dd1e11`.
The paths below name raw evidence (logs, package lists, built images) kept in the
working directory of the experiment. That evidence is not in this repository and the
experiment branch is not pushed; this report is the durable record of what was measured.

## 1. Outcome

Both guests were built and booted. **Preliminary recommendation: QUALIFY_DEBIAN**
— continue qualifying the Debian guest in isolation; Ubuntu stays the
production appliance. The evidence supports "Debian is buildable from the same
pipeline and boots the same application stack under QEMU". It does not support
migration: nothing ran on ESXi, each guest had one first boot, and 19 of the
27 qualification items have no evidence at all on either guest.

| | Ubuntu 24.04 (baseline) | Debian 13 (PoC) |
|---|---|---|
| OVA built | yes | yes |
| OVA size | 2,443,161,600 B | 1,160,714,240 B (48 %) |
| VMDK populated size (OVF) | 5,267,431,424 B | 2,440,224,768 B |
| Root filesystem used, as built | 1.98 GB | 1.26 GB |
| Root filesystem used, after first boot | 2.62 GB | 1.89 GB |
| Packages | 680 | 375 (329 names in common) |
| dpkg Installed-Size total | 1,557,929 KiB | 866,529 KiB |
| Kernel | 7.0.0-56-generic (HWE) | 6.12.111+deb13-amd64 |
| initramfs | 41,179,046 B, 669 modules | 42,540,852 B, 640 modules |
| Running services after first boot | 22 | 16 |
| Failed units after first boot | `fwupd-refresh.service` | none |
| Warm boot to login prompt (host s, 3 runs) | 76.3 / 82.1 / 68.0 | 59.9 / 57.0 / 54.2 |
| Warm boot, `systemd-analyze` total | 116.2 / 135.6 / 117.0 s | 84.6 / 103.2 / 87.5 s |
| Warm boot, stack ready (guest uptime) | 328 / 316 / 283 s | 209 / 253 / 231 s |

All timings are **QEMU TCG (no KVM), AHCI disk, one host**. They are not
comparable to production and say nothing about ESXi. The direction (Debian
faster) was consistent across three interleaved runs; the magnitude is not a
production figure.

Application payload is identical in both artifacts (from the two
`build-info.json` files): index digest `sha256:238ba99b…0347e`, ClamAV sidecar
image `sha256:ea362f9b…3bfd`, baked archive SHA-256s equal, cosign verified,
Docker 29.9.0 / containerd 2.4.1 / Compose 5.6.0. The two OVF descriptors
differ only in file sizes, the `OperatingSystemSection`, names and commit.

## 2. What was not done, and what compromises the evidence

- **No ESXi, no vCenter, no `ovftool`.** OVF checking was "well-formed XML and
  `.mf` digests match". No VMware compatibility claim is made for either guest.
- **TCG only** (`/dev/kvm` absent).
- **Harness disk bus is AHCI, not the OVF's LSI Logic.** QEMU's `mptsas1068`
  presented no disk to either built guest nor to the stock Ubuntu and Debian
  cloud images, so it is a harness limitation; `pvscsi` hung after GRUB. The
  storage path the appliance ships with was therefore never exercised. The
  initramfs module check (mptspi, mptsas, vmw_pvscsi present) passed on both.
- **First boot needed a harness intervention on both guests.** See §6.
- **Baseline build carries one sandbox-only change** (`12-baseline-sandbox-only.patch`):
  Ubuntu's `http://` apt sources are fetched over `https://` during the build
  and restored afterwards, because the libguestfs guest has no DNS here. Its
  `build-info.json` therefore says `git_dirty: true`. Not in the branch.
- **The Debian OVA was built from `3b7b09f2f`, not the branch head.** The two
  later commits move two file references into a helper and add tests and a
  document. Not rebuilt.
- **The Ubuntu OVA was built from the PR head, not from the PoC branch.** That
  the branch leaves the Ubuntu build unchanged rests on
  `TestDebianOverlay_DefaultBuildIsTheUbuntuBuild` and the existing suite, not
  on a second Ubuntu build.
- **The builds overlapped in time**, so build durations (Ubuntu 83m51s,
  Debian 41m58s) are not a comparison.
- No host was blocked; nothing was worked around. One page could not be
  captured: Broadcom's open-vm-tools compatibility page returned only a
  JavaScript shell (`web/broadcom-ovt.txt`), so the VMware-side support
  statement for Debian 13 is **not researched**.
- Tooling was installed in the sandbox to do this (qemu, libguestfs,
  shellcheck, genisoimage, a host kernel for the libguestfs appliance): `02-tool-install.log`.

## 3. Step 1 — Ubuntu-specific assumptions

Full table (25 rows, each marked built / inspected / read): `30-ubuntu-assumptions.md`.
The ones that needed code:

1. Base image verification: Ubuntu has GPG-signed `SHA256SUMS`; Debian
   publishes `SHA512SUMS` with **no signature** (four signature names → 404).
2. `apt -o Acquire::Snapshot=` is Ubuntu's snapshot service; Debian needs
   explicit `snapshot.debian.org` sources.
3. Kernel: `linux-image-virtual-hwe-24.04` and the GA-chain purge.
4. snapd purge and pin.
5. Docker repo path and version suffixes.
6. `Unattended-Upgrade::Allowed-Origins "${distro_id}:${distro_codename}-security"`
   matches nothing on Debian.
7. `ubuntu-text` Plymouth renderer and theme selection by alternative.
8. `part-resize /dev/sda 1 -34` fails on Debian's GPT.
9. Packages Ubuntu's image ships and Debian's does not: open-vm-tools,
   nftables, gpg, plymouth.
10. Reviewed network-module list is kernel-specific.
11. OVF `ovf:id="94" vmw:osType="ubuntu64Guest"`.

Not needing code: netplan + networkd, cloud-init, AppArmor, systemd-resolved,
systemd-timesyncd and unattended-upgrades are all present on Debian's cloud
image. `culvert-os-update`, `culvert-net` and first boot ran unmodified (the
update path was never executed).

## 4. Step 2 — Debian inputs

| Item | Value | Source |
|---|---|---|
| Current stable | Debian 13 "trixie", point release 13.8 (2026-11-21) | `web/debian-releases.txt`, `web/deb-stable-Release` |
| Image | `debian-13-generic-amd64-20261001-2618.qcow2` | `web/trixie-serial-index.txt` |
| SHA-256 / SHA-512 | `07f9fe05…5263` / `6f0f9333…841d`, matching published `SHA512SUMS` | `dl/` |
| Flavour | `generic`. `genericcloud`'s kernel lacks `mptspi`, `mptsas`, `e1000`, `e1000e`, `vmwgfx` | `base-inspect/` |
| Snapshot | `snapshot.debian.org` at `20261002T120000Z` (same instant as the Ubuntu pin) | `web/snapshot-debian.txt` |
| Docker | `download.docker.com/linux/debian`, trixie; all four pinned versions exist; key file byte-identical to the Ubuntu one | `web/docker-debian-trixie-Packages`, `web/docker-*.gpg.asc` |
| Kernel | `linux-image-amd64` → 6.12.111+deb13 | build log |

Consequence of the snapshot choice: the Debian build applied 8 package
upgrades over its 2026-10-01 image; Ubuntu applied 191. Debian security
updates newer than the snapshot are taken from the live security archive, as
on Ubuntu.

## 5. Step 3/4 — capability and implementation

Probe: `01-capability-probe.txt`. Docker daemon present, 50 GB free, no KVM,
all six hosts answered 200.

Implementation is an overlay manifest plus conditionals keyed on
`GUEST_OS_FAMILY` (default `ubuntu`). 12 files, +806 −8 against the PR head.
Described in `appliance/build/DEBIAN-POC.md` on the experiment branch.

Checks on the branch head (`20-go-test-branch.log`): `shellcheck -x` clean on
the four scripts; `boot-splash_test.sh` passes with default parameters;
`go vet` clean; the appliance Go tests pass, including seven new
`TestDebianOverlay_*` tests. Not run: the full Go suite, golangci-lint, the
boot-splash mock test with Debian parameters.

## 6. Step 5 — build and boot evidence

Build logs: `10-build-ubuntu.log`, `11-build-debian.attempt2.log` (earlier
failed attempts kept alongside, named by cause). Artifacts and inventories:
`out-ubuntu/`, `out-debian/`. As-built filesystem probes:
`built-inspect/*.probe.txt`. Package lists and differences: `evidence/`.
Boot logs: `qemu/logs/`. Harness: `harness/boot.sh`, `harness/seed/user-data`.

**First boot (one run each).** Both reached "provisioning complete", both
containers healthy, `/health` 200, management UI 200, `/ready` rows identical:
`admin_ui, ca, clamav, config_snapshot_validator, geoip, saas_feed,
session_secret, yara = ok; policy_loaded = fail` (setup wizard not run).

**It did not get there unaided on either guest.** A release-mode build of this
PR head bakes the ClamAV sidecar as `culvert/clamav:1.5.4-culvert.1`; the
compose file that first boot installs out of the signed v1.0.259 image asks
for `clamav/clamav:1.4`. With no registry reachable the pull fails and
`install.sh` exits (`qemu/logs/debian-firstboot.attempt2-release-bundle-clamav-ref-mismatch.serial.log`).
The harness then tags the baked image under the wanted name and the unit's own
retry completes. Same on Ubuntu. This is independent of the guest OS, but it
means **offline first boot is not demonstrated for the PR's release-mode build**
and may deserve a look on PR #1528 itself — I did not investigate whether a
real release would pair matching versions.

Because of the intervention, first-boot duration (≈720 s on both) measures
the harness, not the guests.

**Differences seen at runtime**

| | Ubuntu | Debian |
|---|---|---|
| Extra listeners | none | LLMNR 5355/tcp+udp on all addresses (`systemd-resolved`); input policy drops it |
| sshd | socket-activated | daemon |
| Services running only here | cron, fwupd, ModemManager, multipathd, polkit, rsyslog, udisks2 | ssh |
| Journal noise | `fd0` I/O errors (harness floppy), fwupd-refresh failure | `systemd-ssh-generator` AF_VSOCK error on each reload |
| `cloud-init.service` | exists | does not exist (`cloud-init-network.service`); the first-boot unit's `After=` on it is inert |
| Unattended-upgrades origins | Ubuntu `-security` + ESM | Debian `-security` |
| open-vm-tools | 13.0.10, enabled, inactive under QEMU | 12.5.0, enabled, inactive under QEMU |
| nftables ruleset | active, 32 lines | active, 32 lines |
| Maintenance agent | not installed (needs egress) | not installed (needs egress) |
| apt components | main universe restricted multiverse | main |
| firmware / microcode packages | none | none |

Selected versions: OpenSSL 3.0.13 vs 3.5.7; OpenSSH 9.6 vs 10.0; systemd 255
vs 257; cloud-init 26.2 vs 25.1.4; netplan 1.1.2 on both; apt 2.8 vs 3.0.
Debian's `ca-certificates` is 20250419 against Ubuntu's 20261130 — the host
trust store is older; whether that matters to anything the host (not the
containers) fetches was not examined.

## 7. Step 6 — licensing and trademark (research; not legal advice)

**Canonical** — https://canonical.com/legal/intellectual-property-policy (`web/ubuntu-ip-policy.txt`)

> "You can redistribute Ubuntu, but only where there has been no modification to it."

> "Any redistribution of modified versions of Ubuntu must be approved, certified or provided by Canonical if you are going to associate it with the Trademarks. Otherwise you must remove and replace the Trademarks and will need to recompile the source code to create your own binaries."

> "If you need us to approve, certify or provide modified versions for redistribution you will require a licence agreement from Canonical, for which you may be required to pay."

> "You cannot use the Trademarks in software titles."

The appliance is a modified Ubuntu image (packages added and removed, kernel
changed, configuration applied) redistributed commercially, with the OVA file
name, OVF and product text naming Ubuntu. On the policy's wording that is
either a Canonical agreement or a rebuild from source without the marks.
Whether it applies as written to this product is a question for counsel or
Canonical; I found no answer in the repository.

**Debian** — https://www.debian.org/trademark (`web/debian-trademark.txt`)

> "Please note that it is not the goal of this policy to limit commercial activity around Debian."

> "You cannot use Debian trademarks in a company or organization name or as the name of a product or service."

> "You cannot use Debian trademarks in any way that suggests an affiliation with or endorsement by the Debian project or community, if the same is not true."

Debian's policy has no clause restricting redistribution of modified binaries.
The PoC's file name `culvert-appliance-…-debian-13.ova` and OVF text are
descriptive use; a product would want that reviewed against "name of a product".

**What still binds on Debian** — https://www.debian.org/CD/vendors/legal (`web/debian-cdvendors.txt`)

> "Pointing to a third party FTP server is not sufficient because of two issues: The customer's claim for the complete and corresponding source is against the distributor, not against any third party…"

So: GPL/LGPL corresponding source (or a written offer) for every shipped
binary, from Culvert; per-package copyright notices (372 `copyright` files are
in the image); Docker Engine's Apache-2.0 notices; and the same obligations
for the container images, which do not change with the host OS. The snapshot
pin makes the exact source set recoverable, but relying on
snapshot.debian.org is the third-party pointer the page rejects.

Non-free firmware: Debian's official media may include it since GR 2022/003
(https://www.debian.org/vote/2022/vote_003). The built image has **no**
firmware or microcode package and only `main` enabled (measured).

**Options**

| | Option | Evidence here | Open |
|---|---|---|---|
| A | Ubuntu + Canonical authorization | Policy says an agreement exists and may cost | Terms, price, whether it covers customer-side updates |
| B | Ubuntu under a Canonical "validated" model | Nothing: the policy text captured does not describe such a model | Whether it exists for appliances — not researched |
| C | Debian appliance | Built and booted (this PoC) | Everything in §9; unsigned base image; LTS is not the security team |
| D | Customer's OS + installer | `install.sh` already detected "debian (debian family)" and ran on both guests | Loses the hardened, pre-provisioned image; support matrix grows |
| E | Other bases | Research only — see below | — |

E, research only, nothing built: **Alpine** — "The main repository is
typically supported for 2 years" (`web/alpine-releases.txt`); musl, no
systemd, so first boot, networking and update tooling would be rewritten.
**Flatcar** — container-focused, immutable, publishes a VMware image and an
LTS channel (`web/flatcar-releases.txt`); no apt, different provisioning
(Ignition), so equally a rewrite. **AlmaLinux / Rocky** — long support (`web/almalinux-release-notes.txt`, `web/rocky-version-guide.txt`); dnf, SELinux and NetworkManager instead of apt, AppArmor
and netplan. None was evaluated beyond these pages.

## 8. Step 7 — operations

| | Ubuntu 24.04 | Debian 13 |
|---|---|---|
| Free security support ends | May 2029 | 2028-08-09 (security team: "will support a stable distribution for three years after its release") |
| Extended | ESM to May 2034 (Ubuntu Pro, paid); Legacy add-on to May 2039 | LTS to 2030-06-30, free, but "Debian LTS is not handled by the Debian Security and Release teams"; ELTS (commercial, third party) to 2035-06-30 |
| Kernel | HWE 7.0 on 24.04.5; HWE kernels roll, so the kernel line changes during the release's life | 6.12 LTS for the whole release |
| Docker Engine support | listed (22.04, 24.04, 26.04, 26.10) | listed ("Debian Trixie 13 (stable)", "Debian Bookworm 12 (oldstable)") |
| open-vm-tools in archive | 13.0.10 | 12.5.0 |
| unattended-upgrades | 2.9.1, `Allowed-Origins` | 2.12, `Origins-Pattern`; policy file rewritten, blacklist identical (test-enforced) |
| Snapshot archive | snapshot.ubuntu.com, apt-native | snapshot.debian.org; needs `check-valid-until=no` for old snapshots |
| Base image signature | GPG | none |

Sources: `web/ubuntu-release-cycle.txt`, `web/ubuntu-kernel-lifecycle.txt`,
`web/debian-releases.txt`, `web/debian-security-faq.txt`, `web/debian-lts-wiki.txt`,
`web/docker-install-*.txt`, `web/debian-ovt.txt`.

The lifecycle point cuts against Debian: its free, security-team-backed
window ends about nine months before Ubuntu's, and an appliance on Debian
would need a release upgrade (or LTS reliance) sooner.

## 9. Qualification items

"QEMU" = seen under QEMU/TCG with the AHCI harness, on both guests unless
noted. Everything is **UNTESTED on ESXi**.

| Item | State |
|---|---|
| OVF validation | UNTESTED — only XML well-formedness and `.mf` digests; no schema, `ovftool` or ESXi. Debian `osType=debian10_64Guest` never accepted by anything |
| Import | UNTESTED |
| First boot | QEMU, one run each, with the §6 intervention |
| DHCP | QEMU user-mode DHCP only |
| Static IP | UNTESTED (no OVF properties, no `culvert-net` use) |
| DNS | UNTESTED (resolver configured; no resolution possible in the sandbox) |
| NTP | UNTESTED (`NTP=yes`, never synchronised) |
| Console management | UNTESTED (`culvert-console-host.service` running; never used) |
| Onboarding | UNTESTED (wizard pending on both) |
| Certificate creation | QEMU: `/ready` `ca=ok`, UI served on 9090. Nothing inspected |
| Docker startup | QEMU, first boot + 3 warm boots each |
| Container init | QEMU: both containers healthy, 4 boots each |
| Readiness | QEMU: `/ready` 200, `policy_loaded=fail` as expected before setup |
| ClamAV readiness | QEMU: `clamav=ok`, container healthy — with the tagged image |
| Proxy function | UNTESTED (probe through :8080 returned 502; no egress) |
| Policy | UNTESTED |
| TLS inspection | UNTESTED |
| Persistence | QEMU, partial: provisioning state and stack survived 3 power cycles each. No data written and checked |
| Maintenance agent | UNTESTED — not installed on either guest (needs egress) |
| Updates | UNTESTED — timers enabled, origins resolved; no update ever ran |
| Signed catalog | UNTESTED |
| Backup/restore | UNTESTED |
| Upgrade/rollback | UNTESTED |
| Offline install | NOT DEMONSTRATED — failed unaided on both (§6) |
| Interrupted-operation recovery | UNTESTED by design; incidentally, the first-boot unit failed once and its retry completed, on both |
| Disk-full handling | UNTESTED |
| Shutdown/reboot | QEMU: 4 clean power-offs each. In-guest reboot UNTESTED |
| VMware guest integration | UNTESTED (open-vm-tools enabled, correctly inactive under QEMU) |

Also unverified on Debian specifically: the boot splash's appearance, UEFI
boot, the mechanically derived network-module lists, and the eight gaps listed
in `DEBIAN-POC.md`.

## 10. Recommendation

**QUALIFY_DEBIAN.** Reasons, limited to what was produced:

- For: the same pipeline builds it with ~800 added lines and no change to the
  Ubuntu default; the application payload is bit-for-bit the same; the guest
  is about half the size, has fewer running services and no failed unit; the
  policy text quoted in §7 puts a condition on the current distribution model
  that Debian's does not.
- Against migrating now: zero ESXi evidence; shorter free support window;
  unsigned base image; older open-vm-tools; an extra listener; first boot
  observed once; no update, upgrade, backup or recovery path exercised.
- Not decided by this work: whether the Canonical policy actually requires
  action for this product. If it does not, the remaining case for Debian is
  footprint, which alone would not justify a migration.

Next steps that would change the picture: import both OVAs on ESXi with the
shipped LSI Logic controller; run the lifecycle harness against the Debian
guest; get the Canonical question answered.
