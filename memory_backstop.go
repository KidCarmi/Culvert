package main

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
)

// memory_backstop.go — GOMEMLIMIT soft memory backstop (panel review P0-2).
//
// Applying a large ConfigSnapshot on a Data Plane node is a build-then-swap
// operation: ReplaceFeedEntries builds the new blocklist maps while the old
// ones are still live, on top of the freshly-unmarshaled slices and the wire
// buffer. A legitimate 2 M-host snapshot peaks a few hundred MiB.
//
// SCOPE OF PROTECTION (important — do not over-claim): Go's soft memory limit
// makes the runtime GC harder as the heap approaches the limit. It reclaims
// GARBAGE — the wire buffer, the decompression buffer, the unmarshaled input
// slice once the maps are built, and the OLD maps once the swap completes. It
// CANNOT reclaim memory that is still REACHABLE, so it does not shrink the
// instant during the swap when the old maps, the new maps, and the input slice
// are all live at once (~410–470 MiB at 2 M hosts). GOMEMLIMIT therefore turns
// a transient-garbage spike into GC pressure instead of an OOM, and buys
// headroom around the reachable peak — but it is NOT a substitute for sizing a
// DP node above that reachable peak. See docs/operator/cluster-config-capacity.md
// for the minimum-memory sizing guidance at 2 M; a true bound would require a
// streaming/chunked apply that never holds both maps (a documented follow-up).
//
// initMemoryBackstop sets debug.SetMemoryLimit to ~80% of the detected
// container memory limit, UNLESS the operator already pinned GOMEMLIMIT (the Go
// runtime honors that env var itself at startup, so we must not override an
// explicit choice). If no finite limit governs this process it is a no-op — we
// never guess a limit from total host RAM, which could throttle a legitimately
// large deployment.
//
// WHICH CGROUP (CHAOS-138 — this is the part that was wrong). The limit that
// governs this process is NOT necessarily the one at the cgroup mount ROOT.
// Docker on a cgroup-v1 host does not virtualize the cgroup mount, and neither
// does Kubernetes: the container sees the full host hierarchy, the mount root
// reports the kernel's "unlimited" sentinel, and the real cap sits on the
// NESTED path named by /proc/self/cgroup (/docker/<id>,
// /kubepods/.../<container>). Reading only the root therefore concluded
// "uncapped" on an entire class of hosts, left debug.SetMemoryLimit uncalled,
// and reported that posture as OK.
//
// So the probe resolves this process's OWN cgroup path and walks it UP to the
// root, taking the TIGHTEST finite limit it finds — which is the effective
// limit, because a limit on any ancestor binds every descendant. The mount-root
// files stay in the candidate set: under a cgroup NAMESPACE (Docker's default
// on a cgroup-v2 host) the root is this process's own cgroup, which is why
// reading it alone used to appear correct. Taking the minimum over the union
// is right in both layouts and cannot be loosened by adding a candidate.

const memoryBackstopFraction = 80 // percent of the container limit

// Outcome enums for memoryBackstopStatus.Mode, surfaced read-only via
// checkMemoryBackstop (the /api/diagnostics operator contract).
const (
	memBackstopOperatorPinned = "operator_pinned"
	memBackstopActive         = "active"
	memBackstopNotDetected    = "not_detected"
	memBackstopCapTooSmall    = "cap_too_small"
	// memBackstopUndetermined is NOT memBackstopNotDetected. "Not detected"
	// means the cgroup hierarchy was readable and carries no finite limit on
	// this process's path to the root — a normal bare-host posture, and an
	// honest OK. "Undetermined" means NO candidate file could be read at all,
	// so whether this node is capped is UNKNOWN. Collapsing the two is what
	// let a capped node report OK with no backstop (CHAOS-138): the row that
	// exists to confirm backstop posture could not distinguish "there is no
	// cap" from "I could not find the cap".
	memBackstopUndetermined = "undetermined"
)

// memoryBackstopStatus is the outcome of the one-shot initMemoryBackstop
// decision, cached for the diagnostics handler. The zero value (Mode=="")
// means the startup probe has not run yet (e.g. a unit-test process).
type memoryBackstopStatus struct {
	Mode         string
	SoftMiB      int64  // populated only for memBackstopActive
	ContainerMiB int64  // populated for memBackstopActive and memBackstopCapTooSmall
	Pinned       string // raw operator-set GOMEMLIMIT value, only for memBackstopOperatorPinned
	// Source is the cgroup file the limit was read from, for memBackstopActive
	// and memBackstopCapTooSmall. An operator could not previously check the
	// reported number against reality; naming the file makes the row verifiable
	// with one cat.
	Source string
}

// memoryBackstopState holds the cached result of initMemoryBackstop.
// atomic.Value gives race-free reads from the diagnostics handler without
// locking, mirroring storageWritableState (diagnostics.go).
var memoryBackstopState atomic.Value

// loadMemoryBackstopStatus returns the cached startup decision, or the zero
// value if initMemoryBackstop has not run yet. Read-only; never re-probes.
func loadMemoryBackstopStatus() memoryBackstopStatus {
	return memoryBackstopStatusFrom(&memoryBackstopState)
}

// memoryBackstopStatusFrom is loadMemoryBackstopStatus's body over an explicit
// cache, split out unchanged so a test can read a cache nothing has stored to.
// The process-global cache is empty only until the first Store, so in a test
// binary its not-yet-run branch ran only when a diagnostics read happened to
// come before every memory-backstop test (the coverage-equivalence audit saw
// it flip with the shuffle order).
func memoryBackstopStatusFrom(state *atomic.Value) memoryBackstopStatus {
	if v := state.Load(); v != nil {
		if s, ok := v.(memoryBackstopStatus); ok {
			return s
		}
	}
	return memoryBackstopStatus{}
}

// initMemoryBackstop wires the soft memory limit. Safe to call once at startup.
func initMemoryBackstop() {
	if v := strings.TrimSpace(os.Getenv("GOMEMLIMIT")); v != "" {
		// Operator set it explicitly; the runtime already applied it.
		logger.Printf("MemoryBackstop: GOMEMLIMIT=%s set by operator; leaving runtime limit as-is", sanitizeLog(v))
		memoryBackstopState.Store(memoryBackstopStatus{Mode: memBackstopOperatorPinned, Pinned: v})
		return
	}
	probe := probeCgroupMemoryLimit()
	if probe.Limit <= 0 {
		memoryBackstopState.Store(noLimitBackstopStatus(probe))
		return
	}
	limit := probe.Limit
	soft := limit / 100 * memoryBackstopFraction
	// Guard against a pathologically small cap producing a limit that would
	// GC-thrash the process to a halt.
	const minSoftLimit = 128 << 20 // 128 MiB
	if soft < minSoftLimit {
		logger.Printf("MemoryBackstop: container limit %d MiB (from %q) too small for a safe soft limit; not set",
			limit>>20, sanitizeLog(probe.Source))
		memoryBackstopState.Store(memoryBackstopStatus{
			Mode: memBackstopCapTooSmall, ContainerMiB: limit >> 20, Source: probe.Source,
		})
		return
	}
	debug.SetMemoryLimit(soft)
	logger.Printf("MemoryBackstop: soft memory limit set to %d MiB (%d%% of the %d MiB limit read from %q) — config-apply pressure degrades to GC, not OOM",
		soft>>20, memoryBackstopFraction, limit>>20, sanitizeLog(probe.Source))
	memoryBackstopState.Store(memoryBackstopStatus{
		Mode: memBackstopActive, SoftMiB: soft >> 20, ContainerMiB: limit >> 20, Source: probe.Source,
	})
}

// noLimitBackstopStatus logs and classifies the two ways the probe can come
// back without a limit. They are different operator situations and the split
// is the point: a readable hierarchy with no cap is fine, an unreadable one is
// an unknown.
func noLimitBackstopStatus(probe memLimitProbe) memoryBackstopStatus {
	if !probe.Read {
		logger.Printf("MemoryBackstop: NO cgroup memory-limit file could be read (%d candidate paths under %q, from /proc/self/cgroup and the mount root); "+
			"soft limit NOT set and this node's memory cap is UNKNOWN — set GOMEMLIMIT explicitly if this node is capped",
			probe.Candidates, sanitizeLog(cgroupRoot))
		return memoryBackstopStatus{Mode: memBackstopUndetermined}
	}
	logger.Printf("MemoryBackstop: cgroup hierarchy readable and no finite memory limit on this process's own cgroup path or any ancestor; " +
		"soft limit not set (set GOMEMLIMIT to enable)")
	return memoryBackstopStatus{Mode: memBackstopNotDetected}
}

// checkMemoryBackstop reports the outcome of the GOMEMLIMIT soft memory
// backstop decision made once at startup (initMemoryBackstop) as an
// OperatorContract row. Read-only — it never re-probes cgroup files or
// touches debug.SetMemoryLimit; it only reflects the cached decision so an
// admin can confirm backstop posture from the Diagnostics panel instead of
// grepping startup logs.
func checkMemoryBackstop() OperatorContractCheck {
	st := loadMemoryBackstopStatus()
	switch st.Mode {
	case memBackstopOperatorPinned:
		return OperatorContractCheck{
			Code:    "memory_backstop",
			Status:  diagOK,
			Message: fmt.Sprintf("operator-pinned GOMEMLIMIT=%s in effect (Culvert leaves it as-is)", st.Pinned),
		}
	case memBackstopActive:
		return OperatorContractCheck{
			Code:   "memory_backstop",
			Status: diagOK,
			Message: fmt.Sprintf("soft memory limit set to %d MiB (%d%% of the %d MiB limit read from %s)",
				st.SoftMiB, memoryBackstopFraction, st.ContainerMiB, sanitizeLog(st.Source)),
		}
	case memBackstopCapTooSmall:
		return OperatorContractCheck{
			Code:   "memory_backstop",
			Status: diagWarn,
			Message: fmt.Sprintf("memory limit (%d MiB, from %s) is too small for a safe soft backstop; none was set",
				st.ContainerMiB, sanitizeLog(st.Source)),
			OperatorAction: "Raise the container memory limit, or set GOMEMLIMIT explicitly if a smaller pinned limit is intentional.",
		}
	case memBackstopNotDetected:
		return OperatorContractCheck{
			Code:    "memory_backstop",
			Status:  diagOK,
			Message: "no finite memory limit on this process's cgroup path or any ancestor; soft backstop not set (expected outside a memory-capped container — set GOMEMLIMIT to opt in)",
		}
	case memBackstopUndetermined:
		return OperatorContractCheck{
			Code:           "memory_backstop",
			Status:         diagWarn,
			Message:        "no cgroup memory-limit file could be read, so this node's memory cap is unknown and no soft backstop was set",
			OperatorAction: "Set GOMEMLIMIT explicitly (to ~80% of this node's memory cap) so a large config-apply degrades to GC pressure instead of an OOM kill.",
		}
	default:
		return OperatorContractCheck{
			Code:    "memory_backstop",
			Status:  diagOK,
			Message: "memory backstop status unavailable — startup probe has not run",
		}
	}
}

// cgroupRoot, procSelfCgroup and procSelfMountinfo are the filesystem inputs to the probe.
// Vars, not consts, so this file's white-box tests can point them at a
// synthetic cgroup tree: before CHAOS-138 the detection was the ONE part of
// this file with no test ("the one code path of initMemoryBackstop that does
// not depend on reading real cgroup files", memory_backstop_test.go), and it
// was the part that was wrong. A seam is what made the regression testable.
var (
	cgroupRoot        = "/sys/fs/cgroup"
	procSelfCgroup    = "/proc/self/cgroup"
	procSelfMountinfo = "/proc/self/mountinfo"
)

// memLimitProbe is the outcome of the cgroup memory-limit probe.
type memLimitProbe struct {
	// Limit is the TIGHTEST finite limit found across this process's own
	// cgroup, its ancestors and the mount root; 0 when none was found.
	Limit int64
	// Source is the file Limit was read from; "" when Limit is 0.
	Source string
	// Read reports whether ANY candidate file was readable. It distinguishes
	// "no cap exists" from "no cap could be found", which the diagnostics row
	// must not collapse (see memBackstopUndetermined).
	Read bool
	// Candidates is how many paths were examined, for the log line only.
	Candidates int
}

// probeCgroupMemoryLimit reads every candidate cgroup memory-limit file and
// returns the tightest finite limit among them.
//
// MINIMUM, not first-match: a limit on an ancestor cgroup binds every
// descendant, so the effective cap is the tightest one on the path to the
// root. The pre-CHAOS-138 code read the root alone, which is the LOOSEST
// point of that path and on a non-namespaced host is the host itself.
//
// An unreadable candidate is skipped rather than fatal: the candidate set
// deliberately spans two cgroup versions and two namespacing layouts, so most
// paths are expected to be absent in any given deployment.
func probeCgroupMemoryLimit() memLimitProbe {
	cands := cgroupMemLimitCandidates()
	out := memLimitProbe{Candidates: len(cands)}
	for _, c := range cands {
		b, err := os.ReadFile(c) // #nosec G304 -- path is built from kernel-reported cgroup names and containment-checked in cgroupFilePath
		if err != nil {
			continue
		}
		out.Read = true
		n, ok := parseCgroupMemLimit(string(b))
		if !ok {
			continue
		}
		if out.Limit == 0 || n < out.Limit {
			out.Limit, out.Source = n, c
		}
	}
	return out
}

// cgroupMemLimitCandidates lists the cgroup memory-limit files that could
// govern this process, deduplicated and in a stable order: the v2 and v1 mount
// roots first (the cgroup-namespaced layout, where the root IS this process's
// cgroup), then this process's own cgroup path and each ancestor, for v2 and
// then v1. Order affects only which equal-valued source is reported, never the
// limit itself, because the caller takes a minimum.
func cgroupMemLimitCandidates() []string {
	seen := make(map[string]bool, 8)
	out := make([]string, 0, 8)
	add := func(p string) {
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	v1Root := filepath.Join(cgroupRoot, "memory")
	add(filepath.Join(cgroupRoot, "memory.max"))
	add(filepath.Join(v1Root, "memory.limit_in_bytes"))

	b, err := os.ReadFile(procSelfCgroup) // #nosec G304 -- procSelfCgroup is a fixed path; a var only so tests can inject a synthetic file
	if err != nil {
		return out
	}
	v2Path, v1Path := parseProcSelfCgroup(string(b))
	// /proc/self/cgroup is relative to the HIERARCHY root, the files to the
	// MOUNT root; a mount of a subtree makes them differ.
	mi, _ := os.ReadFile(procSelfMountinfo) // #nosec G304 -- fixed path; a var only for tests. Unreadable: the paths stay as reported
	v2Path = cgroupPathInMount(v2Path, mountRootFor(string(mi), cgroupRoot))
	v1Path = cgroupPathInMount(v1Path, mountRootFor(string(mi), v1Root))
	for _, rel := range cgroupAncestorPaths(v2Path) {
		add(cgroupFilePath(cgroupRoot, rel, "memory.max"))
	}
	for _, rel := range cgroupAncestorPaths(v1Path) {
		add(cgroupFilePath(v1Root, rel, "memory.limit_in_bytes"))
	}
	return out
}

// parseProcSelfCgroup extracts this process's cgroup paths from the
// /proc/self/cgroup format, one "hierarchyID:controllers:path" per line.
//
// The unified (v2) hierarchy is the line with ID 0 and an EMPTY controller
// list. A v1 memory controller is any line whose comma-separated controller
// list contains "memory" (it can be co-mounted, e.g. "memory,swap"). A host
// can expose both (the hybrid layout), so both are returned and both are
// probed.
func parseProcSelfCgroup(content string) (v2Path, v1Path string) {
	for _, line := range strings.Split(content, "\n") {
		f := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(f) != 3 {
			continue
		}
		if f[0] == "0" && f[1] == "" {
			v2Path = f[2]
			continue
		}
		for _, c := range strings.Split(f[1], ",") {
			if c == "memory" {
				v1Path = f[2]
			}
		}
	}
	return v2Path, v1Path
}

// mountRootFor returns the root (field 4 of /proc/self/mountinfo) of the mount
// at mountPoint: which directory of the filesystem appears there. "/" when no
// mount is listed. The last match wins, because a later mount covers an
// earlier one at the same point.
func mountRootFor(mountinfo, mountPoint string) string {
	root := "/"
	for _, line := range strings.Split(mountinfo, "\n") {
		f := strings.Fields(line)
		if len(f) >= 5 && unescapeMountField(f[4]) == mountPoint {
			root = unescapeMountField(f[3])
		}
	}
	return root
}

// unescapeMountField undoes the octal escapes the kernel writes in mountinfo
// paths (space, tab, newline, backslash).
func unescapeMountField(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(s)
}

// cgroupPathInMount rewrites a hierarchy-relative cgroup path to one relative
// to the mount, whose root is mountRoot: membership /parent/worker under a
// mount of /parent is the visible directory /worker. A path outside the
// mounted subtree yields "": this process's own cgroup is not visible, a
// same-named directory under the mount would be somebody else's, and only the
// mount root answers.
func cgroupPathInMount(p, mountRoot string) string {
	if p == mountRoot {
		return "/"
	}
	if rel, ok := strings.CutPrefix(p, strings.TrimSuffix(mountRoot, "/")+"/"); ok {
		return "/" + rel
	}
	return ""
}

// cgroupAncestorPaths returns p and every ancestor up to "/", tightest first.
// A relative or empty path yields nothing: /proc/self/cgroup paths are
// absolute, and anything else is not something to go reading files from.
func cgroupAncestorPaths(p string) []string {
	p = strings.TrimSpace(p)
	if p == "" || !strings.HasPrefix(p, "/") {
		return nil
	}
	cur := path.Clean(p)
	out := make([]string, 0, 4)
	for {
		out = append(out, cur)
		if cur == "/" {
			return out
		}
		parent := path.Dir(cur)
		if parent == cur {
			return out
		}
		cur = parent
	}
}

// cgroupFilePath joins a kernel-reported cgroup path under base and returns ""
// if the result would escape base.
//
// The kernel normalizes these paths, so this is containment by construction
// rather than a known hazard — but the value does reach os.ReadFile, and a
// cgroup name can carry an operator-chosen container or systemd unit name, so
// the join is checked rather than trusted.
func cgroupFilePath(base, rel, leaf string) string {
	joined := filepath.Join(base, filepath.FromSlash(rel), leaf)
	prefix := filepath.Clean(base) + string(os.PathSeparator)
	if !strings.HasPrefix(joined, prefix) {
		return ""
	}
	return joined
}

// parseCgroupMemLimit parses a cgroup memory-limit file value (v2 "memory.max"
// or v1 "memory.limit_in_bytes"). Returns (bytes,true) only for a finite,
// positive limit; the literal "max" and the kernel's unlimited sentinels yield
// (0,false). Pure — the file-reading is the caller's job so this is testable.
func parseCgroupMemLimit(raw string) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "max" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || !isFiniteMemLimit(n) {
		return 0, false
	}
	return n, true
}

// isFiniteMemLimit rejects the kernel's "unlimited" sentinels. cgroup v1 reports
// unlimited as a value near max-int64 (often 0x7FFFFFFFFFFFF000); anything at or
// above this threshold is not a real cap. Also rejects non-positive values.
func isFiniteMemLimit(n int64) bool {
	const unlimitedThreshold = int64(1) << 62 // 4 EiB — no real container is this large
	return n > 0 && n < unlimitedThreshold
}
