package main

// memory_backstop_cgroup_chaos138_test.go — CHAOS-138.
//
// The GOMEMLIMIT backstop existed to turn a large config-apply into GC
// pressure instead of an OOM kill. It read the cgroup MOUNT ROOT, not the
// limit governing this process, so on every layout where the cgroup mount is
// not virtualized — Docker on a cgroup-v1 host, Kubernetes, nested
// containerization — it read the host's "unlimited" sentinel, concluded
// "uncapped", never called debug.SetMemoryLimit, and reported that posture as
// diagOK.
//
// The detection was the one part of this file with no test. The original
// suite said so in as many words: TestInitMemoryBackstop_OperatorPinned
// "exercises the one code path of initMemoryBackstop that does not depend on
// reading real cgroup files". The untested part was the wrong part. These
// tests exist because cgroupRoot/procSelfCgroup are now seams.
//
// Every case carries a DIFFERENTIAL ORACLE: rootOnlyProbe reproduces the
// pre-fix logic exactly, so each test states both what the probe now finds and
// what the old one did, and a future change that quietly reverts to a
// root-only read fails on the oracle rather than on a hand-written constant.

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

const (
	// v1Unlimited is the sentinel a cgroup-v1 mount ROOT reports: this exact
	// value was read from a live container while investigating CHAOS-138.
	v1Unlimited = "9223372036854771712"
	// liveNestedLimit is the real cap that same container carried on the
	// process's OWN cgroup — 13.35 GiB — which the pre-fix probe could not
	// see. Kept as a fixture so the measurement in the review is executable.
	liveNestedLimit = int64(14338412544)
)

// withCgroupTree points the probe's two filesystem seams at a synthetic tree
// and restores them afterwards (the global-test cleanup rule in AGENTS.md and
// conventions.md). Returns the tree root.
//
// files maps a path RELATIVE to the tree root to its contents, so a case reads
// as the cgroupfs layout it is describing. procSelf is the /proc/self/cgroup
// body; an empty string means the file does not exist at all.
func withCgroupTree(t *testing.T, procSelf string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(full), err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}
	procPath := filepath.Join(dir, "proc-self-cgroup")
	if procSelf != "" {
		if err := os.WriteFile(procPath, []byte(procSelf), 0o600); err != nil {
			t.Fatalf("write proc: %v", err)
		}
	} else {
		procPath = filepath.Join(dir, "absent", "proc-self-cgroup")
	}

	prevRoot, prevProc := cgroupRoot, procSelfCgroup
	t.Cleanup(func() { cgroupRoot, procSelfCgroup = prevRoot, prevProc })
	cgroupRoot, procSelfCgroup = dir, procPath
	return dir
}

// rootOnlyProbe is the PRE-CHAOS-138 detection, verbatim in behaviour: read
// the v2 mount root, and if that file exists return whatever it says without
// consulting v1 or any nested path. It is the differential oracle — never
// production code.
func rootOnlyProbe() (int64, bool) {
	if b, err := os.ReadFile(filepath.Join(cgroupRoot, "memory.max")); err == nil {
		if n, ok := parseCgroupMemLimit(string(b)); ok {
			return n, true
		}
		return 0, false
	}
	if b, err := os.ReadFile(filepath.Join(cgroupRoot, "memory", "memory.limit_in_bytes")); err == nil {
		if n, ok := parseCgroupMemLimit(string(b)); ok {
			return n, true
		}
	}
	return 0, false
}

// TestCHAOS138_V1NestedLimitWasInvisible is the regression itself, built from
// the layout measured in a live container: cgroup v1, the mount root carrying
// the unlimited sentinel, and the real cap on the process's own nested cgroup.
func TestCHAOS138_V1NestedLimitWasInvisible(t *testing.T) {
	const nested = "/process_api/01a25d11/claude-code-bash"
	withCgroupTree(t,
		"9:name=systemd:/\n8:pids:/process_api/cc-shell\n4:memory:"+nested+"\n0::/\n",
		map[string]string{
			"memory/memory.limit_in_bytes":               v1Unlimited,
			"memory/process_api/memory.limit_in_bytes":   v1Unlimited,
			"memory" + nested + "/memory.limit_in_bytes": fmt.Sprint(liveNestedLimit),
		})

	// The oracle: this is what shipped, and it is why the backstop was absent.
	if lim, ok := rootOnlyProbe(); ok {
		t.Fatalf("oracle broken: the pre-fix root-only probe should have found NO limit here, got %d", lim)
	}

	p := probeCgroupMemoryLimit()
	if p.Limit != liveNestedLimit {
		t.Errorf("probe found %d, want the real nested cap %d — the limit on this process's own cgroup must be the one that counts", p.Limit, liveNestedLimit)
	}
	if !strings.Contains(p.Source, nested) {
		t.Errorf("source %q does not name the nested cgroup that carries the cap; an operator cannot verify the row without it", p.Source)
	}
	if !p.Read {
		t.Error("Read must be true: candidate files were readable")
	}
}

// TestCHAOS138_V2NestedLimitWasInvisible is the same failure on cgroup v2
// without a cgroup namespace, which is the Kubernetes shape.
func TestCHAOS138_V2NestedLimitWasInvisible(t *testing.T) {
	const nested = "/kubepods.slice/kubepods-burstable.slice/culvert-dp"
	const cap2 = int64(2) << 30
	withCgroupTree(t, "0::"+nested+"\n", map[string]string{
		"memory.max":                "max",
		"kubepods.slice/memory.max": "max",
		nested[1:] + "/memory.max":  fmt.Sprint(cap2),
	})

	if _, ok := rootOnlyProbe(); ok {
		t.Fatal("oracle broken: root reads \"max\", so the pre-fix probe must find nothing")
	}
	p := probeCgroupMemoryLimit()
	if p.Limit != cap2 {
		t.Errorf("probe found %d, want %d from the pod's own cgroup", p.Limit, cap2)
	}
}

// TestCHAOS138_TightestAncestorWins pins the semantic the old code inverted.
// A limit on an ancestor binds every descendant, so the effective cap is the
// SMALLEST on the path to the root — and the root is the loosest point of that
// path, which is exactly the one the old probe read.
func TestCHAOS138_TightestAncestorWins(t *testing.T) {
	const nested = "/parent/child"
	const parentCap = int64(512) << 20
	const childCap = int64(4) << 30
	withCgroupTree(t, "0::"+nested+"\n", map[string]string{
		"memory.max":              "max",
		"parent/memory.max":       fmt.Sprint(parentCap),
		"parent/child/memory.max": fmt.Sprint(childCap),
	})

	p := probeCgroupMemoryLimit()
	if p.Limit != parentCap {
		t.Errorf("probe chose %d; the tighter ANCESTOR limit %d binds this process and must win over the child's %d",
			p.Limit, parentCap, childCap)
	}
	if !strings.Contains(p.Source, "parent") || strings.Contains(p.Source, "child") {
		t.Errorf("source %q must name the ancestor whose limit was chosen", p.Source)
	}
}

// TestCHAOS138_NamespacedRootStillWorks is the no-regression control. Under a
// cgroup namespace (Docker's default on a cgroup-v2 host) the mount root IS
// this process's cgroup, which is why reading the root alone looked correct.
// Adding candidates must not break the layout that already worked.
func TestCHAOS138_NamespacedRootStillWorks(t *testing.T) {
	const cap2 = int64(1) << 30
	withCgroupTree(t, "0::/\n", map[string]string{"memory.max": fmt.Sprint(cap2)})

	lim, ok := rootOnlyProbe()
	if !ok || lim != cap2 {
		t.Fatalf("oracle: the pre-fix probe DID work in this layout, got (%d,%v)", lim, ok)
	}
	p := probeCgroupMemoryLimit()
	if p.Limit != cap2 {
		t.Errorf("probe found %d, want %d — the namespaced layout must still resolve", p.Limit, cap2)
	}
}

// TestCHAOS138_UndeterminedIsNotNoLimit is the observability half. "There is
// no cap" and "I could not find the cap" had collapsed into one OK row, which
// is what let a capped node report healthy with no backstop.
func TestCHAOS138_UndeterminedIsNotNoLimit(t *testing.T) {
	t.Run("nothing readable is undetermined and WARNs", func(t *testing.T) {
		withCachedMemoryBackstopState(t)
		withCgroupTree(t, "", nil) // no cgroup files at all, no /proc/self/cgroup
		p := probeCgroupMemoryLimit()
		if p.Read {
			t.Fatal("no candidate file exists, so Read must be false")
		}
		memoryBackstopState.Store(noLimitBackstopStatus(p))
		if got := loadMemoryBackstopStatus().Mode; got != memBackstopUndetermined {
			t.Errorf("mode %q, want %q", got, memBackstopUndetermined)
		}
		c := checkMemoryBackstop()
		if c.Status != diagWarn {
			t.Errorf("status %q, want warn: an unknown cap with no backstop is not an OK posture", c.Status)
		}
		if c.OperatorAction == "" {
			t.Error("a warn row must carry an operator action (diagnostics.go contract)")
		}
	})

	t.Run("readable but uncapped stays an honest OK", func(t *testing.T) {
		withCachedMemoryBackstopState(t)
		withCgroupTree(t, "0::/\n", map[string]string{"memory.max": "max"})
		p := probeCgroupMemoryLimit()
		if !p.Read || p.Limit != 0 {
			t.Fatalf("want readable-with-no-limit, got %+v", p)
		}
		memoryBackstopState.Store(noLimitBackstopStatus(p))
		if got := loadMemoryBackstopStatus().Mode; got != memBackstopNotDetected {
			t.Errorf("mode %q, want %q", got, memBackstopNotDetected)
		}
		if c := checkMemoryBackstop(); c.Status != diagOK {
			t.Errorf("status %q, want ok — a bare host with no cap is a normal posture", c.Status)
		}
	})
}

// TestCHAOS138_ActiveRowNamesItsSource: the row reported a number an operator
// had no way to check. Naming the file it came from makes it verifiable.
func TestCHAOS138_ActiveRowNamesItsSource(t *testing.T) {
	withCachedMemoryBackstopState(t)
	memoryBackstopState.Store(memoryBackstopStatus{
		Mode: memBackstopActive, SoftMiB: 800, ContainerMiB: 1000,
		Source: "/sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes",
	})
	c := checkMemoryBackstop()
	if c.Status != diagOK {
		t.Errorf("status %q, want ok", c.Status)
	}
	for _, want := range []string{"800 MiB", "1000 MiB", "/docker/abc/"} {
		if !strings.Contains(c.Message, want) {
			t.Errorf("message %q must contain %q", c.Message, want)
		}
	}
}

// TestCHAOS138_CgroupPathCannotEscapeTheMount: the cgroup path reaches
// os.ReadFile, and a cgroup name can carry an operator-chosen container or
// systemd unit name, so the join is checked rather than trusted.
func TestCHAOS138_CgroupPathCannotEscapeTheMount(t *testing.T) {
	for _, rel := range []string{"/../../etc", "/..", "/a/../../.."} {
		if got := cgroupFilePath("/sys/fs/cgroup", rel, "memory.max"); got != "" {
			t.Errorf("cgroupFilePath(%q) = %q, want \"\" — a path leaving the mount must yield no candidate", rel, got)
		}
	}
	if got := cgroupFilePath("/sys/fs/cgroup", "/docker/abc", "memory.max"); got != "/sys/fs/cgroup/docker/abc/memory.max" {
		t.Errorf("a legitimate nested path must still resolve, got %q", got)
	}
}

// TestCHAOS138_ParseProcSelfCgroup covers the two line shapes that name a
// memory cgroup, including a co-mounted v1 controller list, and the hybrid
// host that exposes both.
func TestCHAOS138_ParseProcSelfCgroup(t *testing.T) {
	cases := []struct {
		name, in, wantV2, wantV1 string
	}{
		{"v2 only", "0::/kubepods/pod1\n", "/kubepods/pod1", ""},
		{"v1 only", "4:memory:/docker/abc\n", "", "/docker/abc"},
		{"v1 co-mounted controllers", "5:cpu,memory,cpuacct:/docker/abc\n", "", "/docker/abc"},
		{"hybrid exposes both", "0::/unified\n4:memory:/docker/abc\n", "/unified", "/docker/abc"},
		{"no memory controller", "3:cpuset:/x\n7:blkio:/\n", "", ""},
		{"malformed lines ignored", "garbage\n:\n4:memory:/ok\n", "", "/ok"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v2, v1 := parseProcSelfCgroup(c.in)
			if v2 != c.wantV2 || v1 != c.wantV1 {
				t.Errorf("parseProcSelfCgroup = (%q,%q), want (%q,%q)", v2, v1, c.wantV2, c.wantV1)
			}
		})
	}
}

// TestCHAOS138_AncestorPathsRejectRelative: a non-absolute cgroup path is not
// something to go reading files from.
func TestCHAOS138_AncestorPathsRejectRelative(t *testing.T) {
	for _, bad := range []string{"", "   ", "relative/path", "x"} {
		if got := cgroupAncestorPaths(bad); got != nil {
			t.Errorf("cgroupAncestorPaths(%q) = %v, want nil", bad, got)
		}
	}
	got := cgroupAncestorPaths("/a/b/c")
	want := []string{"/a/b/c", "/a/b", "/a", "/"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v (tightest first)", got, want)
		}
	}
}

// TestCHAOS138_InitSetsTheBackstopFromTheNestedLimit drives the real
// initMemoryBackstop over the measured layout, which is the end-to-end claim:
// the backstop ENGAGES where it previously did not. GOMEMLIMIT is cleared so
// the operator-pinned short circuit does not hide the detection.
func TestCHAOS138_InitSetsTheBackstopFromTheNestedLimit(t *testing.T) {
	withCachedMemoryBackstopState(t)
	t.Setenv("GOMEMLIMIT", "")
	const nested = "/docker/abcdef"
	const cap2 = int64(2) << 30
	withCgroupTree(t, "4:memory:"+nested+"\n", map[string]string{
		"memory/memory.limit_in_bytes":               v1Unlimited,
		"memory" + nested + "/memory.limit_in_bytes": fmt.Sprint(cap2),
	})

	// initMemoryBackstop installs a REAL soft limit on this test process.
	// Capture and restore it, or a 1.6 GiB cap would throttle every test that
	// runs after this one (SetMemoryLimit(-1) reads without setting).
	prevLimit := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(prevLimit) })

	initMemoryBackstop()

	st := loadMemoryBackstopStatus()
	if st.Mode != memBackstopActive {
		t.Fatalf("mode %q, want %q — the backstop must engage on a capped cgroup-v1 node", st.Mode, memBackstopActive)
	}
	if want := (cap2 / 100 * memoryBackstopFraction) >> 20; st.SoftMiB != want {
		t.Errorf("soft limit %d MiB, want %d MiB (%d%% of the cap)", st.SoftMiB, want, memoryBackstopFraction)
	}
	if st.ContainerMiB != cap2>>20 {
		t.Errorf("container limit %d MiB, want %d MiB", st.ContainerMiB, cap2>>20)
	}
	if !strings.Contains(st.Source, nested) {
		t.Errorf("source %q must name the nested cgroup", st.Source)
	}
}

// TestCHAOS138_CapTooSmallStillRefusesAndNamesTheSource: the smallest
// containers are the ones most likely to OOM, and the refusal to install a
// thrash-inducing limit there is deliberate. It must stay a WARN, and it must
// now say which cgroup the too-small cap came from.
func TestCHAOS138_CapTooSmallStillRefusesAndNamesTheSource(t *testing.T) {
	withCachedMemoryBackstopState(t)
	t.Setenv("GOMEMLIMIT", "")
	withCgroupTree(t, "0::/\n", map[string]string{"memory.max": fmt.Sprint(int64(100) << 20)})

	initMemoryBackstop()

	st := loadMemoryBackstopStatus()
	if st.Mode != memBackstopCapTooSmall {
		t.Fatalf("mode %q, want %q", st.Mode, memBackstopCapTooSmall)
	}
	c := checkMemoryBackstop()
	if c.Status != diagWarn || c.OperatorAction == "" {
		t.Errorf("got %+v, want warn with an operator action", c)
	}
	if !strings.Contains(c.Message, "memory.max") {
		t.Errorf("message %q must name the cgroup file the too-small cap came from", c.Message)
	}
}

// TestCHAOS138_MembershipIsResolvedAgainstTheMountRoot: /proc/self/cgroup names
// a path from the HIERARCHY root, while the files live under the MOUNT, which
// may show only a subtree (a container given a bind mount of its parent
// cgroup). Membership /parent/worker under a mount of /parent is /worker.
func TestCHAOS138_MembershipIsResolvedAgainstTheMountRoot(t *testing.T) {
	const cap2 = int64(2) << 30
	for _, tc := range []struct {
		name, membership, mountDir, mountRoot, fstype, file string
	}{
		{"v2", "0::/parent/my worker\n", "", `/parent`, "cgroup2", "my worker/memory.max"},
		{"v1", "4:memory:/parent/worker\n", "memory", `/parent`, "cgroup", "memory/worker/memory.limit_in_bytes"},
		{"escaped_root", "0::/my parent/worker\n", "", `/my\040parent`, "cgroup2", "worker/memory.max"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := withCgroupTree(t, tc.membership, map[string]string{tc.file: fmt.Sprint(cap2)})
			withMountinfo(t, fmt.Sprintf("41 23 0:29 %s %s rw,relatime - %s %s rw\n",
				tc.mountRoot, filepath.Join(dir, tc.mountDir), tc.fstype, tc.fstype))
			if p := probeCgroupMemoryLimit(); p.Limit != cap2 {
				t.Errorf("limit = %d (read=%v), want %d: the cap on this process's own cgroup was not found", p.Limit, p.Read, cap2)
			}
		})
	}
}

// TestCHAOS138_AMembershipOutsideTheMountIsNotSomebodyElsesCgroup is the
// control: a directory that merely shares the name must not lend its cap.
func TestCHAOS138_AMembershipOutsideTheMountIsNotSomebodyElsesCgroup(t *testing.T) {
	dir := withCgroupTree(t, "0::/worker\n", map[string]string{
		"memory.max": "max", "worker/memory.max": fmt.Sprint(int64(2) << 30),
	})
	withMountinfo(t, "41 23 0:29 /parent "+dir+" rw - cgroup2 cgroup2 rw\n")
	if p := probeCgroupMemoryLimit(); p.Limit != 0 || !p.Read {
		t.Errorf("limit = %d from %q (read=%v), want none: /parent/worker is another cgroup", p.Limit, p.Source, p.Read)
	}
}

func withMountinfo(t *testing.T, content string) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "mountinfo")
	if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := procSelfMountinfo
	t.Cleanup(func() { procSelfMountinfo = prev })
	procSelfMountinfo = f
}
