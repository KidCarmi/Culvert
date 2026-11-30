package main

// ha_restart_authority_round3_test.go — regressions from the third review of
// PR #2171 (ADR-0064 part C): the assertion's real peer probe (F1), the
// per-route write hold (F2), the bounded proving answer (F3), the asserted
// scope's probe-only peer and distinct term (F4), the generation-guarded
// scope save (F5), and the lows.

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ── a fake HA peer on a real gRPC listener ─────────────────────────────────

// fakeHAPeer serves HASync on a real TCP gRPC listener with a scripted
// answer, so the REAL probe (probePeerLeader: dial, deadline, classification)
// is exercised end to end.
type fakeHAPeer struct {
	addr   string
	probes atomic.Int32 // HASync calls that stated the revalidation role
}

func startFakeHAPeerOn(t *testing.T, lis net.Listener, answer func(ctx context.Context, req map[string]any) (json.RawMessage, error)) *fakeHAPeer {
	t.Helper()
	p := &fakeHAPeer{addr: lis.Addr().String()}
	srv := grpc.NewServer(grpc.MaxRecvMsgSize(maxClusterInboundMsgSize), grpc.MaxSendMsgSize(maxClusterGRPCMsgSize))
	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: configServiceName,
		HandlerType: (*controlPlaneServer)(nil),
		Methods: []grpc.MethodDesc{{MethodName: "HASync", Handler: func(_ any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
			var raw json.RawMessage
			if err := dec(&raw); err != nil {
				return nil, err
			}
			var req map[string]any
			_ = json.Unmarshal(raw, &req)
			if req["role"] == haRoleRevalidating {
				p.probes.Add(1)
			}
			return answer(ctx, req)
		}}},
	}, nil)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return p
}

func startFakeHAPeer(t *testing.T, answer func(ctx context.Context, req map[string]any) (json.RawMessage, error)) *fakeHAPeer {
	t.Helper()
	lis, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return startFakeHAPeerOn(t, lis, answer)
}

func leaderReply(term uint64) func(context.Context, map[string]any) (json.RawMessage, error) {
	return func(_ context.Context, req map[string]any) (json.RawMessage, error) {
		if req["role"] != haRoleRevalidating {
			// The joined node's standby polls: not part of these tests.
			return nil, status.Error(codes.Unavailable, "scripted peer: no bundle")
		}
		return json.Marshal(map[string]any{"leader_term": term})
	}
}

func refusal(err error) func(context.Context, map[string]any) (json.RawMessage, error) {
	return func(context.Context, map[string]any) (json.RawMessage, error) { return nil, err }
}

// newRealProbeFixture is newRevalFixture with the REAL probe against addr.
func newRealProbeFixture(t *testing.T, addr string) {
	t.Helper()
	newRevalFixture(t, addr) // restores haProbePeerLeader on cleanup
	haProbePeerLeader = probePeerLeader
	if resumeLeadershipAttempt() {
		t.Fatal("setup: the node must be revalidating")
	}
}

func downAddr(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf("127.0.0.1:%d", cpFreePort(t))
}

// ── F1: the assertion's probe never takes a live peer for a gone one ───────

// A real starting peer (the early listener a restarting promoted standby
// runs) answers CULVERT_NODE_STARTING. It is not gone: the assertion is
// refused with 409 and a retry message, and the node stays revalidating.
func TestAssertionProbe_AStartingPeerIsNotGone(t *testing.T) {
	cpInsecure(t)
	addr := downAddr(t)
	l := startCPStartingListener(cpListenerConfig{addr: addr})
	if l == nil {
		t.Fatal("the early listener did not bind")
	}
	t.Cleanup(l.stopEarlyListener)
	newRealProbeFixture(t, addr)
	code, body := postHAPromoteRaw(t)
	if globalHA.IsLeader() {
		t.Fatalf("an assertion made this node leader beside a STARTING peer (code %d %q): two leaders once it is up", code, body)
	}
	if code != http.StatusConflict || !strings.Contains(body, "not gone") || !strings.Contains(body, "Retry") || !strings.Contains(body, addr) {
		t.Errorf("the refusal must be 409, name the peer and ask for a retry; got %d %q", code, body)
	}
	assertRevalidating(t)
	if d := findAuditEntry(t, "cluster.ha-promote", "self").Detail; !strings.Contains(d, "REFUSED") {
		t.Errorf("the refused assertion must be audited; got %q", d)
	}
}

// A peer that leads and refuses this node — a disk fault (LEADER_REFUSED), a
// held publication, a token it rejects — is a live leader. A peer that answers
// a plain unmarked "not the HA leader" is the control: that one does not lead,
// and the assertion applies.
func TestAssertionProbe_ARefusingPeerIsNotGone(t *testing.T) {
	for name, c := range map[string]struct {
		err     error
		refused bool
	}{
		"leader refused":     {cpLeaderRefusedStatus("HASync", "disk fault"), true},
		"publication held":   {cpPublishNotAuthorizedStatus("HASync", "no fence"), true},
		"token rejected":     {status.Error(codes.PermissionDenied, "invalid HA token"), true},
		"control: not ready": {status.Error(codes.Unavailable, "HASync refused: this node is not the HA leader"), false},
	} {
		t.Run(name, func(t *testing.T) {
			peer := startFakeHAPeer(t, refusal(c.err))
			newRealProbeFixture(t, peer.addr)
			code, body := postHAPromoteRaw(t)
			if peer.probes.Load() == 0 {
				t.Fatal("the assertion did not probe the peer")
			}
			if c.refused {
				if code != http.StatusConflict || globalHA.IsLeader() || !strings.Contains(body, "not gone") {
					t.Fatalf("a peer answering %v must refuse the assertion; got %d %q leader=%v", c.err, code, body, globalHA.IsLeader())
				}
				return
			}
			if code != http.StatusOK || !globalHA.IsLeader() {
				t.Fatalf("control: a peer that does not lead must not block the assertion; got %d %q", code, body)
			}
		})
	}
}

// A leading peer slower than the old fixed 5 s deadline (it exports a large
// bundle, or is an older build answering with the whole bundle) is found
// leading and joined: the probe runs on the scaled HASync deadline.
func TestAssertionProbe_ASlowLeadingPeerIsJoined(t *testing.T) {
	slow := leaderReply(6)
	var up atomic.Bool // the peer comes up leading after the node's boot attempt
	peer := startFakeHAPeer(t, func(ctx context.Context, req map[string]any) (json.RawMessage, error) {
		if !up.Load() {
			return nil, status.Error(codes.Unavailable, "scripted peer: not up yet")
		}
		if req["role"] == haRoleRevalidating {
			select {
			case <-time.After(dpTightCallDeadline + time.Second):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return slow(ctx, req)
	})
	newRealProbeFixture(t, peer.addr)
	up.Store(true)
	code, body := postHAPromoteRaw(t)
	if globalHA.IsLeader() {
		t.Fatalf("an assertion made this node leader beside a slow LEADING peer (code %d %q)", code, body)
	}
	if code != http.StatusConflict || !strings.Contains(body, "term 6") || globalHA.Status().Role != "standby" {
		t.Fatalf("the slow leading peer must be joined and named; got %d %q role=%q", code, body, globalHA.Status().Role)
	}
}

// A peer that is still answering when the probe's deadline runs out, on an
// ESTABLISHED connection, is not gone either.
func TestAssertionProbe_APeerThatOutlastsTheDeadlineOnALiveConnectionIsNotGone(t *testing.T) {
	peer := startFakeHAPeer(t, func(ctx context.Context, _ map[string]any) (json.RawMessage, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	prev := haProbeDeadline
	haProbeDeadline = func() time.Duration { return 300 * time.Millisecond }
	t.Cleanup(func() { haProbeDeadline = prev })
	newRealProbeFixture(t, peer.addr)
	code, body := postHAPromoteRaw(t)
	if code != http.StatusConflict || globalHA.IsLeader() || !strings.Contains(body, "not gone") {
		t.Fatalf("a peer that answers too slowly on a live connection must refuse the assertion; got %d %q", code, body)
	}
}

// The one case the assertion is for: nothing answers at that address.
func TestAssertionProbe_ADownPeerLetsTheAssertionApply(t *testing.T) {
	newRealProbeFixture(t, downAddr(t))
	code, resp := postHAPromote(t)
	if code != http.StatusOK || !globalHA.IsLeader() || resp["asserted"] != true {
		t.Fatalf("with no peer answering the assertion must apply; got %d %v", code, resp)
	}
}

// The probe is answered by a leader of this build with its term alone: no
// state bundle (no bundle-sized deadline, no CA key export), and the prober is
// not recorded as a standby that synced. Driven through the real gRPC service
// registration on a real listener, by the real probe.
func TestHASync_ARevalidationProbeIsAnsweredWithTheTermAlone(t *testing.T) {
	haToken := leaderForSyncRecordTest(t)
	lis, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.MaxRecvMsgSize(maxClusterInboundMsgSize), grpc.MaxSendMsgSize(maxClusterGRPCMsgSize))
	registerConfigService(srv)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	globalHA.SetResyncMaterial(context.Background(), ":50051", "", "", "")

	raw, err := standbyPoll(t, map[string]any{"token": haToken, "role": haRoleRevalidating, "term": 1})
	if err != nil {
		t.Fatalf("the probe must be answered: %v", err)
	}
	var reply map[string]any
	if err := json.Unmarshal(raw, &reply); err != nil {
		t.Fatal(err)
	}
	if _, bundle := reply["config"]; bundle || reply["cluster_state"] != nil || reply["ca_key_encrypted"] != nil {
		t.Errorf("the probe reply carried state: %v", reply)
	}
	if diskStandbySynced(t) {
		t.Error("a probe recorded the prober as a standby that synced")
	}
	got := probePeerLeader(&haConfig{Token: haToken}, lis.Addr().String())
	if !got.leads || got.term != globalHA.Status().Term {
		t.Fatalf("the real probe against a real leader = %+v, want leads at term %d", got, globalHA.Status().Term)
	}
}

// ── F2: the hold covers distributed routes only ─────────────────────────────

// While revalidating, this node's own settings stay writable; what a leader
// distributes stays held.
func TestLegacyRestart_HoldRefusesOnlyDistributedRoutes(t *testing.T) {
	newRevalFixture(t, revalStandby)
	if resumeLeadershipAttempt() {
		t.Fatal("setup: the node must be revalidating")
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodPut, "/api/settings/log-level"},
		{http.MethodPost, "/api/upstream"},
		{http.MethodPost, "/api/upstream/entries"},
		{http.MethodPost, "/api/alerts/webhooks"},
		{http.MethodPost, "/api/syslog"},
		{http.MethodPost, "/api/ui-allow-ips"},
		{http.MethodPost, "/api/metrics-config"},
		{http.MethodPost, "/api/ocsp"},
		{http.MethodPost, "/api/ca/cache-clear"},
		{http.MethodPost, "/api/certs/upload"},
		{http.MethodPut, "/api/security-scan/yara/settings"},
	} {
		if w := haGateRequest(c.method, c.path); w.Code != http.StatusTeapot {
			t.Errorf("node-local %s %s = %d %q during the hold, want it to reach its handler", c.method, c.path, w.Code, w.Body.String())
		}
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/api/policy"},
		{http.MethodPost, "/api/settings/network"}, // proxy_base_url, trust_forwarded_headers
		{http.MethodPost, "/api/cluster/drain"},    // the cluster store, in the HA bundle
		{http.MethodPost, "/api/cluster/node-groups"},
		{http.MethodPut, "/api/mcp/config"},
		{http.MethodPost, "/api/idp"},
	} {
		if w := haGateRequest(c.method, c.path); w.Code != http.StatusServiceUnavailable {
			t.Errorf("distributed %s %s = %d during the hold, want 503", c.method, c.path, w.Code)
		}
	}
}

// Every mutating route of a candidate domain is classified, and no entry is
// stale: a new route cannot fall into a class by omission.
func TestHAWriteClasses_EveryCandidateRouteIsClassified(t *testing.T) {
	seen := map[string]bool{}
	for i := range uiRoutes {
		r := &uiRoutes[i]
		mutating := false
		for _, m := range r.Methods {
			mutating = mutating || m.Mutating
		}
		if !mutating || !haWriteCandidateDomains[r.Domain] {
			continue
		}
		seen[r.Path] = true
		if _, ok := haRouteClasses[r.Path]; !ok {
			t.Errorf("%s (domain %q, %s) is not classified in haRouteClasses: say whether it is distributed (which ConfigSnapshot or HA bundle field) or node-local (why)",
				r.Path, r.Domain, r.Handler)
		}
	}
	for path := range haRouteClasses {
		if !seen[path] {
			t.Errorf("haRouteClasses classifies %s, which is not a mutating route of a candidate domain", path)
		}
	}
}

// jsonFieldNames returns the JSON names of a struct type's fields.
func jsonFieldNames(typ reflect.Type) map[string]bool {
	out := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			out[name] = true
		}
	}
	return out
}

// haSnapshotFieldsNotWrittenByARoute are the ConfigSnapshot fields no admin
// route writes directly, and why.
var haSnapshotFieldsNotWrittenByARoute = map[string]string{
	"version":        "assigned by the store on publish",
	"epoch":          "the fencing epoch (HA state)",
	"updated_at":     "stamped on publish",
	"ca_fingerprint": "derived from the cluster CA (held: /api/ca/rotate, /api/cluster/ca)",
	"policy_version": "derived from the running policy store",
	"idp_profiles":   "held by haGatedIdPProfilePath (the IdP router is in the auth domain)",
}

// The classification cross-checks the distributed state itself: every named
// field exists, every ConfigSnapshot field is written by some held route (or
// is recorded as not route-written), and a node-local entry says why.
func TestHAWriteClasses_TheTableMatchesConfigSnapshotAndTheHABundle(t *testing.T) {
	snap, bundle := jsonFieldNames(reflect.TypeOf(ConfigSnapshot{})), jsonFieldNames(reflect.TypeOf(HAStateBundle{}))
	carried := map[string]bool{}
	for path, c := range haRouteClasses {
		switch {
		case len(c.carries) > 0 && c.local != "":
			t.Errorf("%s is both distributed and node-local", path)
		case len(c.carries) == 0 && strings.TrimSpace(c.local) == "":
			t.Errorf("%s is node-local without a reason", path)
		}
		for _, f := range c.carries {
			kind, name, _ := strings.Cut(f, ":")
			switch {
			case kind == "snapshot" && snap[name]:
				carried[name] = true
			case kind == "bundle" && bundle[name] && name != "config":
			default:
				t.Errorf("%s carries %q: not a ConfigSnapshot (snapshot:) or HAStateBundle (bundle:) JSON field", path, f)
			}
		}
	}
	for name := range snap {
		if !carried[name] && haSnapshotFieldsNotWrittenByARoute[name] == "" {
			t.Errorf("ConfigSnapshot field %q is written by no route classified distributed: a route that writes it is misclassified node-local, or a new field needs its route", name)
		}
	}
	for name := range haSnapshotFieldsNotWrittenByARoute {
		if !snap[name] {
			t.Errorf("haSnapshotFieldsNotWrittenByARoute names %q, which is not a ConfigSnapshot field", name)
		}
	}
}

// haPublishers are the calls that put a change on the distribution path.
var haPublishers = map[string]bool{
	"publishCurrentConfigSnapshot": true, "publishRunningPolicyChange": true,
	"publishIfRunningPolicyChangedSince": true, "withClusterPublishRejection": true,
}

// haCallGraph maps every non-test function of the package to the names it
// calls or references (function values included). Methods are keyed "M.name"
// and a selector call x.f() points at "M.f": a name-based over-approximation,
// so a reachability it finds is a lead, and one it does not find is absent.
func haCallGraph(t *testing.T) map[string]map[string]bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(pkgSourceDir(), "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	graph := map[string]map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			name := fd.Name.Name
			if fd.Recv != nil {
				name = "M." + name
			}
			out := graph[name]
			if out == nil {
				out = map[string]bool{}
				graph[name] = out
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch c := n.(type) {
				case *ast.SelectorExpr:
					out["M."+c.Sel.Name] = true
				case *ast.Ident:
					out[c.Name] = true
				}
				return true
			})
		}
	}
	return graph
}

// haReachesPublisher returns the call path from root to a publisher, if any.
func haReachesPublisher(graph map[string]map[string]bool, root string) []string {
	parent := map[string]string{root: ""}
	queue := []string{root}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		if haPublishers[n] {
			var path []string
			for x := n; x != ""; x = parent[x] {
				path = append([]string{x}, path...)
			}
			return path
		}
		for c := range graph[n] {
			if _, seen := parent[c]; seen {
				continue
			}
			if _, defined := graph[c]; defined || haPublishers[c] {
				parent[c] = n
				queue = append(queue, c)
			}
		}
	}
	return nil
}

// haRecoveryRoutes are node-local in the table because the gate never holds
// them (ha_write_gate.go: the HA recovery actions), although they publish.
var haRecoveryRoutes = map[string]bool{"/api/cluster/ha": true, "/api/cluster/ha/promote": true}

// A handler classified node-local must not reach a publisher, directly or
// through any chain of calls: reaching one is proof that its state is
// distributed.
func TestHAWriteClasses_NodeLocalHandlersDoNotPublish(t *testing.T) {
	graph := haCallGraph(t)
	found := 0
	for i := range uiRoutes {
		r := &uiRoutes[i]
		c, ok := haRouteClasses[r.Path]
		if !ok || len(c.carries) > 0 || haRecoveryRoutes[r.Path] {
			continue
		}
		if _, defined := graph[r.Handler]; !defined {
			continue
		}
		found++
		if path := haReachesPublisher(graph, r.Handler); path != nil {
			t.Errorf("%s (%s) is classified node-local but reaches a publisher: %s — its state is distributed",
				r.Handler, r.Path, strings.Join(path, " → "))
		}
	}
	if found == 0 {
		t.Fatal("found none of the node-local handlers: the scan is broken")
	}
	// The scan sees through calls: the control-plane activation reaches the
	// publish only indirectly.
	if haReachesPublisher(graph, "apiClusterMode") == nil {
		t.Fatal("the transitive scan no longer finds apiClusterMode → … → publishCurrentConfigSnapshot: it is broken")
	}
}

// ── F3: the proving answer is bounded ───────────────────────────────────────

// A leader whose resume keeps failing or hangs answers "proving" on every
// poll. The first proving answer restarts the standby's grace — a long boot
// does not promote it — but the grace still ends, and then the standby
// promotes: a stuck leader cannot block failover for ever.
func TestLegacyStandby_AStuckProvingLeaderIsStillBounded(t *testing.T) {
	p := newEligPair(t)
	advance := slClock(t)
	p.leader.serve(p.good)
	p.s.guardedSyncOnce()
	p.s.client = &DataPlaneClient{callForTest: func(context.Context, string, json.RawMessage) (json.RawMessage, error) {
		return nil, cpProvingPollStatus()
	}}
	p.s.startingSince = haStartingNow().Add(-haStartingGrace * 3) // the boot outlasted the grace
	for i := 0; i < haStandbyMaxFail*4; i++ {
		if p.s.guardedTick() || p.h.IsLeader() {
			t.Fatalf("round %d: promoted on the proving answer right after a long boot", i)
		}
		advance(5 * time.Second)
	}
	advance(haStartingGrace)
	promoted := false
	for i := 0; i < 2*haStandbyMaxFail && !promoted; i++ {
		promoted = p.s.guardedTick()
		advance(5 * time.Second)
	}
	if !promoted || !p.h.IsLeader() {
		t.Fatalf("a leader stuck answering 'proving' past the grace still blocks failover (sync_fail_count %d)", p.h.Status().SyncFailCount)
	}
}

// Once a resume a poll started has failed, the leader stops answering
// "proving": the plain starting answer, bounded by the standby's grace.
func TestLegacyRestart_AFailedProvingResumeStopsAnsweringProving(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	prev := haBootResumeAsLeader
	haBootResumeAsLeader = func(*haConfig) bool { return false } // a read-only disk, say
	t.Cleanup(func() { haBootResumeAsLeader = prev })
	for i := 0; i < 3; i++ {
		_, err := standbyPoll(t, map[string]any{"token": revalToken, "role": "standby", "term": 5})
		if !isCPStartingStatus(err) {
			t.Fatalf("poll %d: want the starting answer, got %v", i, err)
		}
		if isCPLeaderProvingStatus(err) {
			t.Fatalf("poll %d: a leader whose resume FAILED still answers 'proving'", i)
		}
	}
	haBootResumeAsLeader = prev
	if _, err := standbyPoll(t, map[string]any{"token": revalToken, "role": "standby", "term": 5}); err != nil || !globalHA.IsLeader() {
		t.Fatalf("once the fault clears the next poll must resume and be served; err=%v leader=%v", err, globalHA.IsLeader())
	}
}

// Polls during a hung resume coalesce onto one queued attempt: no goroutine
// pile-up on resumeAttemptMu, and every poll is still answered at once.
func TestLegacyRestart_PollsCoalesceOntoAHungResume(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	release := make(chan struct{})
	prev := haBootResumeAsLeader
	haBootResumeAsLeader = func(cfg *haConfig) bool { <-release; return prev(cfg) }
	var spawned, finished atomic.Int32
	haResumeAsync = func(resume func()) {
		spawned.Add(1)
		go func() { defer finished.Add(1); resume() }()
	}
	t.Cleanup(func() { haBootResumeAsLeader = prev })
	for i := 0; i < 20; i++ {
		start := time.Now()
		_, err := standbyPoll(t, map[string]any{"token": revalToken, "role": "standby", "term": 5})
		if time.Since(start) > 2*time.Second || !isCPLeaderProvingStatus(err) {
			t.Fatalf("poll %d: want an immediate proving answer while the resume is in flight; got %v", i, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := spawned.Load(); n > 2 {
		t.Fatalf("%d resume goroutines for 20 polls during a hung resume, want at most one running and one queued", n)
	}
	close(release)
	deadline := time.Now().Add(10 * time.Second)
	for finished.Load() != spawned.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !globalHA.IsLeader() {
		t.Fatal("the resume must complete once it is released")
	}
}

// ── F4: the asserted scope keeps the former peer as a probe target ─────────

func restartRevalNode(t *testing.T) {
	t.Helper()
	globalHA.Stop()
	globalHA = &HAState{}
	globalHA.SetResyncMaterial(resyncCtx(t), ":50051", "", "", "")
	resetLegacyAuthorityEvidence()
}

// A wrong assertion heals: the peer that did promote (unreachable during the
// assertion) is asked again on the next restart, found leading, and joined.
func TestAssertion_TheFormerPeerThatLeadsIsJoinedOnTheNextRestart(t *testing.T) {
	// ONE listener holds the port for the whole test (no free-then-rebind
	// window): while the peer is "down" it drops every connection, which the
	// probe sees as no answer; once it is back it serves gRPC.
	inner, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	lis := &gatedListener{Listener: inner}
	addr := inner.Addr().String()
	peer := startFakeHAPeerOn(t, lis, leaderReply(6))
	newRealProbeFixture(t, addr)
	if code, _ := postHAPromote(t); code != http.StatusOK || !globalHA.IsLeader() {
		t.Fatalf("setup: the assertion must apply while nothing answers; got %d", code)
	}
	if cfg, _ := loadHAConfig(); cfg.FormerStandbyAddr != addr || cfg.StandbyAddr != "" || cfg.StandbySynced {
		t.Fatalf("the former standby must be kept as a probe-only target; got %+v", cfg)
	}
	lis.up.Store(true) // the promoted peer is back, leading
	restartRevalNode(t)
	if !resumeLeadershipAttempt() {
		t.Fatal("the restart must decide")
	}
	if peer.probes.Load() == 0 {
		t.Fatal("the restart did not ask the former standby")
	}
	if st := globalHA.Status(); st.Role != "standby" || st.PeerAddr != addr {
		t.Fatalf("the restart must join the former standby that leads; got role=%q peer=%q", st.Role, st.PeerAddr)
	}
}

// gatedListener drops every accepted connection until up is set.
type gatedListener struct {
	net.Listener
	up atomic.Bool
}

func (l *gatedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil || l.up.Load() {
			return c, err
		}
		_ = c.Close() //nolint:errcheck // a dropped connection is the point
	}
}

// A former standby that comes back as a standby polls, is served and is
// recorded in the new scope; the probe-only target is then superseded.
func TestAssertion_TheFormerPeerThatPollsAsStandbyIsRecorded(t *testing.T) {
	newRealProbeFixture(t, downAddr(t))
	if code, _ := postHAPromote(t); code != http.StatusOK {
		t.Fatalf("setup: assertion %d", code)
	}
	if _, err := standbyPoll(t, map[string]any{"token": revalToken, "role": "standby", "term": 5, "standby_addr": revalStandby}); err != nil {
		t.Fatalf("the returning standby must be served: %v", err)
	}
	cfg, err := loadHAConfig()
	if err != nil || !cfg.StandbySynced || cfg.StandbyAddr != revalStandby || cfg.FormerStandbyAddr != "" {
		t.Fatalf("the returning standby must be recorded in the new scope; got %+v (err=%v)", cfg, err)
	}
}

// The asserted term is strictly distinct from the term the standby promotes
// to: a legacy standby seeded at T promotes to T+1.
func TestAssertion_TheTermIsDistinctFromThePeersPromotionTerm(t *testing.T) {
	p := newEligPair(t)
	p.leader.serve(p.good) // LeaderTerm 7
	p.s.guardedSyncOnce()
	seeded := p.h.Status().Term
	p.leader.down()
	for i := 0; i < 2*haStandbyMaxFail && !p.h.IsLeader(); i++ {
		p.s.guardedTick()
	}
	if !p.h.IsLeader() {
		t.Fatal("setup: the standby must promote")
	}
	promoted := p.h.Status().Term
	asserted := startAssertedScope(&haConfig{Term: seeded}).Term
	if asserted == promoted || asserted <= seeded {
		t.Fatalf("the asserted term %d collides with the standby's promotion term %d (seeded at %d)", asserted, promoted, seeded)
	}
}

// ── F5: the asserted scope save is generation-guarded ──────────────────────

// An HA transition that lands while the peer is probed — POST /api/cluster/ha
// (a fresh enable) is accepted during revalidation — persisted its own config.
// The asserted scope must not overwrite it.
func TestAssertion_AFreshEnableDuringTheProbeIsNotOverwritten(t *testing.T) {
	f := newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	var newToken string
	haProbePeerLeader = func(_ *haConfig, addr string) haPeerProbe {
		f.probes.Add(1)
		tok, err := globalHA.EnableAsLeader("cp-fresh.reval.example:50051", false)
		if err != nil {
			t.Error(err)
		}
		newToken = tok
		return haPeerProbe{addr: addr} // nothing answers
	}
	postHAPromoteRaw(t)
	cfg, err := loadHAConfig()
	if err != nil || cfg.Token != newToken || cfg.Token == revalToken || cfg.Term == 5+haAssertedTermStep {
		t.Fatalf("the asserted scope overwrote the fresh enable's config: token=%q (fresh %q) term=%d (err=%v)", cfg.Token, newToken, cfg.Term, err)
	}
}

// ── Lows ───────────────────────────────────────────────────────────────────

// The assertion is spent once its scope is saved: a resume that then fails
// does not bump the term again on the next attempt, which resumes the saved
// scope by rule 1.
func TestAssertion_IsSpentOnceItsScopeIsSaved(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	prev := haBootResumeAsLeader
	haBootResumeAsLeader = func(*haConfig) bool { return false }
	t.Cleanup(func() { haBootResumeAsLeader = prev })
	if code, _ := postHAPromoteRaw(t); code != http.StatusConflict {
		t.Fatalf("setup: the resume after the scope save must fail; got %d", code)
	}
	for i := 0; i < 3; i++ {
		resumeLeadershipAttempt() // the retry loop
	}
	haBootResumeAsLeader = prev
	if !resumeLeadershipAttempt() || !globalHA.IsLeader() {
		t.Fatal("the saved scope must resume by rule 1")
	}
	if term := globalHA.Status().Term; term != 5+haAssertedTermStep {
		t.Fatalf("term = %d after one assertion and failed retries, want %d", term, 5+haAssertedTermStep)
	}
}

// A standby's poll that resumed the node before the assertion was applied is
// reported as such: no new term, the standby kept, and the response and audit
// say so.
func TestAssertion_ReportsWhenAPollResumedTheNodeFirst(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	legacyAuthority.mu.Lock()
	legacyAuthority.standbyPollAt = time.Now() // the poll arrived just before the click
	legacyAuthority.mu.Unlock()
	code, resp := postHAPromote(t)
	if code != http.StatusOK || !globalHA.IsLeader() {
		t.Fatalf("setup: %d %v", code, resp)
	}
	if resp["asserted"] != false || resp["warning"] != nil || !strings.Contains(fmt.Sprint(resp["message"]), "not applied") {
		t.Errorf("the response must say the assertion was not applied; got %v", resp)
	}
	if cfg, _ := loadHAConfig(); cfg.Term != 5 || cfg.StandbyAddr != revalStandby {
		t.Errorf("a poll-resumed node keeps its term and standby; got term=%d standby=%q", cfg.Term, cfg.StandbyAddr)
	}
	if d := promoteAuditDetail(t, 5); !strings.Contains(d, "NOT APPLIED") {
		t.Errorf("audit = %q", d)
	}
}

// When the peer leads but this node could not join it, the refusal still
// names the peer (the node has no peer address of its own then).
func TestAssertion_TheRefusalNamesThePeerWhenTheNodeCouldNotJoin(t *testing.T) {
	f := newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	f.peerLeads, f.peerTerm = true, 6
	globalHA.mu.Lock()
	globalHA.resync = haResyncContext{} // no material to join with
	globalHA.mu.Unlock()
	code, body := postHAPromoteRaw(t)
	if code != http.StatusConflict || !strings.Contains(body, "the peer "+revalStandby+" answers") {
		t.Fatalf("the refusal must name the peer that answered; got %d %q", code, body)
	}
}
