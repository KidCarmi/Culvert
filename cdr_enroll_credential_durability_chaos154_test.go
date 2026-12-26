package main

// cdr_enroll_credential_durability_chaos154_test.go — the CDR instance
// credential: its WRITE durability, and what the pool does when a crash takes
// it.
//
// THE DEFECT PINNED HERE (CHAOS-154), in two halves that compose.
//
// WRITE HALF. persistCDREnrollmentUnrecorded (cdr_ui.go) writes ca.pem,
// client.pem and client.key through writeCertFile, which was a bare
// os.WriteFile — no fsync, no rename, no parent-directory fsync — under an
// os.MkdirAll that was not fsynced either, and only THEN called
// cdrInstances.Add, whose saveLocked goes through fileutil.AtomicWrite, the
// durable-write chokepoint. The program order is credential-then-registry; the
// DURABILITY order inverted it, because AtomicWrite's fsync flushes the
// registry and nothing else. Measured on this tree through the production call
// with fileutil.SetWriteSuccessObserver before the fix: the only path reaching
// the chokepoint was cdr_instances.json, while ca.pem, client.pem and
// client.key were each durable=false. A power loss inside the filesystem's
// writeback window therefore left a durable registry entry — the operator's
// enrollment, the audit trail, and the receipt all agreeing the instance is
// enrolled — pointing at a credential that never reached the disk.
// writtenPaths.cleanup rolls back ERRORS; it cannot roll back a crash.
//
// READ HALF — why that was silent rather than fail-closed. loadCDRCertBundle
// reads the three files with os.ReadFile, which returns NO error for a
// zero-length file (the canonical post-crash shape of an unsynced create), so
// the bundle loaded clean; and buildCDRTLSConfig attaches a client certificate
// only `if len(cfg.ClientCertPEM) > 0 && len(cfg.ClientKeyPEM) > 0`, a
// deliberate exception for the Enroll bootstrap's chicken-and-egg. An emptied
// credential was therefore INDISTINGUISHABLE from "not enrolled yet".
// Measured before the fix: dialEnrolledInstance with three zero-length files
// and the real registry shape returned err=nil, and the instance joined the
// pool as a healthy member with no mTLS identity at all — grpc.NewClient's
// lazy dial deferring any consequence to the first document.
//
// AND NOTHING RECONCILED OR REPORTED IT. reconcileCredentialLineage inspects
// only cdrCredStaged generations and an enrollment's is cdrCredActive Seq 1,
// so boot-time repair never looked; maybeRenewExpiringClients continues on an
// unreadable cert ("no data → no action") with no log line; and
// cdrClientCertExpiryRows continues on the same read ("unreadable: the
// instances panel shows '-' for it too"). Three individually defensible
// surfaces composed into a credential that was gone, anonymous on the wire,
// and reported nowhere.
//
// The gates below assert the shipped contract: every credential file goes
// through the durable-write chokepoint, the per-instance directory's own entry
// is fsynced, and a dial that is SUPPOSED to carry an enrolled identity fails
// closed when that identity is absent, empty or unparseable — with the Enroll
// bootstrap's keyless path preserved as the negative control that matters,
// since breaking it would make enrollment itself impossible.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	pb "github.com/KidCarmi/Sluice/proto/sluicev1"
)

// ── helpers ─────────────────────────────────────────────────────────────────

// chaos154DurableRecorder records the paths fileutil reports as fully durable
// (content fsync, rename, parent-directory fsync). The observer is a package
// global and may fire from any goroutine in the test binary, so it is guarded
// and always restored.
type chaos154DurableRecorder struct {
	mu    sync.Mutex
	paths []string
}

func (r *chaos154DurableRecorder) install(t *testing.T) {
	t.Helper()
	fileutil.SetWriteSuccessObserver(func(p string) {
		r.mu.Lock()
		r.paths = append(r.paths, p)
		r.mu.Unlock()
	})
	t.Cleanup(func() { fileutil.SetWriteSuccessObserver(nil) })
}

func (r *chaos154DurableRecorder) saw(path string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.paths {
		if p == path {
			return true
		}
	}
	return false
}

func (r *chaos154DurableRecorder) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.paths...)
}

// chaos154Enrollment redirects the certs root and the registry into a temp
// tree and runs one real enrollment persist, returning the stored instance.
func chaos154Enrollment(t *testing.T, name string) (inst CDREnrolledInstance, registryPath string) {
	t.Helper()
	resetCDRState(t)
	redirectSentinelToTempDir(t)

	root := t.TempDir()
	oldRoot := cdrCertsRoot
	cdrCertsRoot = filepath.Join(root, "integrations", "sluice")
	t.Cleanup(func() { cdrCertsRoot = oldRoot })
	if err := os.MkdirAll(cdrCertsRoot, 0o700); err != nil {
		t.Fatalf("seed certs root: %v", err)
	}

	regPath := filepath.Join(root, "cdr_instances.json")
	cdrInstances = &CDRInstanceRegistry{path: regPath}
	t.Cleanup(func() { cdrInstances = &CDRInstanceRegistry{} })

	certPEM, keyPEM, _ := generateSelfSignedECDSA(t)
	resp := &pb.EnrollResponse{CaCert: certPEM, ClientCert: certPEM, ClientKey: keyPEM}
	inst, err := persistCDREnrollmentUnrecorded(cdrEnrollRequest{
		Name:              name,
		Endpoint:          "sluice:8443",
		ServerFingerprint: strings.Repeat("ab", 32),
		Token:             "t",
	}, resp)
	if err != nil {
		t.Fatalf("enrollment persist failed: %v", err)
	}
	return inst, regPath
}

// chaos154LostCredential models the post-crash state the unsynced write
// produced: the directory entry and inode survived, the data did not.
func chaos154LostCredential(t *testing.T, inst CDREnrolledInstance) {
	t.Helper()
	for _, p := range []string{inst.CACertPath, inst.ClientCertPath, inst.ClientKeyPath} {
		if err := os.WriteFile(p, nil, 0o600); err != nil { // #nosec G306 -- modelling a crash, perms irrelevant
			t.Fatalf("truncate %s: %v", p, err)
		}
	}
}

// ── §Durable: the credential reaches the chokepoint the registry already used ──

// TestChaos154_EnrollmentCredentialIsDurable is the measurement the defect
// inverted: the registry entry and every credential file it names must reach
// fileutil's durable-write chokepoint, not just the registry.
func TestChaos154_EnrollmentCredentialIsDurable(t *testing.T) {
	var rec chaos154DurableRecorder
	rec.install(t)

	inst, regPath := chaos154Enrollment(t, "chaos154-durable")

	for _, tc := range []struct {
		what string
		path string
	}{
		{"CA bundle", inst.CACertPath},
		{"client certificate", inst.ClientCertPath},
		{"client key", inst.ClientKeyPath},
	} {
		if !rec.saw(tc.path) {
			t.Errorf("CHAOS-154: the %s did NOT go through fileutil's durable-write chokepoint.\n"+
				"  path:    %s\n"+
				"  durable: %v\n"+
				"A registry entry that names this file IS durable, so a crash leaves the\n"+
				"enrollment recorded and the credential it points at gone.",
				tc.what, tc.path, rec.list())
		}
	}
	// Negative control for the measurement itself: if the registry were not
	// observed either, the recorder is simply not wired and the gates above
	// would pass vacuously once the files stopped being written at all.
	if !rec.saw(regPath) {
		t.Fatalf("control: the registry write was not observed at %s (observed: %v) — "+
			"the recorder is not measuring anything", regPath, rec.list())
	}
	// And the enrollment must still actually have happened.
	if inst.Name != "chaos154-durable" || inst.ClientCertFingerprint == "" {
		t.Errorf("control: enrollment did not store a usable instance: %+v", inst)
	}
	for _, p := range []string{inst.CACertPath, inst.ClientCertPath, inst.ClientKeyPath} {
		st, err := os.Stat(p)
		if err != nil {
			t.Errorf("control: %s missing after a successful enrollment: %v", p, err)
			continue
		}
		if st.Size() == 0 {
			t.Errorf("control: %s is empty after a successful enrollment", p)
		}
	}
}

// TestChaos154_CertsDirEntryIsFsynced pins the half AtomicWrite cannot cover:
// it fsyncs the files' own parent, which makes the three entries durable
// WITHIN the per-instance directory, but not the entry for that directory in
// cdrCertsRoot. Without the explicit SyncDir the whole subtree can be absent
// after a crash even though every file in it was written durably.
func TestChaos154_CertsDirEntryIsFsynced(t *testing.T) {
	fn := chaos154FuncDecl(t, "cdr_ui.go", "persistCDREnrollmentUnrecorded")
	if !chaos154CallsSelector(fn, "fileutil", "SyncDir") {
		t.Error("CHAOS-154: persistCDREnrollmentUnrecorded does not call fileutil.SyncDir.\n" +
			"AtomicWrite fsyncs each file's own parent directory, so the three credential\n" +
			"entries are durable inside the per-instance dir — but the entry for that dir\n" +
			"itself in cdrCertsRoot is not, and the whole subtree can vanish with it.")
	}
	// The failure must be reported, not swallowed: a credential the call
	// cannot make durable has to fail the enrollment rather than register an
	// instance that may lose it.
	if !chaos154ReturnsOnSyncDirError(fn) {
		t.Error("CHAOS-154: the fileutil.SyncDir result in persistCDREnrollmentUnrecorded is not " +
			"checked with a return. A swallowed sync failure is the defect with an extra call in it.")
	}
}

// TestChaos154_WriteCertFileUsesTheChokepoint keeps the write on the chokepoint
// structurally. The behavioural gate above can be satisfied by a hand-rolled
// fsync sequence that drifts from fileutil's; this pins the single owner.
func TestChaos154_WriteCertFileUsesTheChokepoint(t *testing.T) {
	fn := chaos154FuncDecl(t, "cdr_ui.go", "writeCertFile")
	if !chaos154CallsSelector(fn, "fileutil", "AtomicWrite") {
		t.Error("CHAOS-154: writeCertFile does not write through fileutil.AtomicWrite.")
	}
	if chaos154CallsSelector(fn, "os", "WriteFile") {
		t.Error("CHAOS-154: writeCertFile still calls os.WriteFile — the non-durable write " +
			"this round removed. These three files are the instance's mTLS identity.")
	}
}

// ── §FailClosed: a lost credential must not dial anonymously ────────────────

// TestChaos154_LostCredentialDoesNotDialAnonymously is the security half.
// Before the fix this returned err=nil and put a client with NO mTLS identity
// into the pool.
func TestChaos154_LostCredentialDoesNotDialAnonymously(t *testing.T) {
	inst, _ := chaos154Enrollment(t, "chaos154-lost")
	chaos154LostCredential(t, inst)

	pc, err := dialEnrolledInstance(inst, CDRConfig{}, nil)
	if err == nil {
		if pc != nil && pc.Client != nil {
			_ = pc.Client.Close()
		}
		t.Fatal("CHAOS-154: dialEnrolledInstance ACCEPTED an enrolled instance whose client\n" +
			"credential is zero-length — the post-crash shape of an unsynced write — and\n" +
			"returned a pooled client with no mTLS identity at all. The registry records the\n" +
			"fingerprint Sluice issued this instance, so an empty credential is a LOST one,\n" +
			"not the Enroll bootstrap's legitimate keyless state. It must fail closed.")
	}
	if !strings.Contains(err.Error(), "client certificate required") {
		t.Errorf("CHAOS-154: the refusal must name the missing credential so an operator can\n"+
			"act on it, rather than reading as a configuration mistake. got: %v", err)
	}
}

// TestChaos154_MissingCredentialStillFailsClosed is the sibling shape — the
// files never reached the journal at all — which already failed closed at the
// read. Kept as a regression control so the new gate cannot be satisfied by
// weakening the loader.
func TestChaos154_MissingCredentialStillFailsClosed(t *testing.T) {
	inst, _ := chaos154Enrollment(t, "chaos154-missing")
	for _, p := range []string{inst.CACertPath, inst.ClientCertPath, inst.ClientKeyPath} {
		if err := os.Remove(p); err != nil {
			t.Fatalf("remove %s: %v", p, err)
		}
	}
	if pc, err := dialEnrolledInstance(inst, CDRConfig{}, nil); err == nil {
		if pc != nil && pc.Client != nil {
			_ = pc.Client.Close()
		}
		t.Fatal("CHAOS-154: an enrolled instance with NO credential files on disk was dialled")
	}
}

// TestChaos154_EmptyKeyAloneFailsClosed covers the asymmetric shape: the cert
// survived the crash and the key did not. buildCDRTLSConfig needs BOTH to be
// non-empty before it attaches an identity, so a surviving cert alone was
// equally anonymous — and equally silent.
func TestChaos154_EmptyKeyAloneFailsClosed(t *testing.T) {
	inst, _ := chaos154Enrollment(t, "chaos154-key-only")
	if err := os.WriteFile(inst.ClientKeyPath, nil, 0o600); err != nil { // #nosec G306 -- modelling a crash
		t.Fatal(err)
	}
	if pc, err := dialEnrolledInstance(inst, CDRConfig{}, nil); err == nil {
		if pc != nil && pc.Client != nil {
			_ = pc.Client.Close()
		}
		t.Fatal("CHAOS-154: an enrolled instance whose client KEY is empty was dialled; the " +
			"surviving certificate alone buys no identity, because buildCDRTLSConfig needs both")
	}
}

// TestChaos154_RequireClientCertRefusesAtTheTLSLayer pins the gate where it
// lives, independently of the registry, so the contract is not only reachable
// through one caller.
func TestChaos154_RequireClientCertRefusesAtTheTLSLayer(t *testing.T) {
	certPEM, keyPEM, _ := generateSelfSignedECDSA(t)
	fp := strings.Repeat("ab", 32)

	for _, tc := range []struct {
		name    string
		cfg     CDRClientConfig
		wantErr bool
	}{
		{"required and absent", CDRClientConfig{Endpoint: "s:1", ServerFingerprintHx: fp, RequireClientCert: true}, true},
		{"required, cert only", CDRClientConfig{Endpoint: "s:1", ServerFingerprintHx: fp, ClientCertPEM: certPEM, RequireClientCert: true}, true},
		{"required, key only", CDRClientConfig{Endpoint: "s:1", ServerFingerprintHx: fp, ClientKeyPEM: keyPEM, RequireClientCert: true}, true},
		{"required and present", CDRClientConfig{Endpoint: "s:1", ServerFingerprintHx: fp, ClientCertPEM: certPEM, ClientKeyPEM: keyPEM, RequireClientCert: true}, false},
		// The Enroll bootstrap's chicken-and-egg: no credential exists yet and
		// the fingerprint pin stands alone. Breaking this makes enrollment
		// itself impossible, so it is the control that matters most.
		{"not required and absent (Enroll bootstrap)", CDRClientConfig{Endpoint: "s:1", ServerFingerprintHx: fp}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := buildCDRTLSConfig(tc.cfg)
			if tc.wantErr && err == nil {
				t.Fatal("expected a refusal, got none — an anonymous client would reach the pool")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected acceptance, got refusal: %v", err)
			}
		})
	}
}

// TestChaos154_HealthyEnrolledInstanceStillDials is the negative control for
// the whole round: ordinary enrolled instances must keep working, or the fix
// is an outage. A CDR instance that cannot be dialled is a blocked download
// under fail_mode: closed.
func TestChaos154_HealthyEnrolledInstanceStillDials(t *testing.T) {
	inst, _ := chaos154Enrollment(t, "chaos154-healthy")
	pc, err := dialEnrolledInstance(inst, CDRConfig{}, nil)
	if err != nil {
		t.Fatalf("CHAOS-154 regression: a healthy enrolled instance was refused: %v", err)
	}
	if pc == nil || pc.Client == nil {
		t.Fatal("healthy enrolled instance produced no client")
	}
	_ = pc.Client.Close()

	// The credential on disk is the one the registry names.
	diskFP, ferr := loadCertFingerprint(inst.ClientCertPath)
	if ferr != nil {
		t.Fatalf("loadCertFingerprint: %v", ferr)
	}
	if want := normaliseFingerprint(inst.ClientCertFingerprint); normaliseFingerprint(diskFP) != want {
		t.Errorf("control: on-disk fingerprint %q does not match the registry's %q", diskFP, inst.ClientCertFingerprint)
	}
}

// ── AST helpers ─────────────────────────────────────────────────────────────

func chaos154FuncDecl(t *testing.T, file, name string) *ast.FuncDecl {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", file, err)
	}
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name != nil && fd.Name.Name == name {
			return fd
		}
	}
	t.Fatalf("%s: function %s not found", file, name)
	return nil
}

// chaos154CallsSelector reports whether fn contains a call to pkg.sel.
func chaos154CallsSelector(fn *ast.FuncDecl, pkg, sel string) bool {
	found := false
	ast.Inspect(fn, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		se, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || se.Sel == nil || se.Sel.Name != sel {
			return true
		}
		if id, ok := se.X.(*ast.Ident); ok && id.Name == pkg {
			found = true
			return false
		}
		return true
	})
	return found
}

// chaos154ReturnsOnSyncDirError reports whether the fileutil.SyncDir result is
// bound in an if-statement whose body returns — i.e. the failure is reported
// rather than swallowed.
func chaos154ReturnsOnSyncDirError(fn *ast.FuncDecl) bool {
	found := false
	ast.Inspect(fn, func(n ast.Node) bool {
		stmt, ok := n.(*ast.IfStmt)
		if !ok || stmt.Init == nil {
			return true
		}
		assign, ok := stmt.Init.(*ast.AssignStmt)
		if !ok {
			return true
		}
		callsSync := false
		for _, rhs := range assign.Rhs {
			call, ok := rhs.(*ast.CallExpr)
			if !ok {
				continue
			}
			if se, ok := call.Fun.(*ast.SelectorExpr); ok && se.Sel != nil && se.Sel.Name == "SyncDir" {
				if id, ok := se.X.(*ast.Ident); ok && id.Name == "fileutil" {
					callsSync = true
				}
			}
		}
		if !callsSync {
			return true
		}
		for _, s := range stmt.Body.List {
			if _, ok := s.(*ast.ReturnStmt); ok {
				found = true
				return false
			}
		}
		return true
	})
	return found
}
