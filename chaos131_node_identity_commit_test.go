package main

// chaos131_node_identity_commit_test.go — CHAOS-131: the cluster node
// identity's COMMIT ORDER.
//
// The cluster store already states the rule these gates enforce.
// ValidateAndConsumeToken persists under the lock and RETURNS the error
// ("persist while lock is held to prevent race between consumption and
// crash (B15)", enrollment.go), and cdr_lineage.go writes the invariant down
// for the sibling credential domain: "the issued fingerprint is durable
// BEFORE any PEM is written … so no crash or persistence failure can leave
// *new PEMs on disk + an old durable fingerprint*".
//
// RenewCert produced exactly that state. It signed the CSR, advanced the live
// EnrolledNode to the new serial, treated saveLocked() as log-only, and
// returned the certificate anyway. The peer installs it DESTRUCTIVELY —
// renewDPCert atomicWriteFiles the new cert over certFile and rewrites
// keyFile from the fresh CSR keypair — so the only copy of the credential the
// control plane still pins is gone. Nothing is visibly wrong until the next CP
// restart, when the store reloads the OLD serial and verifyNodeCert refuses
// the node on "cert serial mismatch". It cannot renew (RenewCert verifies
// first), cannot heartbeat, and is not re-enrollable (admitEnrollment's
// blanket denial yields only to nodeCertExpired, which reads the STORED
// expiry) — while it keeps proxying on its last-good config.
//
// How the fault is injected: the store is given a real, writable path and
// enrolled through the production RPC, so the bytes on disk are a genuine
// last-good write. The path is then pointed inside a REGULAR FILE, so every
// subsequent atomicWriteFile fails with ENOTDIR — a failure mode that holds
// for root, unlike a chmod, which this container's uid would ignore. A
// "restart" is a fresh ClusterStore loading the last-good file. That models
// disk-full, read-only-remount, quota and EIO identically: the durable write
// fails and the file keeps the bytes that last landed.

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/fileutil"
)

// serialFromPEMForChaos131 returns the serial of a PEM-encoded leaf in the hex
// form verifyNodeCert compares against.
func serialFromPEMForChaos131(t *testing.T, certPEM string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		t.Fatal("renewal response carried no PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse renewed cert: %v", err)
	}
	return cert.SerialNumber.Text(16)
}

// chaos131Store swaps in a cluster store persisted at a real path plus a ready
// CA, and returns the good path.
func chaos131Store(t *testing.T) string {
	t.Helper()
	origStore := globalClusterStore
	origCA := globalClusterCA
	t.Cleanup(func() {
		globalClusterStore = origStore
		globalClusterCA = origCA
	})
	dir := t.TempDir()
	good := filepath.Join(dir, "cluster.json")
	// Load returns early on a missing file, leaving the maps nil — the
	// established newTestClusterStore seeds them first, and so does this.
	cs := &ClusterStore{st: ClusterState{
		Nodes:   make(map[string]*EnrolledNode),
		Tokens:  make(map[string]*EnrollToken),
		Revoked: []RevokedCert{},
	}}
	if err := cs.Load(good); err != nil {
		t.Fatalf("load fresh cluster store: %v", err)
	}
	globalClusterStore = cs
	globalClusterCA = &clusterCA{}
	if err := globalClusterCA.InitOrLoad(t.TempDir()); err != nil {
		t.Fatalf("CA init: %v", err)
	}
	return good
}

// chaos131BreakPersistence makes every later saveLocked fail with ENOTDIR by
// routing the store's path through a regular file. Root-proof.
func chaos131BreakPersistence(t *testing.T) {
	t.Helper()
	blocker := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	globalClusterStore.mu.Lock()
	globalClusterStore.path = filepath.Join(blocker, "cluster.json")
	globalClusterStore.mu.Unlock()
	// Prove the injection actually fails before any assertion depends on it.
	if err := globalClusterStore.Save(); err == nil {
		t.Fatal("fault injection did not take: the cluster store still persists")
	}
}

// chaos131Enroll enrolls nodeID through the production Enroll RPC and returns
// the serial the control plane issued.
func chaos131Enroll(t *testing.T, nodeID string) string {
	t.Helper()
	token, err := globalClusterStore.GenerateToken("", "", "admin", time.Hour)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	srv := &controlPlaneServer{}
	if _, err := srv.Enroll(context.Background(), enrollRequestJSON(t, token, nodeID)); err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	node, ok := globalClusterStore.GetNode(nodeID)
	if !ok {
		t.Fatal("node not registered after Enroll")
	}
	return node.CertSerial
}

// chaos131CtxForSerial builds an authenticated gRPC context whose peer leaf
// carries serial, in the hex form verifyNodeCert compares against.
func chaos131CtxForSerial(t *testing.T, serial string) context.Context {
	t.Helper()
	n, ok := new(big.Int).SetString(serial, 16)
	if !ok {
		t.Fatalf("serial %q is not hex", serial)
	}
	return ctxWithPeerCert(makeTestLeafCert(t, n))
}

// chaos131Renew calls RenewCert as the node holding heldSerial and reports the
// serial the node holds AFTERWARDS — the DP installs the response destructively
// on success (renewDPCert) and keeps what it has on failure.
func chaos131Renew(t *testing.T, nodeID, heldSerial string) (held string, rpcErr error) {
	t.Helper()
	req, err := json.Marshal(map[string]string{"node_id": nodeID, "csr": enrollCSRForNode(t, nodeID)})
	if err != nil {
		t.Fatal(err)
	}
	srv := &controlPlaneServer{}
	raw, rpcErr := srv.RenewCert(chaos131CtxForSerial(t, heldSerial), req)
	if rpcErr != nil {
		return heldSerial, rpcErr
	}
	var resp struct {
		CertPEM string `json:"cert_pem"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("unmarshal renewal response: %v", err)
	}
	if resp.CertPEM == "" {
		t.Fatal("RenewCert returned success with no certificate")
	}
	return serialFromPEMForChaos131(t, resp.CertPEM), nil
}

// chaos131Restart replaces the live store with a fresh one loaded from the
// last-good file, which is what a control-plane restart does.
func chaos131Restart(t *testing.T, goodPath string) {
	t.Helper()
	cs := &ClusterStore{}
	if err := cs.Load(goodPath); err != nil {
		t.Fatalf("reload cluster store: %v", err)
	}
	globalClusterStore = cs
}

// ─── 131a — the reproduction ────────────────────────────────────────────────

// TestChaos131_RenewCertRefusesWhenTheNewIdentityCannotBePersisted is the
// direct gate: an identity the store cannot record must not be handed out.
func TestChaos131_RenewCertRefusesWhenTheNewIdentityCannotBePersisted(t *testing.T) {
	chaos131Store(t)
	issued := chaos131Enroll(t, "dp-131a")

	chaos131BreakPersistence(t)
	held, err := chaos131Renew(t, "dp-131a", issued)

	if err == nil {
		t.Fatalf("RenewCert reported SUCCESS while the store could not persist the new serial: "+
			"the node now holds %q and the durable record still says %q — a credential the "+
			"control plane will refuse after its next restart", held, issued)
	}
	if held != issued {
		t.Fatalf("a refused renewal must leave the node on its existing credential, got %q want %q", held, issued)
	}
	// Memory must agree with disk, or the running CP pins a serial no durable
	// record backs.
	node, ok := globalClusterStore.GetNode("dp-131a")
	if !ok {
		t.Fatal("node record disappeared")
	}
	if node.CertSerial != issued {
		t.Fatalf("in-memory serial advanced to %q while the durable record stayed at %q", node.CertSerial, issued)
	}
}

// TestChaos131_RenewCertPersistFailureLeavesTheNodeVerifiableAfterARestart is
// the consequence: whatever the control plane handed the node must still
// authenticate once the control plane restarts.
func TestChaos131_RenewCertPersistFailureLeavesTheNodeVerifiableAfterARestart(t *testing.T) {
	good := chaos131Store(t)
	issued := chaos131Enroll(t, "dp-131b")

	chaos131BreakPersistence(t)
	held, _ := chaos131Renew(t, "dp-131b", issued)

	chaos131Restart(t, good)

	if err := verifyNodeCert(chaos131CtxForSerial(t, held), "dp-131b"); err != nil {
		t.Fatalf("after a control-plane restart the node's own credential is refused (%v). "+
			"It holds %q because that is what RenewCert returned; the reloaded store pins the "+
			"last serial it durably recorded. The node cannot renew (RenewCert verifies first), "+
			"cannot heartbeat, holds no copy of the pinned credential, and is not re-enrollable "+
			"while its STORED expiry is still in the future — and it keeps proxying on its "+
			"last-good config throughout", err, held)
	}
}

// TestChaos131_RenewCertStillPersistsAndRotatesOnTheHappyPath is the control:
// the fix must not cost a healthy renewal its durability.
func TestChaos131_RenewCertStillPersistsAndRotatesOnTheHappyPath(t *testing.T) {
	good := chaos131Store(t)
	issued := chaos131Enroll(t, "dp-131c")

	held, err := chaos131Renew(t, "dp-131c", issued)
	if err != nil {
		t.Fatalf("a healthy renewal must succeed: %v", err)
	}
	if held == issued {
		t.Fatal("renewal returned the same serial — no rotation happened")
	}

	chaos131Restart(t, good)

	node, ok := globalClusterStore.GetNode("dp-131c")
	if !ok {
		t.Fatal("node record did not survive the restart")
	}
	if node.CertSerial != held {
		t.Fatalf("the renewed serial was not durable: reloaded %q, node holds %q", node.CertSerial, held)
	}
	if err := verifyNodeCert(chaos131CtxForSerial(t, held), "dp-131c"); err != nil {
		t.Fatalf("renewed credential must verify after a restart: %v", err)
	}
}

// ─── 131b — the sibling that cannot report at all ───────────────────────────

// TestChaos131_RegisterNodeReportsAPersistFailure pins the seam. RegisterNode
// returned VOID, so Enroll could not see a failed registration write even in
// principle.
func TestChaos131_RegisterNodeReportsAPersistFailure(t *testing.T) {
	chaos131Store(t)
	chaos131BreakPersistence(t)

	err := globalClusterStore.RegisterNode(&EnrolledNode{
		NodeID:     "dp-131d",
		CertSerial: "serial-131d",
		CertExpiry: time.Now().Add(24 * time.Hour),
	})
	if err == nil {
		t.Fatal("RegisterNode reported success while the registration was not persisted — " +
			"Enroll cannot fail closed on a failure it is never told about")
	}
}

// TestChaos131_EnrollAlreadyFailsClosedAtTokenConsumption is why 131b is
// latent rather than live, and it is recorded as a gate so a later change to
// the token path cannot quietly promote it: on a store that cannot persist,
// Enroll fails at ValidateAndConsumeToken, BEFORE SignCSR, so no certificate
// is minted and no node is registered.
func TestChaos131_EnrollAlreadyFailsClosedAtTokenConsumption(t *testing.T) {
	chaos131Store(t)
	token, err := globalClusterStore.GenerateToken("", "", "admin", time.Hour)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	chaos131BreakPersistence(t)

	srv := &controlPlaneServer{}
	resp, err := srv.Enroll(context.Background(), enrollRequestJSON(t, token, "dp-131e"))
	if err == nil {
		t.Fatalf("Enroll succeeded on a store that cannot persist: %s", resp)
	}
	if !strings.Contains(err.Error(), "token") {
		t.Fatalf("expected the refusal to come from token consumption, got: %v", err)
	}
	if _, ok := globalClusterStore.GetNode("dp-131e"); ok {
		t.Fatal("a refused enrollment registered a node")
	}
}

// ─── 131c — the audit entry that asserted an unwritten CRL entry ────────────

// TestChaos131_ReenrollmentAuditDoesNotClaimAnUnwrittenCRLEntry: the audit
// Detail said "old serial added to CRL" unconditionally, including on the
// branch where the CRL write failed. That is the CHAOS-128 shape — a record
// asserting durable state that does not exist.
func TestChaos131_ReenrollmentAuditDoesNotClaimAnUnwrittenCRLEntry(t *testing.T) {
	chaos131Store(t)
	alerts := enrollAlertCapture(t)

	// A run-unique object id: the audit ring is bounded and shuffled repeat
	// runs saturate it, so the assertion keys on unique content.
	nodeID := "dp-131f-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	prior := &EnrolledNode{
		NodeID:     nodeID,
		CertSerial: "old-serial-" + nodeID,
		CertExpiry: time.Now().Add(-72 * time.Hour),
	}
	replacement := &EnrolledNode{NodeID: nodeID, CertSerial: "new-serial-" + nodeID}

	chaos131BreakPersistence(t)
	recordExpiredNodeReenrollment(context.Background(), prior, replacement)

	detail := findAuditEntry(t, "cluster.node.reenroll-expired", nodeID).Detail
	if strings.Contains(detail, "old serial added to CRL") {
		t.Fatalf("the audit entry asserts the CRL write landed when it failed: %q", detail)
	}
	if !strings.Contains(strings.ToLower(detail), "not durable") &&
		!strings.Contains(strings.ToLower(detail), "crl write failed") {
		t.Fatalf("the audit entry must record that the revocation is not durable, got: %q", detail)
	}
	var sawDetail bool
	for _, a := range *alerts {
		if strings.Contains(strings.ToLower(a.Detail), "not durable") ||
			strings.Contains(strings.ToLower(a.Detail), "crl write failed") {
			sawDetail = true
		}
	}
	if !sawDetail {
		t.Fatal("the operator-facing alert must carry the failed-revocation fact too")
	}
}

// ─── The write that landed ──────────────────────────────────────────────────

// chaos131UnsyncedWrites makes every cluster.json write land and then report
// fileutil.ErrReplacedNotSynced: the rename happened, the directory sync did not.
func chaos131UnsyncedWrites(t *testing.T) {
	t.Helper()
	orig := clusterStoreWriteFile
	t.Cleanup(func() { clusterStoreWriteFile = orig })
	clusterStoreWriteFile = func(p string, data []byte, perm os.FileMode) error {
		if err := orig(p, data, perm); err != nil {
			return err
		}
		return fmt.Errorf("sync dir: %w", fileutil.ErrReplacedNotSynced)
	}
}

// TestChaos131_ARenewalThatLandedUnsyncedIsIssued: after the rename the file
// pins the NEW serial. Refusing the renewal would leave the node on the old one
// and lock it out at the next restart, the failure this round removes.
func TestChaos131_ARenewalThatLandedUnsyncedIsIssued(t *testing.T) {
	good := chaos131Store(t)
	issued := chaos131Enroll(t, "dp-131g")
	chaos131UnsyncedWrites(t)

	held, err := chaos131Renew(t, "dp-131g", issued)
	if err != nil {
		t.Errorf("the renewal was refused although its record landed: %v", err)
	}
	if err := verifyNodeCert(chaos131CtxForSerial(t, held), "dp-131g"); err != nil {
		t.Errorf("the running control plane refuses the credential the node holds: %v", err)
	}
	chaos131Restart(t, good)
	if err := verifyNodeCert(chaos131CtxForSerial(t, held), "dp-131g"); err != nil {
		t.Errorf("the restarted control plane refuses the credential the node holds: %v", err)
	}
}

// TestChaos131_ARegistrationThatLandedUnsyncedIsKept is the same rule for a
// first enrollment: the file names the node, so memory must too.
func TestChaos131_ARegistrationThatLandedUnsyncedIsKept(t *testing.T) {
	good := chaos131Store(t)
	chaos131UnsyncedWrites(t)
	if err := globalClusterStore.RegisterNode(&EnrolledNode{NodeID: "dp-131h", CertSerial: "ab"}); err != nil {
		t.Errorf("a registration that landed was reported failed: %v", err)
	}
	if _, ok := globalClusterStore.GetNode("dp-131h"); !ok {
		t.Error("the registration was rolled back in memory while cluster.json holds it")
	}
	chaos131Restart(t, good)
	if _, ok := globalClusterStore.GetNode("dp-131h"); !ok {
		t.Error("precondition: the write did not land")
	}
}
