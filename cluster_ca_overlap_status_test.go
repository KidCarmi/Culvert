package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// strandedFixture rotates the cluster CA with three enrolled nodes, of which
// dp-renewed renews, then restarts the control plane. withBackup says whether
// the previous CA's backup survives, i.e. whether the overlap is reinstated.
func strandedFixture(t *testing.T, withBackup bool) {
	t.Helper()
	swapEnrollFixture(t)
	dir, storePath := t.TempDir(), filepath.Join(t.TempDir(), "cluster.json")
	useClusterStore(t, clusterStoreAt(t, storePath))
	prevHA := globalHA
	t.Cleanup(func() { globalHA = prevHA })
	globalHA = &HAState{}

	ca := &clusterCA{}
	installClusterCA(t, ca)
	if err := ca.InitOrLoad(dir); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"dp-b", "dp-a", "dp-renewed"} {
		cert := signNodeCert(t, ca, id)
		globalClusterStore.RegisterNode(&EnrolledNode{NodeID: id, Status: "connected",
			CertSerial: cert.SerialNumber.Text(16), CertExpiry: cert.NotAfter, EnrolledAt: time.Now().Add(-time.Hour)})
	}
	rotateInto(t, ca)
	globalClusterStore.RecordNodeRenewed("dp-renewed")
	if got := clusterCAStrandedNodes(); len(got) != 0 {
		t.Fatalf("nodes reported stranded while the overlap is active: %v", got)
	}

	if !withBackup {
		if err := os.Remove(filepath.Join(dir, "cluster-ca.crt.bak")); err != nil {
			t.Fatal(err)
		}
	}
	useClusterStore(t, clusterStoreAt(t, storePath))
	restarted := &clusterCA{}
	installClusterCA(t, restarted)
	if err := restarted.InitOrLoad(dir); err != nil {
		t.Fatal(err)
	}
}

func rotationStranded(t *testing.T) []string {
	t.Helper()
	rec := httptest.NewRecorder()
	apiClusterRotation(rec, viewerCtx(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/cluster/rotation", http.NoBody)))
	var body struct {
		Active   bool     `json:"active"`
		Stranded []string `json:"stranded_nodes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || !body.Active || body.Stranded == nil {
		t.Fatalf("status %d err %v body %s", rec.Code, err, rec.Body)
	}
	return body.Stranded
}

func TestClusterCAStranded_RestoredOverlapReportsNothing(t *testing.T) {
	strandedFixture(t, true)
	if got := rotationStranded(t); len(got) != 0 {
		t.Errorf("stranded_nodes = %v with the overlap reinstated, want none", got)
	}
	if rows := checkClusterCA(); len(rows) != 1 || rows[0].Status != diagOK {
		t.Errorf("cluster_ca = %+v, want ok", rows)
	}
}

func TestClusterCAStranded_LostOverlapNamesNodes(t *testing.T) {
	strandedFixture(t, false)
	if got := rotationStranded(t); !slices.Equal(got, []string{"dp-a", "dp-b"}) {
		t.Fatalf("stranded_nodes = %v, want [dp-a dp-b]", got)
	}
	rows := checkClusterCA()
	if len(rows) != 1 || rows[0].Status != diagFail || rows[0].OperatorAction == "" ||
		!strings.HasPrefix(rows[0].Message, "2 data-plane node(s)") {
		t.Fatalf("cluster_ca = %+v, want one fail row counting 2 nodes", rows)
	}

	// A standby serves no nodes, so it must not report the leader's fleet.
	globalHA = &HAState{role: "standby"}
	if got := clusterCAStrandedNodes(); len(got) != 0 {
		t.Errorf("standby reports %v, want none", got)
	}
}

// The steps the console gives must work: a token alone is denied, revoke then
// enroll succeeds, and doing it for every node clears the signal.
func TestClusterCAStranded_GuidedRecoveryClears(t *testing.T) {
	strandedFixture(t, false)
	enroll := func(id string) error {
		token, err := globalClusterStore.GenerateToken("", "", "admin", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		_, err = (&controlPlaneServer{}).Enroll(context.Background(), enrollRequestJSON(t, token, id))
		return err
	}
	if err := enroll("dp-a"); err == nil {
		t.Fatal("a stranded node re-enrolled without being revoked; the guidance says to revoke first")
	}
	for _, id := range []string{"dp-a", "dp-b"} {
		if err := globalClusterStore.RevokeNode(id, "admin", "stranded by CA rotation"); err != nil {
			t.Fatal(err)
		}
		if err := enroll(id); err != nil {
			t.Fatalf("re-enroll %s after revoke: %v", id, err)
		}
	}
	if got := clusterCAStrandedNodes(); len(got) != 0 {
		t.Errorf("still stranded after recovery: %v", got)
	}
	if rows := checkClusterCA(); len(rows) != 1 || rows[0].Status != diagOK {
		t.Errorf("cluster_ca = %+v, want ok after recovery", rows)
	}
}

// The operator's own client-CA file is in the pool beside the cluster CA. When
// it holds the previous CA, nodes that did not renew still authenticate.
func TestClusterCAStranded_OperatorBundleStillTrustsPreviousCA(t *testing.T) {
	strandedFixture(t, false)
	snapshotCPTLSConfig(t)
	bundle := filepath.Join(t.TempDir(), "client-ca.pem")
	load := func(certs ...*x509.Certificate) {
		t.Helper()
		var data []byte
		for _, c := range certs {
			data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		}
		if err := os.WriteFile(bundle, data, 0o600); err != nil {
			t.Fatal(err)
		}
		cpTLSConfig.mu.Lock()
		cpTLSConfig.cfg, cpTLSConfig.baseCAF = &tls.Config{MinVersion: tls.VersionTLS13}, bundle
		cpTLSConfig.mu.Unlock()
		rebuildCPCertPool()
	}
	other, _ := covIsoSecSelfSignedCA(t, "unrelated", time.Now().Add(time.Hour))
	previous, _ := covIsoSecSelfSignedCA(t, "previous", time.Now().Add(time.Hour))
	sum := sha256.Sum256(previous.Raw)
	globalClusterStore.mu.Lock()
	globalClusterStore.st.CARotation.OldFingerprint = hex.EncodeToString(sum[:])
	globalClusterStore.mu.Unlock()

	load(other)
	if got := clusterCAStrandedNodes(); len(got) != 2 {
		t.Fatalf("an unrelated client CA hides the lockout: %v", got)
	}
	load(other, previous)
	if got := clusterCAStrandedNodes(); len(got) != 0 {
		t.Errorf("nodes the client-CA bundle still trusts reported stranded: %v", got)
	}
	if rows := checkClusterCA(); len(rows) != 1 || rows[0].Status != diagOK {
		t.Errorf("cluster_ca = %+v, want ok", rows)
	}
}
