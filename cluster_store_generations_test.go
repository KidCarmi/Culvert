package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/storegen"
)

// trackedClusterStore is a private store (never the global) loaded from a
// fresh file and holding one enrolled node, already saved.
//
// Several tests force real write failures: storage health and its alert are
// isolated so a failure never leaks into later tests.
func trackedClusterStore(t *testing.T) (*ClusterStore, *storegen.Tracker, string) {
	t.Helper()
	withCleanStorageWriteHealth(t)
	captureStorageWriteAlerts(t)
	path := filepath.Join(t.TempDir(), "cluster.json")
	cs := &ClusterStore{st: ClusterState{
		Nodes:   map[string]*EnrolledNode{},
		Tokens:  map[string]*EnrollToken{},
		Revoked: []RevokedCert{},
	}}
	if err := cs.Load(path); err != nil {
		t.Fatal(err)
	}
	cs.RegisterNode(&EnrolledNode{NodeID: "dp-1", CertSerial: "01", Status: "connected", LastSeen: time.Now()})
	tr := storegen.New()
	cs.SetGenerations(tr)
	return cs, tr, path
}

// Every roster, token, revocation and rotation change marks cluster.json
// ahead before its save; the landed save clears it.
func TestClusterStoreGenerations_EveryChangeIsMarked(t *testing.T) {
	cs, tr, path := trackedClusterStore(t)
	var tok string
	changes := []struct {
		name string
		do   func()
	}{
		{"token create", func() {
			var err error
			if tok, err = cs.GenerateToken("dp-", "", "admin", time.Hour); err != nil {
				t.Fatal(err)
			}
		}},
		{"token consume", func() {
			if _, err := cs.ValidateAndConsumeToken(tok, "dp-2", "203.0.113.9"); err != nil {
				t.Fatal(err)
			}
		}},
		{"token gc", func() {
			cs.mu.Lock()
			for _, et := range cs.st.Tokens {
				et.UsedAt = time.Now().Add(-8 * 24 * time.Hour)
			}
			cs.gcExpiredTokens(time.Now())
			cs.mu.Unlock()
		}},
		{"revocation gc", func() {
			cs.mu.Lock()
			cs.st.Revoked = append(cs.st.Revoked, RevokedCert{CertSerial: "old", RevokedAt: time.Now().Add(-400 * 24 * time.Hour)})
			cs.gcOldRevocations(time.Now())
			cs.mu.Unlock()
		}},
		{"HA import", func() {
			data, err := cs.ExportState()
			if err != nil {
				t.Fatal(err)
			}
			if err := cs.ImportFullState(data); err != nil {
				t.Fatal(err)
			}
		}},
		{"labels", func() { _ = cs.SetNodeLabels("dp-1", map[string]string{"tier": "dmz"}) }},
		{"draining", func() { _ = cs.SetNodeDraining("dp-1", true) }},
		{"revoke serial", func() { _ = cs.RevokeSerial("02", "dp-1", "admin", "test") }},
		{"rotation start", func() { cs.StartCARotation("new", "old", time.Now().Add(time.Hour)) }},
		{"rotation renew", func() { cs.RecordNodeRenewed("dp-1") }},
		{"rotation clear", func() { cs.ClearCARotation() }},
		{"revoke node", func() { _ = cs.RevokeNode("dp-1", "admin", "test") }},
	}
	for _, c := range changes {
		var during bool
		probe := tr.Capture(path)
		c.do()
		during = tr.Capture(path) > probe
		if !during {
			t.Fatalf("%s did not mark cluster.json", c.name)
		}
		if err := cs.Save(); err != nil {
			t.Fatal(err)
		}
		if tr.IsAhead(path) {
			t.Fatalf("%s: ahead after the save landed", c.name)
		}
	}
	// DeleteToken leaves the save to its caller: ahead until then.
	cs.mu.Lock()
	cs.st.Tokens["h2"] = &EnrollToken{}
	cs.mu.Unlock()
	cs.DeleteToken("h2")
	if !tr.IsAhead(path) {
		t.Fatal("a deleted token awaiting its save is not ahead")
	}
}

// Heartbeat liveness is not configuration: it never marks cluster.json.
func TestClusterStoreGenerations_HeartbeatLivenessIsNotMarked(t *testing.T) {
	cs, tr, path := trackedClusterStore(t)
	before := tr.Capture(path)
	cs.UpdateNodeSeen("dp-1", "203.0.113.7", "1.2.3")
	cs.mu.Lock()
	cs.st.Nodes["dp-1"].LastSeen = time.Now().Add(-2 * heartbeatTimeout)
	if !cs.checkNodeLiveness(time.Now()) {
		t.Fatal("setup: the node did not go disconnected")
	}
	cs.mu.Unlock()
	if tr.Capture(path) != before {
		t.Fatal("heartbeat liveness marked cluster.json")
	}
}

// A failed save stays ahead; loading the file is not a change.
func TestClusterStoreGenerations_FailedSaveAndLoad(t *testing.T) {
	cs, tr, path := trackedClusterStore(t)
	if err := cs.Load(path); err != nil {
		t.Fatal(err)
	}
	if tr.IsAhead(path) {
		t.Fatal("a load of the file marked it ahead")
	}
	broken := filepath.Join(t.TempDir(), "no-such-dir", "cluster.json")
	cs.mu.Lock()
	cs.path = broken
	cs.mu.Unlock()
	if err := cs.SetNodeLabels("dp-1", map[string]string{"x": "y"}); err == nil {
		t.Fatal("setup: the save did not fail")
	}
	if !tr.IsAhead(broken) {
		t.Fatal("a change whose save failed is not ahead")
	}
}

// Loading the file is the on-disk state: memory that ran ahead of it is
// replaced, so the store is clean again.
func TestClusterStoreGenerations_LoadIsClean(t *testing.T) {
	cs, tr, path := trackedClusterStore(t)
	cs.mu.Lock()
	cs.markChangedLocked()
	cs.mu.Unlock()
	if !tr.IsAhead(path) {
		t.Fatal("setup: the change did not mark")
	}
	if err := cs.Load(path); err != nil {
		t.Fatal(err)
	}
	if tr.IsAhead(path) {
		t.Fatal("a load of the file left the store ahead of it")
	}
}

// Changes that save immediately are still marked: a failed save stays
// ahead, and a write that landed without its directory sync is not.
func TestClusterStoreGenerations_ImmediateSaves(t *testing.T) {
	cs, tr, path := trackedClusterStore(t)
	broken := filepath.Join(t.TempDir(), "no-such-dir", "cluster.json")
	cs.mu.Lock()
	cs.path = broken
	cs.mu.Unlock()
	cs.RegisterNode(&EnrolledNode{NodeID: "dp-9", CertSerial: "09", Status: "connected"})
	if !tr.IsAhead(broken) {
		t.Fatal("a registered node whose save failed is not ahead")
	}

	cs.mu.Lock()
	cs.path = path
	cs.mu.Unlock()
	orig := clusterStoreWriteFile
	t.Cleanup(func() { clusterStoreWriteFile = orig })
	clusterStoreWriteFile = func(p string, data []byte, perm os.FileMode) error {
		if err := orig(p, data, perm); err != nil {
			return err
		}
		return fileutil.ErrReplacedNotSynced
	}
	if err := cs.SetNodeLabels("dp-1", map[string]string{"x": "y"}); !errors.Is(err, fileutil.ErrReplacedNotSynced) {
		t.Fatalf("setup: err = %v", err)
	}
	if tr.IsAhead(path) {
		t.Fatal("content that landed (directory unsynced) still reads ahead")
	}
}

// RenewCert updates the node's certificate under the store lock and saves:
// a failed save leaves cluster.json ahead.
func TestClusterStoreGenerations_RenewCertIsMarked(t *testing.T) {
	installClusterCA(t, newClusterCAWithWindow(t, t.TempDir(),
		time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour)))
	origInsecure := clusterInsecure
	t.Cleanup(func() { clusterInsecure = origInsecure })
	clusterInsecure = true // no mTLS peer in the test context
	cs, tr, _ := trackedClusterStore(t)
	broken := filepath.Join(t.TempDir(), "no-such-dir", "cluster.json")
	cs.mu.Lock()
	cs.path = broken
	cs.mu.Unlock()
	origStore := globalClusterStore
	t.Cleanup(func() { globalClusterStore = origStore })
	globalClusterStore = cs

	raw, _ := json.Marshal(map[string]string{"node_id": "dp-1", "csr": string(newTestCSR(t, "dp-1"))})
	if _, err := (&controlPlaneServer{}).RenewCert(context.Background(), raw); err == nil {
		t.Fatal("a renewal whose save failed was issued (CHAOS-131)")
	}
	if !tr.IsAhead(broken) {
		t.Fatal("a renewal whose save failed is not ahead")
	}
}
