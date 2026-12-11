package main

// cluster_state_path_test.go — nightly QA edge case: with no -cluster-db and
// no cluster.state_db (the Control Plane command in docs/deployment-guide.md,
// both the bare-binary and the compose form, and a GUI-enabled control plane
// on the shipped docker-compose.yml), the cluster state file must live under
// the data directory. Its directory also holds the cluster CA key pair
// (clusterCADir), ha_config.json (haConfigPath) and the provenance keyring, so
// a CWD-relative default put all of them in the image's WORKDIR (/app): the
// container's writable layer, outside the /data VOLUME and outside every
// --backup (backup.go archives <dataDir>/cluster.json and cluster-ca.*).

import (
	"os"
	"path/filepath"
	"testing"
)

func TestClusterStateDB_DefaultIsOnTheDataDirBackupSurface(t *testing.T) {
	dir := t.TempDir()
	got := resolveClusterStartupConfig(&FileConfig{}, dir, clusterCLIFlags{})

	want := map[string]bool{}
	for _, a := range defaultBackupArtifacts(dir) {
		want[a.SrcPath] = true
	}
	if !want[got.ClusterDBPath] {
		t.Fatalf("default cluster state path %q is not an artifact --backup archives under data dir %q; enrolled nodes, the cluster CA and ha_config.json are lost on container recreate",
			got.ClusterDBPath, dir)
	}
	caDir := clusterCADir(got.ClusterDBPath)
	for _, name := range []string{"cluster-ca.crt", "cluster-ca.key"} {
		if p := filepath.Join(caDir, name); !want[p] {
			t.Errorf("cluster CA file %q is not on the backup surface", p)
		}
	}
	if got.LegacyClusterDB != "cluster.json" {
		t.Errorf("LegacyClusterDB = %q, want the pre-fix CWD default so an existing install keeps its state", got.LegacyClusterDB)
	}

	// An explicit value is used verbatim and never falls back to the CWD.
	fc := &FileConfig{}
	fc.Cluster.StateDB = "/srv/cfg-cluster.json"
	if got := resolveClusterStartupConfig(fc, dir, clusterCLIFlags{}); got.ClusterDBPath != "/srv/cfg-cluster.json" || got.LegacyClusterDB != "" {
		t.Errorf("config state_db: got (%q, legacy %q), want the configured path and no legacy fallback", got.ClusterDBPath, got.LegacyClusterDB)
	}
	if got := resolveClusterStartupConfig(fc, dir, clusterCLIFlags{ClusterDB: "/srv/cli.json"}); got.ClusterDBPath != "/srv/cli.json" || got.LegacyClusterDB != "" {
		t.Errorf("-cluster-db: got (%q, legacy %q), want the flag path and no legacy fallback", got.ClusterDBPath, got.LegacyClusterDB)
	}
}

// An install that already ran with the CWD default keeps using it: moving to
// the data dir on its own would generate a NEW cluster CA, and every enrolled
// Data Plane would lose mTLS trust in the control plane.
func TestClusterStateDB_ExistingCWDStateIsKept(t *testing.T) {
	for _, name := range []string{"cluster.json", "cluster-ca.crt", "cluster-ca.key", haConfigFile, haPromiseFile, provenanceKeyringFile} {
		t.Run(name, func(t *testing.T) {
			data := t.TempDir()
			t.Chdir(t.TempDir())
			if err := os.WriteFile(name, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := resolveClusterStartupConfig(&FileConfig{}, data, clusterCLIFlags{})
			if got := resolveClusterDBPathOnDisk(cfg); got != "cluster.json" {
				t.Errorf("legacy %s in the working directory: path = %q, want cluster.json", name, got)
			}
		})
	}
}

func TestClusterStateDB_FreshInstallAndDataDirStateWin(t *testing.T) {
	data := t.TempDir()
	t.Chdir(t.TempDir())
	cfg := resolveClusterStartupConfig(&FileConfig{}, data, clusterCLIFlags{})
	want := filepath.Join(data, "cluster.json")
	if got := resolveClusterDBPathOnDisk(cfg); got != want {
		t.Fatalf("fresh install: path = %q, want %q", got, want)
	}

	// Data-dir state present AND a stale CWD copy: the data dir wins.
	if err := os.WriteFile(want, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("cluster.json", []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := resolveClusterDBPathOnDisk(cfg); got != want {
		t.Errorf("data-dir state present: path = %q, want %q", got, want)
	}

	// An explicit path is never redirected, even with CWD state present.
	explicit := clusterStartupConfig{ClusterDBPath: "/srv/x.json"}
	if got := resolveClusterDBPathOnDisk(explicit); got != "/srv/x.json" {
		t.Errorf("explicit path redirected to %q", got)
	}
}
