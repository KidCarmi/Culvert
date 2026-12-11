package main

import (
	"path/filepath"
	"strings"
)

// cluster_startup_config.go — resolved config for the cluster slice (Control
// Plane / Data Plane gRPC + the HA boot flow). Pure DTO + a single
// side-effect-free resolver invoked from the initCluster shim. CLI flag
// values are passed IN as a value struct so the resolver stays pure (slice
// convention pinned by startup_slice_contract_test.go). Runtime inputs the
// resolver deliberately does NOT touch: the hostname, the persisted HA config
// (ha_config.json), the saved enrollment config, and the fresh-enrollment
// result — all loader-side.

// clusterCLIFlags carries the cluster CLI flag values (read in the shim).
// Empty values mean "flag not set" — config file values win.
type clusterCLIFlags struct {
	ClusterDB      string
	CPGRPCAddr     string
	CPGRPCCert     string
	CPGRPCKey      string
	CPGRPCCA       string
	HAJoin         string
	HAToken        string
	HAAutoFailover bool
	// ADR-0005 S5: etcd fencing-lease wiring.
	HAEtcdEndpoints string
	HAEtcdCert      string
	HAEtcdKey       string
	HAEtcdCA        string
	HALeaseTTLSec   int
	DPCPAddr        string
	DPNodeID        string
	DPCert          string
	DPKey           string
	DPCA            string
}

// clusterStartupConfig carries the resolved cluster init inputs.
type clusterStartupConfig struct {
	// ClusterDBPath is the cluster state persistence file
	// (CLI > config > <dataDir>/cluster.json). Its directory also holds the
	// cluster CA pair, ha_config.json and the provenance keyring.
	ClusterDBPath string
	// LegacyClusterDB is the pre-data-dir default ("cluster.json",
	// relative to the working directory), set only when neither the flag nor
	// the config named a path. The loader keeps it when an install already
	// holds cluster state there (resolveClusterDBPathOnDisk), so an upgrade
	// never generates a new cluster CA under enrolled Data Planes.
	LegacyClusterDB string

	// CP gRPC listen address + mTLS material (CLI wins per field).
	CPAddr, CPCert, CPKey, CPCA string

	// HA standby-join inputs (--ha-join/--ha-token from the leader's deploy
	// command) + the opt-in auto-failover preference (ADR-0004; legacy mode
	// only — in lease mode the fence arbitrates).
	HAJoinAddr, HAToken string
	HAAutoFailover      bool

	// ADR-0005 S5: etcd fencing lease (empty endpoints = legacy manual
	// mode). CLI wins per field; TTL defaults to 10s.
	HAEtcdEndpoints                 string
	HAEtcdCert, HAEtcdKey, HAEtcdCA string
	HALeaseTTLSec                   int

	// ConfigRoleIsCP is true when the YAML pins cluster.role=control-plane.
	ConfigRoleIsCP bool

	// DP CLI-layer wiring (priority 0 of 3 — fresh enrollment and the saved
	// enrollment config are runtime inputs resolved by the loader).
	DPAddr, DPNodeID, DPCert, DPKey, DPCA string
}

// haJoinMode reports whether this boot was invoked as an HA standby joining a
// leader (both --ha-join and --ha-token present).
func (c clusterStartupConfig) haJoinMode() bool {
	return c.HAJoinAddr != "" && c.HAToken != ""
}

// cpMode reports whether this node should start as a Control Plane (a gRPC
// listen address is configured, or the YAML pins the role).
func (c clusterStartupConfig) cpMode() bool {
	return c.CPAddr != "" || c.ConfigRoleIsCP
}

// resolveClusterStartupConfig is the single startup-time reader of fc.Cluster
// for this slice. Pure and deterministic; safe on a zero-value *FileConfig.
//
// The default state path is under dataDirVal: a working-directory default
// put the cluster state, the cluster CA key and ha_config.json in the
// image's WORKDIR, outside the /data volume and every backup.
func resolveClusterStartupConfig(fc *FileConfig, dataDirVal string, flags clusterCLIFlags) clusterStartupConfig {
	dbPath, legacy := firstStr(flags.ClusterDB, fc.Cluster.StateDB), ""
	if dbPath == "" {
		dbPath, legacy = filepath.Join(dataDirVal, "cluster.json"), legacyClusterDBPath
	}
	return clusterStartupConfig{
		ClusterDBPath:   dbPath,
		LegacyClusterDB: legacy,
		CPAddr:          firstStr(flags.CPGRPCAddr, fc.Cluster.GRPCAddr),
		CPCert:          firstStr(flags.CPGRPCCert, fc.Cluster.CertFile),
		CPKey:           firstStr(flags.CPGRPCKey, fc.Cluster.KeyFile),
		CPCA:            firstStr(flags.CPGRPCCA, fc.Cluster.CAFile),
		HAJoinAddr:      flags.HAJoin,
		HAToken:         flags.HAToken,
		HAAutoFailover:  flags.HAAutoFailover,
		HAEtcdEndpoints: firstStr(flags.HAEtcdEndpoints, fc.Cluster.EtcdEndpoints),
		HAEtcdCert:      firstStr(flags.HAEtcdCert, fc.Cluster.EtcdCert),
		HAEtcdKey:       firstStr(flags.HAEtcdKey, fc.Cluster.EtcdKey),
		HAEtcdCA:        firstStr(flags.HAEtcdCA, fc.Cluster.EtcdCA),
		HALeaseTTLSec:   firstNonZero(flags.HALeaseTTLSec, fc.Cluster.LeaseTTLSeconds, 10),
		ConfigRoleIsCP:  fc.Cluster.Role == "control-plane",
		DPAddr:          flags.DPCPAddr,
		DPNodeID:        flags.DPNodeID,
		DPCert:          flags.DPCert,
		DPKey:           flags.DPKey,
		DPCA:            flags.DPCA,
	}
}

// resolveHATokenInput picks the HA standby join token from the -ha-token flag
// and the CULVERT_HA_TOKEN environment variable. Side-effect-free, like the
// rest of this file: the shim reads the environment and passes the value in.
//
// The flag wins when both are set, so an existing deployment that passes
// -ha-token keeps working unchanged. The env var exists because the flag is
// argv: the token wraps the cluster CA private key in the HA state bundle, and
// /proc/<pid>/cmdline is readable by any account in the PID namespace while
// /proc/<pid>/environ is not (CWE-214). The shipped HA compose uses the env
// var; see haTokenEnv in main.go.
//
// Whitespace is trimmed from the env value only. A token arriving through the
// environment has usually been copied out of the leader's deploy command or a
// .env line, where a trailing newline or space is easy to acquire and the
// failure it causes — a standby that cannot authenticate — reads as a wrong
// token rather than a stray byte. The flag value is left exactly as given, so
// no existing invocation's behaviour changes.
func resolveHATokenInput(flagToken, envToken string) string {
	if flagToken != "" {
		return flagToken
	}
	return strings.TrimSpace(envToken)
}
